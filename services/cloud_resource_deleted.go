package services

// A resource deleted in AWS leaves the current state (PURGE-REQUIREMENT §1,
// migration 430, DECISION PV-8).
//
// cloud_resource holds every ARN a policy statement names, so a scan keeps a
// deleted bucket, secret, table, function, key, queue, topic or parameter
// while any policy still names it: the scan cannot tell "named" from
// "exists". The stream can: a SUCCESSFUL Delete* management event for the
// ARN marks the row deleted (deleted_at = the event's time, deleted_by_event
// = its id) and current-state reads leave it out. A later successful Create*
// event for the same ARN clears the mark. The deletion stays as history: the
// evidence record of the event, and a resource.deleted_in_aws governance
// entry.
//
// The mark is only ever set from the account's own record of a successful
// call (never inferred from absence), so "can't see" is still never
// "deleted" (D-89).

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// GovEventResourceDeletedInAWS records a resource the account deleted.
const GovEventResourceDeletedInAWS = "resource.deleted_in_aws"

func init() {
	GovEventVocabulary = append(GovEventVocabulary,
		GovEventKind{GovEventResourceDeletedInAWS, GovCatIntegration, "", "AWS recorded the deletion of a resource AuthSec inventoried; it left the current state (the evidence record keeps the event)."})
}

// resourceDeleteEvents and resourceCreateEvents are the calls that delete
// and (re)create an inventoried resource, by event source.
var (
	resourceDeleteEvents = map[string]bool{
		"s3.amazonaws.com|DeleteBucket":                      true,
		"secretsmanager.amazonaws.com|DeleteSecret":          true,
		"dynamodb.amazonaws.com|DeleteTable":                 true,
		"lambda.amazonaws.com|DeleteFunction":                true,
		"kms.amazonaws.com|ScheduleKeyDeletion":              true,
		"sqs.amazonaws.com|DeleteQueue":                      true,
		"sns.amazonaws.com|DeleteTopic":                      true,
		"ssm.amazonaws.com|DeleteParameter":                  true,
		"ssm.amazonaws.com|DeleteParameters":                 true,
		"bedrock.amazonaws.com|DeleteAgent":                  true,
		"bedrock-agentcore.amazonaws.com|DeleteAgentRuntime": true,
	}
	resourceCreateEvents = map[string]bool{
		"s3.amazonaws.com|CreateBucket":                      true,
		"secretsmanager.amazonaws.com|CreateSecret":          true,
		"secretsmanager.amazonaws.com|RestoreSecret":         true,
		"dynamodb.amazonaws.com|CreateTable":                 true,
		"lambda.amazonaws.com|CreateFunction":                true,
		"kms.amazonaws.com|CancelKeyDeletion":                true,
		"sqs.amazonaws.com|CreateQueue":                      true,
		"sns.amazonaws.com|CreateTopic":                      true,
		"ssm.amazonaws.com|PutParameter":                     true,
		"bedrock.amazonaws.com|CreateAgent":                  true,
		"bedrock-agentcore.amazonaws.com|CreateAgentRuntime": true,
	}
)

// resourceEventKind says whether e deletes (-1) or creates (+1) an
// inventoried resource, 0 otherwise. Only a successful management API call
// counts.
func resourceEventKind(e agentruntime.Event) int {
	if e.ErrorCode != "" || !e.IsAPICall() || (e.EventCategory != "" && e.EventCategory != "Management") {
		return 0
	}
	name := e.EventName
	if e.EventSource == "lambda.amazonaws.com" {
		name = lambdaEventVersion.ReplaceAllString(name, "")
	}
	key := e.EventSource + "|" + name
	switch {
	case resourceDeleteEvents[key]:
		return -1
	case resourceCreateEvents[key]:
		return 1
	}
	return 0
}

// resourceEventARNs are the ARNs a delete or create event names: its
// resources[] and the request facts that identify the resource, as ARNs.
func resourceEventARNs(e agentruntime.Event) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && strings.HasPrefix(s, "arn:") && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, r := range e.Resources {
		add(r)
	}
	f := e.RequestFacts
	partition := "aws"
	switch e.EventSource {
	case "s3.amazonaws.com":
		if b := f[agentruntime.FactBucket]; b != "" {
			add("arn:" + partition + ":s3:::" + b)
		}
	case "secretsmanager.amazonaws.com":
		add(f[agentruntime.FactSecretID])
	case "lambda.amazonaws.com":
		if fn := f[agentruntime.FactFunction]; strings.HasPrefix(fn, "arn:") {
			add(fn)
		} else if fn != "" && e.Region != "" && e.AccountID != "" {
			add("arn:" + partition + ":lambda:" + e.Region + ":" + e.AccountID + ":function:" + fn)
		}
	case "kms.amazonaws.com":
		if k := f[agentruntime.FactKeyID]; strings.HasPrefix(k, "arn:") {
			add(k)
		} else if k != "" && !strings.HasPrefix(k, "alias/") && e.Region != "" && e.AccountID != "" {
			add("arn:" + partition + ":kms:" + e.Region + ":" + e.AccountID + ":key/" + k)
		}
	case "ssm.amazonaws.com":
		for _, p := range strings.Split(f[agentruntime.FactParameter], ",") {
			if p = strings.TrimSpace(p); p == "" {
				continue
			}
			if strings.HasPrefix(p, "arn:") {
				add(p)
			} else if e.Region != "" && e.AccountID != "" {
				add("arn:" + partition + ":ssm:" + e.Region + ":" + e.AccountID + ":parameter/" + strings.TrimPrefix(p, "/"))
			}
		}
	}
	return out
}

// MarkResourcesFromEvents marks the cloud_resource rows of ws that the
// stream's successful Delete* events name as deleted in AWS, and clears the
// mark of rows a later Create* names, in one transaction under ws's
// row-level security. Events are applied in time order. It returns how many
// rows it marked.
func MarkResourcesFromEvents(ctx context.Context, db *gorm.DB, ws uuid.UUID, events []agentruntime.Event) (int, error) {
	type change struct {
		kind int
		arns []string
		e    agentruntime.Event
	}
	var changes []change
	for _, e := range events {
		if k := resourceEventKind(e); k != 0 {
			if arns := resourceEventARNs(e); len(arns) > 0 {
				changes = append(changes, change{k, arns, e})
			}
		}
	}
	if len(changes) == 0 {
		return 0, nil
	}
	for i := 1; i < len(changes); i++ {
		for j := i; j > 0 && changes[j].e.EventTime.Before(changes[j-1].e.EventTime); j-- {
			changes[j], changes[j-1] = changes[j-1], changes[j]
		}
	}
	marked := 0
	err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		for _, c := range changes {
			at := c.e.EventTime.UTC()
			if at.IsZero() {
				at = time.Now().UTC()
			}
			if c.kind > 0 {
				if err := tx.Exec(`UPDATE cloud_resource SET deleted_at = NULL, deleted_by_event = '', row_updated_at = now()
				                    WHERE workspace_id = ? AND native_id IN ? AND deleted_at IS NOT NULL AND deleted_at <= ?`,
					ws, c.arns, at).Error; err != nil {
					return err
				}
				continue
			}
			var ids []uuid.UUID
			if err := tx.Raw(`UPDATE cloud_resource SET deleted_at = ?, deleted_by_event = ?, row_updated_at = now()
			                   WHERE workspace_id = ? AND native_id IN ? AND (deleted_at IS NULL OR deleted_at < ?)
			                   RETURNING id`, at, truncate(c.e.EventID, 256), ws, c.arns, at).Scan(&ids).Error; err != nil {
				return err
			}
			if len(ids) == 0 {
				continue
			}
			marked += len(ids)
			if err := appendGovEvent(tx, ws, GovEventResourceDeletedInAWS, models.GovActorSystem, "aws_event", govEventRefs{},
				map[string]any{"resource_ids": ids, "event_id": c.e.EventID, "event_name": c.e.EventName,
					"event_time": at, "by": agentruntime.RedactPrincipalARN(c.e.PrincipalARN)}); err != nil {
				return err
			}
		}
		return nil
	})
	return marked, err
}
