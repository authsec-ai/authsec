package services

import (
	"strings"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// Secrets Manager reads by name (AS-386, tracking shadow only).
//
// A GetSecretValue or DescribeSecret whose secretId is a NAME leaves the
// parser's target unknown (name_without_arn): a secret's ARN ends in a
// random six-character suffix, so it cannot be built from the name the way
// an SSM parameter's can. Tracking resolves such a name against the
// Secrets Manager inventory AuthSec already collects, strictly:
//
//   - the same workspace (every statement runs in the workspace's RLS
//     transaction and binds workspace_id) and the same connector as the
//     event;
//   - the same account and region as the event (the ARN prefix);
//   - an exact name match: the ARN's name part before "-XXXXXX"
//     (agentruntime.SecretNameOfARN), never a pattern, prefix or tag;
//   - exactly ONE current secret: a cloud_resource row of kind
//     secretsmanager_secret not deleted and of a current integration, or a
//     secret the connector's latest ListSecrets reading of that region
//     (cloud_resource_policy_observation, coverage complete or partial)
//     listed. Zero is name_not_in_inventory, several name_ambiguous; both
//     stay unknown.
//
// The basis is inventory_name_match, weaker than every parser basis. A name
// the record redacted (a credential-shaped part) or may have clipped is never
// matched. Nothing here changes the stored evidence, Resources or
// RequestFacts, so no detection or live alert reads it; sensitivity at the
// event's time then follows trackingClassesOf like any other target.

// trackingSecretName is one name-only secret read to resolve.
type trackingSecretName struct {
	Connector       uuid.UUID
	Account, Region string
	Name            string
}

// trackingSecretMatch is a resolution: Target (redacted as the evidence
// record redacts a resource ARN) when exactly one secret matched, else
// Reason.
type trackingSecretMatch struct {
	Target string
	Reason string
}

// trackingSecretNameOf is the query of a read whose target stayed unknown
// only because the request named the secret by name; ok false otherwise.
// facts are the evidence record's (already redacted) facts.
func trackingSecretNameOf(eventSource, eventName string, connector *uuid.UUID, account, region, basis, reason string,
	facts map[string]string) (trackingSecretName, bool) {
	if eventSource != "secretsmanager.amazonaws.com" || !agentruntime.TracksTarget(agentruntime.Event{EventSource: eventSource, EventName: eventName}) ||
		basis != agentruntime.TargetUnknown || reason != agentruntime.TargetReasonNameOnly ||
		connector == nil || *connector == uuid.Nil || len(account) != 12 || strings.Trim(account, "0123456789") != "" || region == "" {
		return trackingSecretName{}, false
	}
	name := strings.TrimSpace(facts[agentruntime.FactSecretID])
	// A redacted or possibly clipped name is not the secret's name; a comma,
	// a wildcard or an ARN is not one name.
	if name == "" || len(name) >= 512 || strings.HasPrefix(name, "arn:") || strings.ContainsAny(name, ",*?") ||
		strings.Contains(name, "[redacted]") {
		return trackingSecretName{}, false
	}
	return trackingSecretName{Connector: *connector, Account: account, Region: region, Name: name}, true
}

// trackingSecretARNPrefix is the ARN prefix of the secrets of account in
// region.
func trackingSecretARNPrefix(account, region string) string {
	return "arn:" + trackingPartitionOf(region) + ":secretsmanager:" + region + ":" + account + ":secret:"
}

// trackingPartitionOf is the ARN partition of region (as the parser's).
func trackingPartitionOf(region string) string {
	switch {
	case strings.HasPrefix(region, "cn-"):
		return "aws-cn"
	case strings.HasPrefix(region, "us-gov-"):
		return "aws-us-gov"
	}
	return "aws"
}

// trackingResolveSecretNames resolves qs in tx (the workspace's RLS
// transaction). One query per connector, account and region.
func trackingResolveSecretNames(tx *gorm.DB, ws uuid.UUID, qs []trackingSecretName) (map[trackingSecretName]trackingSecretMatch, error) {
	out := map[trackingSecretName]trackingSecretMatch{}
	type group struct {
		connector       uuid.UUID
		account, region string
	}
	names := map[group][]string{}
	for _, q := range qs {
		g := group{q.Connector, q.Account, q.Region}
		names[g] = append(names[g], q.Name)
	}
	for g, ns := range names {
		prefix := trackingSecretARNPrefix(g.account, g.region)
		var arns []string
		if err := tx.Raw(`SELECT r.native_id FROM cloud_resource r
		                   WHERE r.workspace_id = ? AND r.connector_id = ? AND r.kind = 'secretsmanager_secret'
		                     AND r.deleted_at IS NULL AND starts_with(r.native_id, ?)
		                     AND regexp_replace(substr(r.native_id, ?), '-[A-Za-z0-9]{6}$', '') = ANY(?)
		                     AND `+notRemovedConnectorSQL("r", "connector_id")+`
		                  UNION
		                  SELECT o.resource_arn FROM cloud_resource_policy_observation o
		                   WHERE o.workspace_id = ? AND o.resource_form = 'secretsmanager_secret' AND o.region = ?
		                     AND starts_with(o.resource_arn, ?)
		                     AND regexp_replace(substr(o.resource_arn, ?), '-[A-Za-z0-9]{6}$', '') = ANY(?)
		                     AND o.scan_run_id = (SELECT c.scan_run_id FROM cloud_resource_policy_coverage c
		                                           WHERE c.workspace_id = ? AND c.connector_id = ? AND c.resource_form = 'secretsmanager_secret'
		                                             AND c.region = ? AND c.state IN ('complete', 'partial')
		                                             AND `+notRemovedConnectorSQL("c", "connector_id")+`
		                                           ORDER BY c.collected_at DESC LIMIT 1)`,
			ws, g.connector, prefix, len(prefix)+1, pq.Array(ns),
			ws, g.region, prefix, len(prefix)+1, pq.Array(ns),
			ws, g.connector, g.region).Scan(&arns).Error; err != nil {
			return nil, err
		}
		// Exact name, exact account and region, distinct ARNs (the two
		// sources overlap).
		byName := map[string]map[string]bool{}
		for _, arn := range arns {
			if !strings.HasPrefix(arn, prefix) {
				continue
			}
			name, ok := agentruntime.SecretNameOfARN(arn)
			if !ok {
				continue
			}
			if byName[name] == nil {
				byName[name] = map[string]bool{}
			}
			byName[name][arn] = true
		}
		for _, n := range ns {
			q := trackingSecretName{Connector: g.connector, Account: g.account, Region: g.region, Name: n}
			switch m := byName[n]; len(m) {
			case 0:
				out[q] = trackingSecretMatch{Reason: agentruntime.TargetReasonNameNotInInventory}
			case 1:
				for arn := range m {
					out[q] = trackingSecretMatch{Target: agentruntime.RedactResource(arn)}
				}
			default:
				out[q] = trackingSecretMatch{Reason: agentruntime.TargetReasonNameAmbiguous}
			}
		}
	}
	return out, nil
}

// trackingNameMatchedRecords resolves the name-only secret reads among rows
// and returns each such row's record with its target filled from the
// inventory (or its new unknown reason), keyed by row id, plus the resolved
// targets to classify.
func trackingNameMatchedRecords(tx *gorm.DB, ws uuid.UUID, rows []trackingRow) (map[uuid.UUID]agentruntime.EvidenceRecord, []string, error) {
	recs := map[uuid.UUID]agentruntime.EvidenceRecord{}
	queries := map[uuid.UUID]trackingSecretName{}
	var qs []trackingSecretName
	for _, r := range rows {
		rec := recordTarget(r.Body)
		q, ok := trackingSecretNameOf(r.EventSource, r.EventName, r.ConnectorID, r.AccountID, r.Region, rec.TargetBasis, rec.TargetReason, rec.Facts)
		if !ok {
			continue
		}
		recs[r.ID], queries[r.ID] = rec, q
		qs = append(qs, q)
	}
	if len(qs) == 0 {
		return nil, nil, nil
	}
	matches, err := trackingResolveSecretNames(tx, ws, qs)
	if err != nil {
		return nil, nil, err
	}
	var targets []string
	for id, q := range queries {
		rec, m := recs[id], matches[q]
		rec.Target, rec.TargetBasis, rec.TargetReason = applySecretMatch(m)
		if rec.Target != "" {
			targets = append(targets, rec.Target)
		}
		recs[id] = rec
	}
	return recs, targets, nil
}

// applySecretMatch is the target, basis and reason a resolution gives.
func applySecretMatch(m trackingSecretMatch) (target, basis, reason string) {
	if m.Target != "" {
		return m.Target, agentruntime.TargetFromInventoryName, ""
	}
	if m.Reason == "" {
		return "", agentruntime.TargetUnknown, agentruntime.TargetReasonNameOnly
	}
	return "", agentruntime.TargetUnknown, m.Reason
}
