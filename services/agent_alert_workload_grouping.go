package services

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/awsranges"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/models"
)

// One alert per workload pattern (AS-390..AS-394, end-to-end lab 2026-12-24,
// migration 555).
//
// A lab with six Lambda agents on 15-minute schedules raised 30 incidents in
// 40 minutes: every run reads the same secrets (D1), every run's Lambda
// execution session is a NEW credential, so upsertAgentAlert opened a new
// alert per run (C5-1: an alert is one credential's) and the cluster worker a
// new case per alert (joining is strong-only).
//
// Since 555 an event of a recognised WORKLOAD EXECUTION SESSION extends the
// open alert of the same workspace, connector, identity, detection, workload
// and call on the same target, within the alert's dedupe window, instead of
// opening a new one. The alert's event_count, last_seen and grouped_runs grow,
// and the run's credential is added to access_key_ids (the newest 50 on a
// grouped alert: a run's temporary credential lives at most hours, so the
// newest are the ones a stop can still act on), its evidence reference naming
// the key; the alert is already in a case, so no new case opens. The alert
// records grouped_by 'workload_pattern' and grouped_workload_id, so the
// console can say "12 runs of uberx-ureview read this secret".
//
// DECISIONS (AS-390):
//   - R-1: a workload execution session is recognised only from what the
//     resolver and the inventory already establish, never a new matching: the
//     identity resolves to exactly ONE workload (Subject.WorkloadIDs, not
//     Subject.SharedRole) whose cloud_workload row runs as that identity, and
//     the event is an assumed-role session of that role (attribution by the
//     session issuer) with
//       - a Lambda function: the session name equal to the function's name
//         (Lambda names its execution session after the function);
//       - an ECS task definition: the session name an ECS task id (32 hex;
//         ECS names the task role session after the task).
//     A shared role (several workloads, or a Kubernetes service account
//     beside one) never groups: two functions must never merge. One function's
//     like runs under it have their own rule, which names no workload
//     (AS-445, agent_alert_moved.go).
//   - R-2: only detections that name ONE call on ONE object group (the
//     recurring set: D1, D2, D3, D4, D7), and only when the target is known
//     (at least one object fact). Behavioural rules (sweeps, chains, new
//     places, off-AWS use of role credentials, rhythms) stay per credential:
//     their point is often that one credential behaves differently.
//     A model call whose only news is another AWS address has its own rule
//     (AS-438, agent_alert_moved.go).
//   - R-3: a session the AWS address ranges place outside AWS is not a run of
//     the workload (a Lambda or ECS task calls from inside AWS); it stays per
//     credential. Without the ranges loaded the address decides nothing.
//   - R-4: everything else is unchanged: a person, an IAM user, a console or
//     CLI session, another role's session -> per credential with strong-only
//     joining (C5); historical alerts, suppressions (a grouped alert is
//     extended only within the hit's own suppression and declaration), the
//     daily cap and declared automations behave as before; a resolved alert
//     is never extended, so a later run opens a new one.

// agentAlertGroupedByWorkload is agent_alert.grouped_by for a workload's runs.
const agentAlertGroupedByWorkload = "workload_pattern"

// agentAlertGroupedKeyCap is how many credentials a grouped alert keeps in
// access_key_ids (the newest; an ungrouped alert keeps its first 50).
const agentAlertGroupedKeyCap = 50

// agentAlertWorkload is the one workload an identity's sessions may be runs
// of (R-1).
type agentAlertWorkload struct {
	ID          uuid.UUID
	RuntimeKind string
	Name        string
}

// ecsTaskIDPattern is an ECS task id, the name ECS gives a task role session.
var ecsTaskIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// loadAgentAlertWorkloads reads the workloads subj's sessions may be runs of:
// Lambda functions and ECS task definitions running as that identity in the
// inventory. An identity with one workload has at most one here (R-1); a shared
// role has each of those that use it.
func loadAgentAlertWorkloads(tx *gorm.DB, ws uuid.UUID, subj agentruntime.Subject) ([]agentAlertWorkload, error) {
	if subj.IdentityID == uuid.Nil || len(subj.WorkloadIDs) == 0 || subj.Label == AgentAlertLabelUnresolved {
		return nil, nil
	}
	var rows []agentAlertWorkload
	err := tx.Raw(`SELECT id, runtime_kind, name FROM cloud_workload
	                WHERE workspace_id = ? AND id IN ? AND identity_id = ? AND connector_id = ? AND runtime_kind IN ?
	                  AND btrim(name) <> '' ORDER BY id`,
		ws, subj.WorkloadIDs, subj.IdentityID, subj.ConnectorID,
		[]string{models.WorkloadLambdaFunction, models.WorkloadECSTaskDefinition}).Scan(&rows).Error
	return rows, err
}

// placeAgentAlertRun records on h whose run its event is: the identity's one
// workload's (AS-390), or one of a shared role's, unnamed (AS-445).
func placeAgentAlertRun(h *agentAlertHit, subj agentruntime.Subject, wls []agentAlertWorkload) {
	if h.historical {
		return
	}
	if subj.SharedRole || len(subj.WorkloadIDs) != 1 {
		for i := range wls {
			h.sharedRun = h.sharedRun || agentAlertWorkloadSession(&wls[i], h.e)
		}
		return
	}
	if len(wls) == 1 && agentAlertWorkloadSession(&wls[0], h.e) {
		h.wl, h.groupKey = &wls[0], agentAlertWorkloadGroupKey(&wls[0], h.f, h.e)
	}
}

// agentAlertWorkloadSession reports whether e is a run of wl: an assumed-role
// session of the identity named as the workload's runtime names it (R-1),
// not placed outside AWS (R-3).
func agentAlertWorkloadSession(wl *agentAlertWorkload, e agentruntime.Event) bool {
	if wl == nil || e.PrincipalType != "AssumedRole" || e.SessionIssuerARN == "" || e.SessionName == "" ||
		e.Attribution().How != agentruntime.AttributionSessionIssuer {
		return false
	}
	switch wl.RuntimeKind {
	case models.WorkloadLambdaFunction:
		if e.SessionName != wl.Name {
			return false
		}
	case models.WorkloadECSTaskDefinition:
		if !ecsTaskIDPattern.MatchString(e.SessionName) {
			return false
		}
	default:
		return false
	}
	if ip := strings.TrimSpace(e.SourceIP); ip != "" {
		if set := awsranges.Current(); set != nil {
			if in, ok := awsranges.InsideAWSOrPrivate(set, ip); ok && !in {
				return false
			}
		}
	}
	return true
}

// agentAlertWorkloadGroupKey is the fingerprint of a workload run's finding:
// the detection, the workload, the call and the object it acted on (R-2).
// "" when the detection does not name one call on one object, or the target
// is unknown.
func agentAlertWorkloadGroupKey(wl *agentAlertWorkload, f detect.Finding, e agentruntime.Event) string {
	if wl == nil || !agentAlertRecurring[f.Detection] || e.EventSource == "" || e.EventName == "" {
		return ""
	}
	target := agentAlertTargetFacts(e)
	if target == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("workload_pattern/1\n" + string(f.Detection) + "\n" + wl.ID.String() + "\n" + e.EventSource + "\n" + e.EventName + target))
	return "wp1:" + hex.EncodeToString(sum[:])
}

// agentAlertTargetFacts is what e acted on, one fact a line; "" when the record
// names nothing.
func agentAlertTargetFacts(e agentruntime.Event) string {
	var b strings.Builder
	known := false
	for _, k := range agentAlertRecurObjectFacts {
		known = known || e.RequestFacts[k] != ""
		b.WriteString("\n" + k + "=" + e.RequestFacts[k])
	}
	if !known {
		return ""
	}
	return b.String()
}
