package services

// A case closes itself when everything in it is gone (decision 2026-12-10;
// migration 385).
//
// "Deleted is not the same as can't see" (integration_lifecycle.go): a scan
// that cannot read the account retires nothing, so a case never closes
// because access was lost. Only a COMPLETE scan retires an identity as gone
// (igagraph canEnd), and only after such a scan does this rule run. After
// each successful, complete AWS scan of a connector (the projection worker's
// hook, after reconcile and agent inference), every open case with an alert
// of that connector closes itself when ALL of these hold:
//
//  1. every alert of the case names an identity, and every identity the
//     case's alerts name is retired or tombstoned in the published graph as
//     deleted in AWS (retired_reason unsupported or recreated), read through
//     agentCaseSubjectLifecycle with the time of the scan pass that retired
//     it; active, unknown (no record is not proof of deletion), a removed
//     integration or connection, or a retirement with no recorded time keeps
//     it open;
//  2. no alert joined the case after its identity was retired, and no alert's
//     newest call is dated after it (activity after the deletion);
//  3. nothing is in flight on the case: no stop still acting (not released or
//     failed), no fix outside a final state (proven, pr_merged, failed,
//     cancelled, or applied with no step pending, waiting, asked, held, in
//     flight or needing attention), no live ask about the case or its alerts,
//     no release request or pending change waiting for a second person
//     (readAgentCasePending), and no open leaked-key response started from
//     the case or its alerts or about one of its keys.
//
// It closes through closeAgentCaseTx with the system as actor (closed_by
// NULL, as integration_removed), outcome subject_deleted, and a close reason
// that says why; its open alerts resolve by the system with outcome
// not_recorded (no person classified them; migration 385 admits the system
// on exactly that transition). Each case is decided in its own workspace
// transaction under the case lock; a case already closed is skipped, so the
// rule is idempotent. Failures are logged and never fail the scan.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// AgentCaseOutcomeSubjectDeleted is the outcome of a case the system closed
// because every identity in it was deleted in AWS (migration 385). Never
// accepted from a client (ValidAgentCaseOutcome).
const AgentCaseOutcomeSubjectDeleted = "subject_deleted"

// Why a case the rule looked at stays open (logged).
const (
	caseStaysNoIdentity     = "an alert names no identity"
	caseStaysNotDeleted     = "an identity is not deleted"
	caseStaysNoRetiredAt    = "a retirement has no recorded time"
	caseStaysAfterRetired   = "an alert or call joined, or was made, after the deletion"
	caseStaysLiveStop       = "a stop still acts"
	caseStaysFixInFlight    = "a fix is not finished"
	caseStaysOpenAsk        = "an ask is open"
	caseStaysPendingRequest = "a request waits for a second person"
	caseStaysLeakedKey      = "a leaked-key response is open"
)

// caseAutoCloseActor is the case actor of a close this rule makes.
var caseAutoCloseActor = agentCaseActor{kind: models.GovActorSystem, id: "case_subject_deleted", by: agentCaseSystem}

// agentCaseDeletedReasons are the retirements a complete scan makes when the
// object is gone from AWS (models/iga_graph.go); a removed integration or
// connection retires without deleting.
var agentCaseDeletedReasons = map[string]bool{models.RetiredUnsupported: true, models.RetiredRecreated: true}

// agentCaseFinalFixStates are the fix states that run nothing more; applied
// also needs every step settled (agentCaseUnsettledStepStates).
var agentCaseFinalFixStates = map[string]bool{RemediationProven: true, RemediationProofFailed: true, RemediationPRMerged: true,
	RemediationFailed: true, RemediationCancelled: true, RemediationApplied: true}

// agentCaseUnsettledStepStates are the step states of an applied fix that
// still wait on something (a held old-key step, an unknown outcome).
var agentCaseUnsettledStepStates = []string{"pending", "waiting", "asked", RemStepHeld, RemStepInFlight, RemStepNeedsAttention}

// AgentCaseAutoCloseResult is what one pass did: the numbers of the cases it
// closed, and of those it left open with why. Skipped says why it looked at
// nothing ("" when it ran).
type AgentCaseAutoCloseResult struct {
	Closed   []int
	LeftOpen map[int]string
	Skipped  string
}

// CloseCasesWithDeletedSubjectsAfterScan is the projection worker's hook
// (iga_projection_service.go completeAndInfer): it runs the rule for the
// connector whose run just published, logs the outcome, and never fails or
// panics the scan.
func CloseCasesWithDeletedSubjectsAfterScan(ctx context.Context, db *gorm.DB, ws, connectorID, runID uuid.UUID) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[agent-cases] auto-close: ws=%s connector=%s: panic: %v", ws, connectorID, r)
		}
	}()
	res, err := CloseCasesWithDeletedSubjects(ctx, db, ws, connectorID, runID, time.Now().UTC())
	if err != nil {
		log.Printf("[agent-cases] auto-close: ws=%s connector=%s run=%s: %v", ws, connectorID, runID, err)
	}
	if res == nil || (len(res.Closed) == 0 && len(res.LeftOpen) == 0) {
		return
	}
	log.Printf("[agent-cases] auto-close: ws=%s connector=%s run=%s: closed %v (every identity deleted); left open %v",
		ws, connectorID, runID, res.Closed, res.LeftOpen)
}

// CloseCasesWithDeletedSubjects runs the rule (the header above) for the open
// cases with an alert of connectorID, after run runID of it: nothing unless
// that run published with complete coverage and the connector is a live AWS
// integration. Each case is decided in its own transaction under row-level
// security for ws; an error on one case is returned after the others ran.
func CloseCasesWithDeletedSubjects(ctx context.Context, db *gorm.DB, ws, connectorID, runID uuid.UUID, now time.Time) (*AgentCaseAutoCloseResult, error) {
	out := &AgentCaseAutoCloseResult{Closed: []int{}, LeftOpen: map[int]string{}}
	var cases []uuid.UUID
	err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		var runs []struct {
			Status   string
			Coverage []byte
		}
		if err := tx.Raw(`SELECT r.status, r.coverage FROM cloud_scan_run r
		                    JOIN cloud_connector c ON c.workspace_id = r.workspace_id AND c.id = r.connector_id
		                   WHERE r.workspace_id = ? AND r.id = ? AND r.connector_id = ? AND c.provider = ? AND c.status <> ?`,
			ws, runID, connectorID, models.CloudProviderAWS, models.CloudConnectorRevoked).Scan(&runs).Error; err != nil {
			return err
		}
		if len(runs) == 0 || runs[0].Status != models.CloudScanRunPublished || !models.DecodeScanCoverage(runs[0].Coverage).Complete() {
			out.Skipped = "the scan was not a complete scan of a live AWS integration"
			return nil
		}
		return tx.Raw(`SELECT c.id FROM agent_case c
		                WHERE c.workspace_id = ? AND c.state = ?
		                  AND EXISTS (SELECT 1 FROM agent_case_alert ca JOIN agent_alert a ON a.workspace_id = ca.workspace_id AND a.id = ca.alert_id
		                               WHERE ca.workspace_id = c.workspace_id AND ca.case_id = c.id AND a.connector_id = ?)
		                ORDER BY c.number`, ws, AgentCaseOpen, connectorID).Scan(&cases).Error
	})
	if err != nil {
		return out, err
	}
	var first error
	for _, id := range cases {
		var number int
		var why string
		err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
			var err error
			number, why, err = autoCloseAgentCaseTx(tx, ws, id, now)
			return err
		})
		switch {
		case err != nil:
			log.Printf("[agent-cases] auto-close: ws=%s case=%s: %v", ws, id, err)
			if first == nil {
				first = err
			}
		case why != "":
			out.LeftOpen[number] = why
		case number > 0:
			out.Closed = append(out.Closed, number)
		}
	}
	return out, first
}

// autoCloseAgentCaseTx decides case id on tx (RLS for ws), under the case
// lock: it closes it and returns its number, or returns why it stays open
// (number 0 and no reason: it is no longer open).
func autoCloseAgentCaseTx(tx *gorm.DB, ws, id uuid.UUID, now time.Time) (int, string, error) {
	if err := lockAgentCases(tx, ws); err != nil {
		return 0, "", err
	}
	c, err := getAgentCase(tx, ws, id)
	if err != nil || c.State != AgentCaseOpen {
		return 0, "", err
	}
	v, err := readAgentCaseView(tx, ws, id, false)
	if err != nil {
		return 0, "", err
	}
	confirmed, why := agentCaseSubjectsDeleted(v)
	if why == "" {
		why, err = agentCaseInFlight(tx, ws, v, now)
		if err != nil {
			return 0, "", err
		}
	}
	if why != "" {
		return c.Number, why, nil
	}
	reason := fmt.Sprintf("Every identity in this incident was deleted in AWS; the scan on %s confirmed it.",
		confirmed.UTC().Format("2 Jan 2006, 15:04 UTC"))
	_, err = closeAgentCaseTx(tx, ws, c, agentCaseCloseSpec{outcome: AgentCaseOutcomeSubjectDeleted, reason: reason, system: true},
		caseAutoCloseActor, now)
	var ge *GovError
	if errors.As(err, &ge) && ge.Code == GovCodeCaseHasPending {
		return c.Number, caseStaysPendingRequest, nil
	}
	if err != nil {
		return 0, "", err
	}
	return c.Number, "", nil
}

// agentCaseSubjectsDeleted checks conditions 1 and 2 of the rule on case v
// (read with its identities' lifecycle): "" and the time of the last
// retirement when they hold, else why not.
func agentCaseSubjectsDeleted(v *AgentCaseView) (time.Time, string) {
	idents := make(map[string]AgentCaseIdentity, len(v.Attribution.Identities))
	for _, i := range v.Attribution.Identities {
		idents[i.IdentityID.String()+"|"+i.PrincipalARN] = i
	}
	if len(v.Alerts) == 0 {
		return time.Time{}, caseStaysNoIdentity
	}
	var last time.Time
	// gone: i was deleted, after everything in seen.
	gone := func(i AgentCaseIdentity, seen ...time.Time) string {
		if !agentCaseNodeGone(i.Lifecycle) || !agentCaseDeletedReasons[i.RetiredReason] {
			return caseStaysNotDeleted
		}
		if i.RetiredAt == nil {
			return caseStaysNoRetiredAt
		}
		for _, t := range seen {
			if t.After(*i.RetiredAt) {
				return caseStaysAfterRetired
			}
		}
		if i.RetiredAt.After(last) {
			last = *i.RetiredAt
		}
		return ""
	}
	for _, a := range v.Alerts {
		i, ok := idents[a.IdentityID.String()+"|"+a.PrincipalARN]
		if a.IdentityID == uuid.Nil || !ok {
			return time.Time{}, caseStaysNoIdentity
		}
		if why := gone(i, a.AddedAt, a.LastSeen); why != "" {
			return time.Time{}, why
		}
	}
	// The calls a person opened the case on count as its alerts do.
	for _, c := range v.calls {
		who, ok := c.caller(v.WorkspaceID)
		if !ok || c.IdentityID == nil {
			return time.Time{}, caseStaysNoIdentity
		}
		at := slices.IndexFunc(v.Attribution.Identities, func(i AgentCaseIdentity) bool { return i.IdentityID == who.IdentityID })
		if at < 0 {
			return time.Time{}, caseStaysNoIdentity
		}
		if why := gone(v.Attribution.Identities[at], c.PinnedAt, c.EventTime); why != "" {
			return time.Time{}, why
		}
	}
	return last, ""
}

// agentCaseInFlight checks condition 3 of the rule on case v: "" when nothing
// is in flight, else what is.
func agentCaseInFlight(tx *gorm.DB, ws uuid.UUID, v *AgentCaseView, now time.Time) (string, error) {
	for _, s := range v.Stops {
		if agentCaseStopActive(s) {
			return caseStaysLiveStop, nil
		}
	}
	var applied []uuid.UUID
	for _, f := range v.Fixes {
		if !agentCaseFinalFixStates[f.State] {
			return caseStaysFixInFlight, nil
		}
		if f.State == RemediationApplied {
			applied = append(applied, f.ID)
		}
	}
	if len(applied) > 0 {
		var n int64
		if err := tx.Raw(`SELECT count(*) FROM agent_remediation_step WHERE workspace_id = ? AND remediation_id IN ? AND state IN ?`,
			ws, applied, agentCaseUnsettledStepStates).Scan(&n).Error; err != nil {
			return "", err
		}
		if n > 0 {
			return caseStaysFixInFlight, nil
		}
	}
	members := make([]uuid.UUID, 0, len(v.Alerts))
	for _, a := range v.Alerts {
		members = append(members, a.ID)
	}
	asks, err := agentCaseLiveAsks(tx, ws, v.ID, members)
	if err != nil {
		return "", err
	}
	if len(asks) > 0 {
		return caseStaysOpenAsk, nil
	}
	pending, err := readAgentCasePending(tx, ws, v.ID, now)
	if err != nil {
		return "", err
	}
	if len(pending) > 0 {
		return caseStaysPendingRequest, nil
	}
	open, err := agentCaseLeakedKeyOpen(tx, ws, v.ID, members, v.Attribution.AccessKeys)
	if err != nil || !open {
		return "", err
	}
	return caseStaysLeakedKey, nil
}

// agentCaseLeakedKeyOpen reports whether an open leaked-key response (310)
// was started from case id or one of its alerts, or is about one of its keys.
func agentCaseLeakedKeyOpen(tx *gorm.DB, ws, id uuid.UUID, members []uuid.UUID, keys []string) (bool, error) {
	ok, err := agentCaseTableExists(tx, "agent_leaked_key")
	if err != nil || !ok {
		return false, err
	}
	alerts := make(pq.StringArray, 0, len(members))
	for _, m := range members {
		alerts = append(alerts, m.String())
	}
	var n int64
	err = tx.Raw(`SELECT count(*) FROM agent_leaked_key
	               WHERE workspace_id = ? AND state = 'open'
	                 AND (origin_case_id = ? OR origin_alert_id::text = ANY(?::text[]) OR access_key_id = ANY(?::text[]))`,
		ws, id, alerts, pq.StringArray(keys)).Scan(&n).Error
	return n > 0, err
}
