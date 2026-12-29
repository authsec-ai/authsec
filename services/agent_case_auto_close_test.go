package services

import (
	"github.com/authsec-ai/authsec/models"
	"testing"
	"time"

	"github.com/google/uuid"
)

// A case closes itself only when every identity in it is gone: the caller of a
// call a person opened it on counts as an alert's does.
func TestAgentCaseSubjectsDeletedCountsPinnedCalls(t *testing.T) {
	ws, gone, live := uuid.New(), uuid.New(), uuid.New()
	deleted := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	before := deleted.Add(-time.Hour)
	const goneARN, liveARN = "arn:aws:iam::111111111111:role/gone", "arn:aws:iam::111111111111:role/live"
	call := func(id *uuid.UUID, arn string, at time.Time) agentCasePinnedCall {
		c := agentCasePinnedCall{IdentityID: id, IdentityARN: arn, PinnedAt: at}
		c.Principal, c.EventTime = arn, before
		return c
	}
	base := AgentCaseView{
		AgentCase: AgentCase{WorkspaceID: ws},
		Attribution: AgentCaseAttribution{Identities: []AgentCaseIdentity{
			{IdentityID: gone, PrincipalARN: goneARN, Lifecycle: "retired", RetiredReason: "unsupported", RetiredAt: &deleted},
			{IdentityID: live, PrincipalARN: liveARN, Lifecycle: "active"},
		}},
	}
	alert := AgentCaseAlert{AddedAt: before}
	alert.IdentityID, alert.PrincipalARN, alert.LastSeen = gone, goneARN, before
	for name, tc := range map[string]struct {
		alerts []AgentCaseAlert
		calls  []agentCasePinnedCall
		why    string
	}{
		"the alert's identity is deleted":       {alerts: []AgentCaseAlert{alert}},
		"both are deleted":                      {alerts: []AgentCaseAlert{alert}, calls: []agentCasePinnedCall{call(&gone, goneARN, before)}},
		"the call's caller still exists":        {alerts: []AgentCaseAlert{alert}, calls: []agentCasePinnedCall{call(&live, liveARN, before)}, why: caseStaysNotDeleted},
		"the call's caller isn't in inventory":  {alerts: []AgentCaseAlert{alert}, calls: []agentCasePinnedCall{call(nil, liveARN, before)}, why: caseStaysNoIdentity},
		"the call was pinned after the removal": {alerts: []AgentCaseAlert{alert}, calls: []agentCasePinnedCall{call(&gone, goneARN, deleted.Add(time.Minute))}, why: caseStaysAfterRetired},
	} {
		v := base
		v.Alerts, v.calls = tc.alerts, tc.calls
		at, why := agentCaseSubjectsDeleted(&v)
		if why != tc.why || (why == "" && !at.Equal(deleted)) {
			t.Errorf("%s: %q at %s, want %q", name, why, at, tc.why)
		}
	}
}

// A removed integration retires its identities too: nothing says AWS deleted
// them, so neither an incident nor an alert's title may (AS-472).
func TestAlertTitleDeletedNeedsAScan(t *testing.T) {
	for reason, says := range map[string]bool{
		models.RetiredUnsupported: true, models.RetiredRecreated: true, "connection_removed": false, "": false,
	} {
		if agentCaseDeletedReasons[reason] != says {
			t.Errorf("%q counts as deleted: %v", reason, !says)
		}
	}
}

// An identity deleted since says nothing of what it did (AS-490).
func TestCaseDeletedIdentityIsNotHarmless(t *testing.T) {
	at, arn := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC), "arn:aws:iam::111111111111:role/app"
	v := &AgentCaseView{Alerts: []AgentCaseAlert{{}}}
	v.Alerts[0].PrincipalARN = arn
	v.Attribution.Identities = []AgentCaseIdentity{{PrincipalARN: arn, Lifecycle: "retired", RetiredReason: models.RetiredUnsupported, RetiredAt: &at}}
	if got := agentCaseHarmless(v, &caseSummaryFacts{}, &agentDetectEnv{}); len(got) != 0 {
		t.Errorf("harmless because it was deleted: %v", got)
	}
}
