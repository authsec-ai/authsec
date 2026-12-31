package agentcontain

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// Proof by refusal: a containment is verified only by a refused call naming
// its own policy after the cutoff, never by the absence of successful calls.

func proofFixture() (Contained, func(id string, tm time.Time, errCode, msg string) agentruntime.Event) {
	at := time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)
	s := roleSubject()
	c := Contained{ID: uuid.MustParse("0b9c6c2e-1111-4222-8333-444455556666"), Level: LevelIdentity,
		IdentityARN: s.ARN, UniqueID: s.UniqueID, ContainedAt: at}
	ev := func(id string, tm time.Time, errCode, msg string) agentruntime.Event {
		return agentruntime.Event{EventID: id, EventTime: tm, EventSource: "s3.amazonaws.com", EventName: "GetObject",
			EventType: "AwsApiCall", SessionIssuerARN: s.ARN, SessionIssuerPrincipalID: s.UniqueID,
			ErrorCode: errCode, ErrorMessage: msg, AuthorizationDenied: errCode == "AccessDenied" || errCode == "UnauthorizedOperation"}
	}
	return c, ev
}

func denyMsg(policy string) string {
	return "User: arn:aws:sts::111111111111:assumed-role/agent-role/s is not authorized to perform: s3:GetObject " +
		"with an explicit deny in an identity-based policy: arn:aws:iam::111111111111:policy/authsec/" + policy
}

func TestProofSuccessAfterCutoffIsNotEffective(t *testing.T) {
	c, ev := proofFixture()
	ok := ev("ok-1", c.CutOff().Add(time.Minute), "", "")
	if late := Late(c, []agentruntime.Event{ok}); len(late) != 1 || late[0].EventID != "ok-1" {
		t.Fatalf("a successful call after the cutoff is not-effective evidence: %+v", late)
	}
	if p := Proof(c, []agentruntime.Event{ok}); p != nil {
		t.Fatalf("a successful call proves nothing: %+v", p)
	}
}

func TestPendingSilenceNeverVerifies(t *testing.T) {
	c, _ := proofFixture()
	for _, tc := range []struct {
		at    time.Time
		want  string
		final bool
	}{
		{c.ContainedAt.Add(time.Minute), PendingWait, false},
		{c.CutOff().Add(time.Second), PendingWait, false},
		{c.ContainedAt.Add(VerifyGiveUp - time.Minute), PendingWait, false},
		{c.ContainedAt.Add(VerifyGiveUp), PendingUnverifiable, false},
		{c.ContainedAt.Add(VerifyGiveUp + time.Hour), PendingUnverifiable, false},
	} {
		got, final, _ := Pending(c, tc.at)
		if got != tc.want || final != tc.final {
			t.Errorf("at +%s: %s final=%v, want %s final=%v", tc.at.Sub(c.ContainedAt), got, final, tc.want, tc.final)
		}
	}
	// No refusal can prove a workload containment: unverifiable for good
	// once the grace has passed, with the reason.
	w := c
	w.Level, w.Dedicated = LevelWorkload, true
	if got, _, _ := Pending(w, c.ContainedAt.Add(time.Minute)); got != PendingWait {
		t.Fatalf("workload inside the grace: %s", got)
	}
	got, final, why := Pending(w, c.CutOff().Add(time.Second))
	if got != PendingUnverifiable || !final || why == "" {
		t.Fatalf("workload after the grace: %s final=%v %q", got, final, why)
	}
}
