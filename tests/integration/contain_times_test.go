package integration

// A stop's times say when each thing happened: a restore's time is read after
// the provider answered, never before it was called, a retry keeps the first
// confirmation, and an older record's time is labelled as the start of the
// work it is. Needs IGA_TEST_DSN (skipped otherwise).

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentcontain"
	"github.com/authsec-ai/authsec/internal/awsenforce"
	"github.com/authsec-ai/authsec/services"
)

// slowAWS is the containment fake with an account that takes time to answer,
// and can refuse one policy's detach.
type slowAWS struct {
	*l3FaultyAWS
	l      *acLab
	takes  time.Duration
	refuse string // a policy ARN whose detach is denied
}

func (f *slowAWS) PutFunctionConcurrency(ctx context.Context, fn string, n int32) error {
	f.l.clock = f.l.clock.Add(f.takes)
	return f.l3FaultyAWS.PutFunctionConcurrency(ctx, fn, n)
}

func (f *slowAWS) DetachPolicy(ctx context.Context, p agentcontain.Principal, arn string) error {
	f.l.clock = f.l.clock.Add(f.takes)
	if f.refuse != "" && strings.EqualFold(arn, f.refuse) {
		return agentcontain.ErrDenied
	}
	return f.l3FaultyAWS.DetachPolicy(ctx, p, arn)
}

type slowAccess struct {
	*acAccess
	f *slowAWS
}

func (a *slowAccess) Open(context.Context, uuid.UUID, uuid.UUID, uuid.UUID) (agentcontain.AWS, error) {
	return a.f, nil
}

func newSlowLab(t *testing.T, takes time.Duration) (*acLab, *slowAWS) {
	l, faulty := newL3ContainLab(t)
	f := &slowAWS{l3FaultyAWS: faulty, l: l, takes: takes}
	services.SetAgentContainAccess(&slowAccess{acAccess: l.access, f: f})
	// Postgres keeps microseconds.
	l.clock = l.clock.Truncate(time.Second)
	return l, f
}

func (l *acLab) contained(a *acTenant, level string) uuid.UUID {
	l.t.Helper()
	req := services.AgentContainRequest{IdentityID: a.identity.String(), Level: level, Reason: "leaked"}
	if level == agentcontain.LevelWorkload {
		req.WorkloadIDs = []string{a.lambda.String()}
	}
	c, err := l.svc.Contain(context.Background(), a.g.ws, a.g.author, req)
	if err != nil {
		l.t.Fatal(err)
	}
	if got := l.run(a.g.ws, c.ID); got.State != agentcontain.StateContained {
		l.t.Fatalf("not contained: %s (%s)", got.State, got.StateReason)
	}
	return c.ID
}

func (l *acLab) askRelease(a *acTenant, id uuid.UUID) time.Time {
	l.t.Helper()
	if _, err := l.svc.Release(context.Background(), a.g.ws, a.g.author, id, services.AgentContainReleaseRequest{Reason: "rotated"}); err != nil {
		l.t.Fatal(err)
	}
	return l.clock
}

func (l *acLab) view(a *acTenant, id uuid.UUID) *services.AgentContainmentView {
	l.t.Helper()
	v, err := l.svc.Get(context.Background(), a.g.ws, id)
	if err != nil {
		l.t.Fatal(err)
	}
	return v
}

func wantAt(t *testing.T, what string, got *time.Time, want time.Time) {
	t.Helper()
	if got == nil || !got.Equal(want) {
		t.Errorf("%s is %v, want %v", what, got, want)
	}
}

func basisOf(s services.AgentContainmentStep) string {
	if s.RestoredAtBasis == nil {
		return ""
	}
	return *s.RestoredAtBasis
}

func TestContainTimesSlowProvider(t *testing.T) {
	const takes = 90 * time.Second
	l, _ := newSlowLab(t, takes)
	a := l.tenant("contain-times-slow")
	asked := l.clock
	id := l.contained(a, agentcontain.LevelWorkload)

	v := l.view(a, id)
	s := v.Steps[0]
	wantAt(t, "apply started", s.ApplyStartedAt, asked)
	wantAt(t, "applied_at", s.AppliedAt, asked.Add(takes))
	wantAt(t, "times.apply.requested_at", v.Times.Apply.RequestedAt, asked)
	wantAt(t, "times.apply.provider_confirmed_at", v.Times.Apply.ProviderConfirmedAt, asked.Add(takes))
	wantAt(t, "times.apply.completed_at", v.Times.Apply.CompletedAt, asked.Add(takes))
	if v.Times.Release != nil || s.RestoredAtBasis != nil {
		t.Fatalf("nothing was released yet: %+v", v.Times.Release)
	}

	released := l.askRelease(a, id)
	l.clock = l.clock.Add(10 * time.Second) // the job is claimed a little later
	started := l.clock
	if got := l.run(a.g.ws, id); got.State != agentcontain.StateReleased {
		t.Fatalf("release: %s (%s)", got.State, got.StateReason)
	}
	v = l.view(a, id)
	s = v.Steps[0]
	wantAt(t, "restore started", s.RestoreStartedAt, started)
	wantAt(t, "restored_at", s.RestoredAt, started.Add(takes))
	if basisOf(s) != services.RestoredAtConfirmed {
		t.Errorf("restored_at stands for %q", basisOf(s))
	}
	r := v.Times.Release
	wantAt(t, "times.release.requested_at", r.RequestedAt, released)
	wantAt(t, "times.release.started_at", r.StartedAt, started)
	wantAt(t, "times.release.provider_confirmed_at", r.ProviderConfirmedAt, started.Add(takes))
	wantAt(t, "times.release.completed_at", r.CompletedAt, started.Add(takes))
	if r.ProviderEventAt != nil {
		t.Errorf("no event was received, so AWS's own time is unknown: %v", r.ProviderEventAt)
	}

	// A record from before confirmations were kept: its time is returned as
	// it is, labelled as the start of the work, and confirms nothing.
	p3exec(t, l.db, `UPDATE agent_containment_step SET restored_at = ?, intent = intent - 'restore' WHERE containment_id = ?`, started, id)
	v = l.view(a, id)
	s = v.Steps[0]
	wantAt(t, "an older restored_at", s.RestoredAt, started)
	if basisOf(s) != services.RestoredAtWorkStarted || v.Times.Release.ProviderConfirmedAt != nil || v.Times.Release.CompletedAt == nil {
		t.Errorf("an older record: basis %q, times %+v", basisOf(s), v.Times.Release)
	}
}

func TestContainTimesPartialRestore(t *testing.T) {
	l, f := newSlowLab(t, time.Minute)
	a := l.tenant("contain-times-partial")
	id := l.contained(a, agentcontain.LevelIdentity)
	var deny string
	for _, s := range l.view(a, id).Steps {
		if s.Kind == agentcontain.StepIAMPolicy {
			deny = s.Target
		}
	}
	// Late enough that the session revocation is taken off with the deny.
	l.clock = l.clock.Add(48 * time.Hour)
	f.refuse = deny
	l.askRelease(a, id)
	l.l3Pass(a.g.ws)

	v := l.view(a, id)
	var first time.Time
	for _, s := range v.Steps {
		if s.Kind == agentcontain.StepSessionRevoke {
			if s.State != agentcontain.StepRestored || s.RestoredAt == nil {
				t.Fatalf("the revocation: %s %v", s.State, s.RestoredAt)
			}
			first = *s.RestoredAt
		} else if s.State != agentcontain.StepRestoreFailed || s.RestoredAt != nil || s.RestoredAtBasis != nil {
			t.Fatalf("the refused policy is not restored: %s %v", s.State, s.RestoredAt)
		}
	}
	if v.State != agentcontain.StateReleasing || v.ReleasedAt != nil || v.Times.Release.ProviderConfirmedAt != nil || v.Times.Release.CompletedAt != nil {
		t.Fatalf("one of two is back: %s, times %+v", v.State, v.Times.Release)
	}

	f.refuse = ""
	l.clock = l.clock.Add(10 * time.Minute)
	if got := l.run(a.g.ws, id); got.State != agentcontain.StateReleased {
		t.Fatalf("release: %s (%s)", got.State, got.StateReason)
	}
	v = l.view(a, id)
	for _, s := range v.Steps {
		if s.Kind == agentcontain.StepSessionRevoke {
			wantAt(t, "the first restore's time", s.RestoredAt, first)
		} else {
			wantAt(t, "times.release.provider_confirmed_at", v.Times.Release.ProviderConfirmedAt, *s.RestoredAt)
		}
	}
}

func TestContainTimesCrashBeforeTheRestoreIsRecorded(t *testing.T) {
	l, f := newSlowLab(t, 30*time.Second)
	a := l.tenant("contain-times-crash")
	id := l.contained(a, agentcontain.LevelWorkload)
	started := l.askRelease(a, id)
	f.crash["PutFunctionConcurrency"] = true
	l.l3Pass(a.g.ws)
	s := l.view(a, id).Steps[0]
	if s.State != agentcontain.StepRestoring || s.RestoredAt != nil {
		t.Fatalf("AWS changed and nothing recorded it: %s %v", s.State, s.RestoredAt)
	}
	wantAt(t, "restore started", s.RestoreStartedAt, started)

	l.clock = l.clock.Add(5 * time.Minute)
	retried := l.clock
	if got := l.run(a.g.ws, id); got.State != agentcontain.StateReleased || *l.fake.lambda[a.fnARN] != 7 {
		t.Fatalf("release: %s, concurrency %d", got.State, *l.fake.lambda[a.fnARN])
	}
	s = l.view(a, id).Steps[0]
	wantAt(t, "restore started after a retry", s.RestoreStartedAt, started)
	wantAt(t, "restored_at", s.RestoredAt, retried.Add(30*time.Second))
	confirmed := *s.RestoredAt

	// Another run changes nothing.
	writes := f.count("PutFunctionConcurrency")
	l.clock = l.clock.Add(time.Hour)
	p3exec(t, l.db, `INSERT INTO iga_gov_job (workspace_id, kind, subject_id, dedupe_key, status, run_after)
		VALUES (?, 'agent_contain', ?, ?, 'queued', now() - interval '1 hour') ON CONFLICT DO NOTHING`, a.g.ws, id, "agent_containment:"+id.String())
	l.run(a.g.ws, id)
	wantAt(t, "restored_at after another run", l.view(a, id).Steps[0].RestoredAt, confirmed)
	if n := f.count("PutFunctionConcurrency"); n != writes {
		t.Errorf("another run wrote to AWS: %d writes, want %d", n, writes)
	}
}

// AWS's own time for a change is its audit event, and only the one made by
// the account's enforcement role, in this stop's session, on this policy.
func TestContainTimesProviderEvent(t *testing.T) {
	l, _ := newSlowLab(t, time.Minute)
	a, b := l.tenant("contain-times-event"), l.tenant("contain-times-event-b")
	id := l.contained(a, agentcontain.LevelIdentity)
	l.clock = l.clock.Add(48 * time.Hour)
	l.askRelease(a, id)
	l.run(a.g.ws, id)
	v := l.view(a, id)
	var deny services.AgentContainmentStep
	for _, s := range v.Steps {
		if s.Kind == agentcontain.StepIAMPolicy {
			deny = s
		}
	}
	const role = "arn:aws:iam::111111111111:role/AuthSecEnforcement-x"
	at := deny.RestoredAt.Add(-20 * time.Second)
	event := func(ws uuid.UUID, eventID, issuer, session, policy, outcome string, when time.Time) {
		p3exec(t, l.db, `INSERT INTO agent_evidence_event (workspace_id, provider, source, event_id, event_time, event_source, event_name, outcome,
			raw_hash, body, session_issuer, session_name)
			VALUES (?, 'aws', 'aws_stream', ?, ?, 'iam.amazonaws.com', 'DetachRolePolicy', ?, repeat('a', 64),
			        jsonb_build_object('facts', jsonb_build_object('policy_arn', ?::text)), ?, ?)`, ws, eventID, when, outcome, policy, issuer, session)
	}
	session := awsenforce.DeploymentSessionName(id)
	event(a.g.ws, "other-role", "arn:aws:iam::111111111111:role/admin", session, deny.Target, "success", at.Add(-time.Minute))
	event(a.g.ws, "other-policy", role, session, deny.Target+"-other", "success", at.Add(-time.Minute))
	event(a.g.ws, "refused", role, session, deny.Target, "denied", at.Add(-time.Minute))
	event(b.g.ws, "other-workspace", role, session, deny.Target, "success", at.Add(-time.Minute))
	if got := l.view(a, id); got.Times.Release.ProviderEventAt != nil {
		t.Fatalf("none of these is AuthSec taking this policy off: %+v", got.Times.Release)
	}
	event(a.g.ws, "detach", role, session, deny.Target, "success", at)
	v = l.view(a, id)
	for _, s := range v.Steps {
		if s.ID == deny.ID && (s.RestoreEvent == nil || s.RestoreEvent.EventID != "detach") {
			t.Fatalf("the detach event: %+v", s.RestoreEvent)
		}
	}
	wantAt(t, "times.release.provider_event_at", v.Times.Release.ProviderEventAt, at)
}

// The events that end a stop name the identity the event that made it named.
func TestContainEventsNameTheirSubjectFromStartToEnd(t *testing.T) {
	l, _ := newSlowLab(t, 0)
	a := l.tenant("contain-event-names")
	id := l.contained(a, agentcontain.LevelIdentity)
	l.askRelease(a, id)
	l.run(a.g.ws, id)
	for _, name := range []string{services.GovEventContainmentRequested, services.GovEventContainmentContained,
		services.GovEventContainmentReleaseReq, services.GovEventContainmentStepRestored, services.GovEventContainmentReleased} {
		var rows []struct{ ARN, Level string }
		l.db.Raw(`SELECT payload->>'identity_arn' AS arn, payload->>'level' AS level FROM iga_gov_event
			WHERE workspace_id = ? AND event = ? AND payload->>'containment_id' = ?`, a.g.ws, name, id.String()).Scan(&rows)
		if len(rows) == 0 || rows[0].ARN != a.roleARN || rows[0].Level != agentcontain.LevelIdentity {
			t.Errorf("%s names %+v, want %s", name, rows, a.roleARN)
		}
	}
}
