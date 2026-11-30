package services

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/agentcontain"
)

// SecOps batch 3, a4-console second pass (SPEC-authsec-iga-backend.md §5.4
// items 2 and 7): the pure parts.

func a4Secret(t *testing.T) {
	t.Helper()
	prev := config.AppConfig
	config.AppConfig = &config.Config{JWTDefSecret: "a4-preview-test-secret"}
	t.Cleanup(func() { config.AppConfig = prev })
}

// Item 2 / DECISION A4-13: a revision verifies only for its own workspace,
// kind, subject and impact, until it expires; a malformed one is 400.
func TestA4PreviewRevisionSignAndCheck(t *testing.T) {
	a4Secret(t)
	ws, other := uuid.New(), uuid.New()
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	rev := SignPreview(ws, PreviewKindContainment, "subj", "digest", now)
	if rev == nil || rev.ExpiresAt != now.Add(PreviewRevisionTTL) {
		t.Fatalf("sign: %+v", rev)
	}
	check := func(ws uuid.UUID, kind, subj, digest string, at time.Time) string {
		t.Helper()
		st, err := CheckPreview(rev.Revision, ws, kind, subj, digest, at)
		if err != nil {
			t.Fatalf("check: %v", err)
		}
		return st
	}
	if st := check(ws, PreviewKindContainment, "subj", "digest", now.Add(time.Minute)); st != PreviewCurrent {
		t.Errorf("current: %q", st)
	}
	for name, st := range map[string]string{
		"impact":    check(ws, PreviewKindContainment, "subj", "digest2", now),
		"subject":   check(ws, PreviewKindContainment, "subj2", "digest", now),
		"kind":      check(ws, PreviewKindRemediation, "subj", "digest", now),
		"workspace": check(other, PreviewKindContainment, "subj", "digest", now),
	} {
		if st != PreviewChanged {
			t.Errorf("another %s: %q, want changed", name, st)
		}
	}
	if st := check(ws, PreviewKindContainment, "subj", "digest", now.Add(PreviewRevisionTTL+time.Second)); st != PreviewExpired {
		t.Errorf("expired: %q", st)
	}
	// A forged expiry breaks the MAC.
	forged := "pr1.9999999999." + rev.Revision[len("pr1.")+11:]
	if st, err := CheckPreview(forged, ws, PreviewKindContainment, "subj", "digest", now); err != nil || st != PreviewChanged {
		t.Errorf("forged expiry: %q %v", st, err)
	}
	for _, bad := range []string{"x", "pr1.", "pr1.abc.def", "pr1.123.!!!", "pr1.1.2.3"} {
		_, err := CheckPreview(bad, ws, PreviewKindContainment, "subj", "digest", now)
		var ge *GovError
		if !errors.As(err, &ge) || ge.Status != http.StatusBadRequest || ge.Code != GovCodePreviewRevisionInvalid {
			t.Errorf("%q: %v", bad, err)
		}
	}
	// No secret: no revision is issued (old behaviour), and none verifies.
	config.AppConfig = &config.Config{}
	t.Setenv("JWT_DEF_SECRET", "")
	if SignPreview(ws, PreviewKindContainment, "s", "d", now) != nil || PreviewRevisionsAvailable() {
		t.Error("no key: no revision")
	}
}

// DECISION A4-14: the stop digest moves with the impact, not with usage,
// messages or the policy names (which carry the containment id).
func TestA4ContainmentImpactDigest(t *testing.T) {
	w1, w2 := uuid.New(), uuid.New()
	base := func() *agentcontain.Preview {
		return &agentcontain.Preview{
			Subject:   agentcontain.Subject{ARN: "arn:aws:iam::1:role/r", UniqueID: "AROA1", Kind: "iam_role"},
			Workloads: []agentcontain.Workload{{ID: w1, Kind: "lambda", NativeID: "f1"}, {ID: w2, Kind: "lambda", NativeID: "f2"}},
			Levels: []agentcontain.LevelOption{{Level: "identity", Offered: true,
				Stops:       []agentcontain.WorkloadRef{{ID: w1}, {ID: w2}},
				SideEffects: []agentcontain.SideEffect{{Code: "shared_role", Message: "m"}},
				Steps:       []agentcontain.PlannedStep{{Kind: "iam_policy", Target: "AuthSecContain-AROA1-<id>"}}}},
			RecentServices: []agentcontain.ServiceUse{{Service: "s3", Calls: 1}},
		}
	}
	d := ContainmentImpactDigest(base())
	same := base()
	same.RecentServices = []agentcontain.ServiceUse{{Service: "s3", Calls: 99}}
	same.Levels[0].Steps[0].Target = "AuthSecContain-AROA1-1234abcd"
	same.Levels[0].SideEffects[0].Message = "other words"
	same.Workloads[0], same.Workloads[1] = same.Workloads[1], same.Workloads[0]
	if ContainmentImpactDigest(same) != d {
		t.Error("usage, messages, policy names or order changed the digest")
	}
	for name, mut := range map[string]func(p *agentcontain.Preview){
		"new workload": func(p *agentcontain.Preview) {
			p.Workloads = append(p.Workloads, agentcontain.Workload{ID: uuid.New()})
		},
		"not offered":   func(p *agentcontain.Preview) { p.Levels[0].Offered = false },
		"refusal":       func(p *agentcontain.Preview) { p.Refusals = []agentcontain.Refusal{{Code: "protected"}} },
		"side effect":   func(p *agentcontain.Preview) { p.Levels[0].SideEffects[0].Code = "keys_inactive" },
		"capability":    func(p *agentcontain.Preview) { p.Binding = true },
		"stops":         func(p *agentcontain.Preview) { p.Levels[0].Stops = p.Levels[0].Stops[:1] },
		"another level": func(p *agentcontain.Preview) { p.Levels = append(p.Levels, agentcontain.LevelOption{Level: "model"}) },
	} {
		p := base()
		mut(p)
		if ContainmentImpactDigest(p) == d {
			t.Errorf("%s did not change the digest", name)
		}
	}
	if containmentPreviewSubject(" ABC ", []string{w2.String(), w1.String(), "junk"}, "k") !=
		containmentPreviewSubject("abc", []string{w1.String(), w2.String()}, "k") {
		t.Error("the subject must not depend on order or junk ids")
	}
}

// Item 2 for fixes: only a write-mode draft (or failed run) has a revision.
func TestA4RemediationPreviewRevisionOnlyForDrafts(t *testing.T) {
	a4Secret(t)
	ws, now := uuid.New(), time.Now()
	v := &RemediationView{ID: uuid.New(), Mode: RemediationModeWrite, State: RemediationDraft}
	if RemediationPreviewRevision(ws, v, "hash", now) == nil {
		t.Fatal("a write-mode draft has a revision")
	}
	for _, x := range []RemediationView{{ID: v.ID, Mode: RemediationModePrepared, State: RemediationPrepared},
		{ID: v.ID, Mode: RemediationModeWrite, State: RemediationApplied}, {ID: v.ID, Mode: RemediationModeIaCPR, State: RemediationDraft}} {
		if RemediationPreviewRevision(ws, &x, "hash", now) != nil {
			t.Errorf("%s/%s must have no revision", x.Mode, x.State)
		}
	}
	if RemediationPreviewRevision(ws, v, "", now) != nil {
		t.Error("no plan, no revision")
	}
}

// Item 7 / DECISION A4-16: three parts, each its own status.
func TestA4StopStateThreeParts(t *testing.T) {
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	no := false
	r := AgentContainment{ID: uuid.New(), Level: agentcontain.LevelKey, Target: "AKIAEXAMPLE", State: agentcontain.StateContained,
		ContainedAt: &now, ProofState: agentcontain.ProofUnproven, ProofEvidenceIDs: []string{"ev1"}, IdentityARN: "arn:aws:iam::1:user/u"}
	scope := stopScopeOf(r)
	st := stopStateOf(r, scope, nil)
	if st.Effect.Status != StopEffectApplied || st.Proof.Status != ScopeInconclusive || !st.Proof.Scoped ||
		st.Proof.Operation == nil || *st.Proof.Operation != StopOpDeactivateKey || st.Proof.Rule == nil || *st.Proof.Rule != scope.VerifiedWhen ||
		len(st.Proof.EvidenceIDs) != 1 || st.Approval.Status != StopApprovalNone {
		t.Fatalf("key stop: %+v", st)
	}
	r.Effective = &no
	if st := stopStateOf(r, stopScopeOf(r), nil); st.Proof.Status != ScopeFailed {
		t.Errorf("a success after the stop: %s", st.Proof.Status)
	}
	// A level outside §7.1: not scoped, its own proof state, never a generic refusal rule.
	w := AgentContainment{Level: agentcontain.LevelWorkload, State: agentcontain.StatePartial, ProofState: agentcontain.ProofProven}
	if st := stopStateOf(w, stopScopeOf(w), nil); st.Proof.Scoped || st.Proof.Rule != nil || st.Proof.Status != ScopeVerified ||
		st.Effect.Status != StopEffectPartial {
		t.Errorf("workload stop: %+v", st)
	}
	// The approval follows the newest release request, independent of the others.
	rr := &AgentContainmentReleaseRequest{ID: uuid.New(), State: "pending", RequestedAt: now, BreakGlass: false}
	st = stopStateOf(r, scope, rr)
	if st.Approval.Status != "pending" || st.Approval.ReleaseRequestID == nil || *st.Approval.ReleaseRequestID != rr.ID ||
		st.Effect.Status != StopEffectApplied {
		t.Errorf("pending release: %+v", st.Approval)
	}
	for state, want := range map[string]string{agentcontain.StatePreviewed: StopEffectRequested, agentcontain.StateContaining: StopEffectApplying,
		agentcontain.StateFailed: StopEffectFailed, agentcontain.StateReleasing: StopEffectReleasing, agentcontain.StateReleased: StopEffectReleased} {
		if got := stopEffectOf(AgentContainment{State: state}).Status; got != want {
			t.Errorf("%s: %s, want %s", state, got, want)
		}
	}
}
