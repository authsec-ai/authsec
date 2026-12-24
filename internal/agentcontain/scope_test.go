package agentcontain

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/awsbroker"
)

// SecOps C7 (SPEC-authsec-iga-backend §7.1): a stop is proven only by
// evidence in its scope; an unrelated refusal (another key, another session,
// another action, an action already failing before) never proves it.

// priorTable is a PriorLookup over fixed answers, keyed by subject and action.
type priorTable map[string]Prior

func priorKey(s ProofSubject, source, name string) string {
	k := s.IdentityARN + "|" + s.AccessKeyID + "|" + s.SessionName + "|" + source + "|" + name
	if s.SessionCreatedAt != nil {
		k += "|" + s.SessionCreatedAt.UTC().Format(time.RFC3339)
	}
	return k
}

func (t priorTable) lookup(q PriorQuery) (Prior, bool, error) {
	p, ok := t[priorKey(q.Subject, q.EventSource, q.EventName)]
	if ok && !p.At.Before(q.Before) {
		return Prior{}, false, nil
	}
	return p, ok, nil
}

func TestProofAllowanceIsMeasuredSkewBounded(t *testing.T) {
	for _, tc := range []struct {
		ms   int64
		want time.Duration
	}{{-5000, VerifyGrace}, {0, VerifyGrace}, {int64(2 * time.Minute / time.Millisecond), VerifyGrace},
		{int64(17 * time.Minute / time.Millisecond), 17 * time.Minute}, {int64(5 * time.Hour / time.Millisecond), MaxProofAllowance}} {
		if got := ProofAllowance(tc.ms); got != tc.want {
			t.Errorf("ProofAllowance(%d) = %s, want %s", tc.ms, got, tc.want)
		}
	}
	c, _ := proofFixture()
	if !c.CutOff().Equal(c.ContainedAt.Add(VerifyGrace)) {
		t.Fatal("a stop without a recorded cutoff keeps the grace")
	}
	c.CutoffAt = c.ContainedAt.Add(17 * time.Minute)
	if !c.CutOff().Equal(c.CutoffAt) {
		t.Fatal("the recorded cutoff (measured skew) wins")
	}
}

func TestClassifyRefusal(t *testing.T) {
	ours := "AuthSecContain-AROAX-0b9c6c2e"
	for _, tc := range []struct{ msg, want string }{
		{denyMsg(ours), RefusalNamedOurs},
		{denyMsg(ours + "x"), RefusalNamedOther},
		{"... with an explicit deny in an identity-based policy: arn:aws:iam::111111111111:policy/customer-deny", RefusalNamedOther},
		{"User: x is not authorized to perform: s3:GetObject with an explicit deny in an identity-based policy", RefusalExplicitDeny},
		{"User: x is not authorized to perform: s3:GetObject with an explicit deny in a service control policy", RefusalOtherControl},
		{"... because no permissions boundary allows the s3:GetObject action", RefusalOtherControl},
		{"... with an explicit deny in a resource-based policy", RefusalOtherControl},
		{"User: x is not authorized to perform: s3:GetObject because no identity-based policy allows the s3:GetObject action", RefusalImplicit},
		{"Access Denied", RefusalNotReported},
		{"", RefusalNotReported},
	} {
		if got, _ := ClassifyRefusal(tc.msg, []string{ours}); got != tc.want {
			t.Errorf("%q: %s, want %s", tc.msg, got, tc.want)
		}
	}
}

// scopedFixture: an identity stop on a role and an event builder.
func scopedFixture(level string) (Contained, func(id string, tm time.Time, errCode, msg string) agentruntime.Event) {
	c, ev := proofFixture()
	c.Level = level
	c.IssuedBefore = c.ContainedAt.Add(-2 * time.Minute).Truncate(time.Second)
	exp := c.IssuedBefore.Add(13 * time.Hour)
	c.TokenExpiry = &exp
	return c, ev
}

func TestScopedProofIdentityNeedsEarlierSuccessOfTheAction(t *testing.T) {
	c, ev := scopedFixture(LevelIdentity)
	name := ContainPolicyName(c.UniqueID, c.ID)
	before := c.IssuedBefore.Add(-time.Hour)
	subj := ProofSubject{IdentityARN: c.IdentityARN}
	prior := priorTable{
		priorKey(subj, "s3.amazonaws.com", "GetObject"):  {EventID: "ok-before", At: before, Outcome: "success"},
		priorKey(subj, "s3.amazonaws.com", "PutObject"):  {EventID: "put-refused-before", At: before, Outcome: "denied"},
		priorKey(subj, "iam.amazonaws.com", "ListUsers"): {EventID: "iam-ok-before", At: before, Outcome: "success"},
	}
	after := c.CutOff().Add(time.Minute)

	// Named policy + the action succeeded before: proven, citing both events.
	p, _, err := ScopedProof(c, []agentruntime.Event{ev("deny-named", after, "AccessDenied", denyMsg(name))}, prior.lookup)
	if err != nil || p == nil || p.Basis != BasisNamedPolicy || p.PriorEventID != "ok-before" ||
		len(p.EvidenceIDs) != 2 || p.EvidenceIDs[0] != "deny-named" || p.EvidenceIDs[1] != "ok-before" {
		t.Fatalf("named refusal of an action that succeeded before: %+v %v", p, err)
	}
	// C7-3 reverted: a refusal from the right scope, of an action that
	// succeeded before, that reports an unnamed explicit deny or no reason is
	// evidence ("refused, policy not named"), never proof.
	for _, tc := range []struct{ id, msg, class string }{
		{"deny-bare", "Access Denied", RefusalNotReported},
		{"deny-unnamed", "User: x is not authorized to perform: s3:GetObject with an explicit deny in an identity-based policy", RefusalExplicitDeny},
	} {
		p, rej, err := ScopedProof(c, []agentruntime.Event{ev(tc.id, after, "AccessDenied", tc.msg)}, prior.lookup)
		if err != nil || p != nil || len(rej) != 1 || rej[0].EventID != tc.id || rej[0].Why != RejectPolicyNotNamed+":"+tc.class {
			t.Fatalf("%s: never proof, recorded as policy not named: %+v %+v %v", tc.id, p, rej, err)
		}
	}
	// ...and a later refusal naming the policy still proves it.
	if p, _, _ := ScopedProof(c, []agentruntime.Event{ev("deny-bare", after, "AccessDenied", "Access Denied"),
		ev("deny-named-later", after.Add(time.Minute), "AccessDenied", denyMsg(name))}, prior.lookup); p == nil || p.EventID != "deny-named-later" {
		t.Fatalf("the named refusal after an unnamed one proves it: %+v", p)
	}

	unrelated := []struct {
		e    agentruntime.Event
		want string
	}{}
	add := func(e agentruntime.Event, want string) {
		unrelated = append(unrelated, struct {
			e    agentruntime.Event
			want string
		}{e, want})
	}
	// Another action (never performed before).
	other := ev("other-action", after, "AccessDenied", denyMsg(name))
	other.EventName = "DeleteObject"
	add(other, RejectNoPrior)
	// An action already failing before the stop.
	failing := ev("failing", after, "AccessDenied", denyMsg(name))
	failing.EventName = "PutObject"
	add(failing, RejectFailingBefore)
	// A refusal naming another policy / an implicit deny / an SCP.
	add(ev("other-policy", after, "AccessDenied", denyMsg("customer-deny")), RejectClass+":"+RefusalNamedOther)
	add(ev("implicit", after, "AccessDenied", "User: x is not authorized to perform: s3:GetObject because no identity-based policy allows the s3:GetObject action"),
		RejectClass+":"+RefusalImplicit)
	add(ev("scp", after, "AccessDenied", "with an explicit deny in a service control policy"), RejectClass+":"+RefusalOtherControl)
	// Inside the skew allowance.
	add(ev("early", c.CutOff(), "AccessDenied", denyMsg(name)), RejectBeforeCutoff)
	for _, u := range unrelated {
		p, rej, err := ScopedProof(c, []agentruntime.Event{u.e}, prior.lookup)
		if err != nil || p != nil {
			t.Errorf("%s must not prove the stop: %+v %v", u.e.EventID, p, err)
			continue
		}
		if len(rej) != 1 || rej[0].Why != u.want {
			t.Errorf("%s: rejected %+v, want %s", u.e.EventID, rej, u.want)
		}
	}
	// Another role's refusal is not even considered.
	re := ev("other-role", after, "AccessDenied", denyMsg(name))
	re.SessionIssuerARN = "arn:aws:iam::111111111111:role/other"
	if p, rej, _ := ScopedProof(c, []agentruntime.Event{re}, prior.lookup); p != nil || len(rej) != 0 {
		t.Fatalf("another role: %+v %+v", p, rej)
	}
	// A call AWS cannot deny (GetCallerIdentity) is out of scope.
	gci := ev("gci", after, "AccessDenied", "Access Denied")
	gci.EventSource, gci.EventName = "sts.amazonaws.com", "GetCallerIdentity"
	if p, _, _ := ScopedProof(c, []agentruntime.Event{gci}, prior.lookup); p != nil {
		t.Fatalf("deny-immune call: %+v", p)
	}
	// A lookup failure sets the refusal aside (fail closed) and is reported.
	boom := func(PriorQuery) (Prior, bool, error) { return Prior{}, false, errors.New("db down") }
	if p, rej, err := ScopedProof(c, []agentruntime.Event{ev("x", after, "AccessDenied", denyMsg(name))}, boom); p != nil || err == nil ||
		len(rej) != 1 || rej[0].Why != RejectPriorUnreadable {
		t.Fatalf("lookup error: %+v %+v %v", p, rej, err)
	}
	// The earliest proving refusal wins, among unrelated ones.
	p, _, _ = ScopedProof(c, []agentruntime.Event{ev("deny-late", after.Add(time.Hour), "AccessDenied", denyMsg(name)), failing,
		ev("deny-first", after, "AccessDenied", denyMsg(name))}, prior.lookup)
	if p == nil || p.EventID != "deny-first" {
		t.Fatalf("earliest proving refusal: %+v", p)
	}
}

func TestScopedProofSessionsBeforeNeedsThatSession(t *testing.T) {
	c, ev := scopedFixture(LevelSessionsBefore)
	name := RevokePolicyName(c.UniqueID, c.ID)
	issuedOld := c.IssuedBefore.Add(-3 * time.Hour)
	issuedNew := c.IssuedBefore.Add(time.Second)
	sess := func(id string, tm time.Time, key string, issued time.Time, errCode, msg string) agentruntime.Event {
		e := ev(id, tm, errCode, msg)
		e.AccessKeyID, e.SessionCreatedAt, e.SessionName = key, &issued, "s-"+key
		return e
	}
	before := c.IssuedBefore.Add(-time.Hour)
	prior := priorTable{
		priorKey(ProofSubject{IdentityARN: c.IdentityARN, AccessKeyID: "ASIAOLDSESSION"}, "s3.amazonaws.com", "GetObject"): {EventID: "old-ok", At: before, Outcome: "success"},
		// The identity did ListBuckets before, but from another session.
		priorKey(ProofSubject{IdentityARN: c.IdentityARN, AccessKeyID: "ASIAOTHERSESSION"}, "s3.amazonaws.com", "ListBuckets"): {EventID: "other-ok", At: before, Outcome: "success"},
	}
	after := c.CutOff().Add(time.Minute)
	if ok, _ := c.Unverifiable(); ok {
		t.Fatal("a sessions_before stop can be proven")
	}
	p, _, err := ScopedProof(c, []agentruntime.Event{sess("old-denied", after, "ASIAOLDSESSION", issuedOld, "AccessDenied", denyMsg(name))}, prior.lookup)
	if err != nil || p == nil || p.PriorEventID != "old-ok" || p.Basis != BasisNamedPolicy {
		t.Fatalf("a session issued before T refused for an action it did before: %+v %v", p, err)
	}
	for _, tc := range []struct {
		e    agentruntime.Event
		want string
	}{
		// A session issued after T is not refused by the stop: out of scope.
		{sess("new-denied", after, "ASIANEWSESSION", issuedNew, "AccessDenied", denyMsg(name)), RejectOutOfScope},
		// The same identity did the action before, but in another session.
		{func() agentruntime.Event {
			e := sess("old-listbuckets", after, "ASIAOLDSESSION", issuedOld, "AccessDenied", denyMsg(name))
			e.EventName = "ListBuckets"
			return e
		}(), RejectNoPrior},
	} {
		if p, rej, _ := ScopedProof(c, []agentruntime.Event{tc.e}, prior.lookup); p != nil || len(rej) != 1 || rej[0].Why != tc.want {
			t.Errorf("%s: proof %+v rejected %+v, want %s", tc.e.EventID, p, rej, tc.want)
		}
	}
	// A long-term key call carries no session issue time: out of scope.
	lt := ev("long-term", after, "AccessDenied", denyMsg(name))
	lt.AccessKeyID = "AKIALONGTERM"
	if p, _, _ := ScopedProof(c, []agentruntime.Event{lt}, prior.lookup); p != nil {
		t.Fatalf("long-term key: %+v", p)
	}
	// Late: a session issued between T and contained_at is not refused by
	// the policy, so its success is not evidence the stop failed.
	mid := c.IssuedBefore.Add(30 * time.Second)
	if late := Late(c, []agentruntime.Event{sess("mid-ok", after, "ASIAMID", mid, "", "")}); len(late) != 0 {
		t.Fatalf("a session issued after T: %+v", late)
	}
	if late := Late(c, []agentruntime.Event{sess("old-ok-late", after, "ASIAOLDSESSION", issuedOld, "", "")}); len(late) != 1 {
		t.Fatalf("an old session still working is evidence the stop failed: %+v", late)
	}
}

func TestScopedWindows(t *testing.T) {
	c, _ := scopedFixture(LevelSessionsBefore)
	if !c.WindowEnd().Equal(*c.TokenExpiry) {
		t.Fatalf("sessions_before waits until token_expiry_at: %s", c.WindowEnd())
	}
	if got, _, _ := Pending(c, c.ContainedAt.Add(VerifyGiveUp-time.Minute)); got != PendingWait && c.TokenExpiry.After(c.ContainedAt.Add(VerifyGiveUp)) {
		t.Fatal("waits")
	}
	if got, final, _ := Pending(c, c.TokenExpiry.Add(time.Second)); got != PendingUnverifiable || final {
		t.Fatalf("after token_expiry_at: inconclusive (not final): %s %v", got, final)
	}
	if got, _, _ := Pending(c, c.TokenExpiry.Add(-time.Second)); got != PendingWait {
		t.Fatalf("before token_expiry_at: wait, got %s", got)
	}
	k, _ := scopedFixture(LevelKey)
	k.Target = "AKIALEAKED"
	if got, final, _ := Pending(k, k.CutOff().Add(time.Minute)); got != PendingWait || final {
		t.Fatalf("a key stop is proven by read-back, not declared unverifiable at the cutoff: %s %v", got, final)
	}
	if got, final, _ := Pending(k, k.ContainedAt.Add(VerifyGiveUp)); got != PendingUnverifiable || final {
		t.Fatalf("a key stop without a proving read-back is inconclusive after the window: %s %v", got, final)
	}
}

func TestKeyReadbackProof(t *testing.T) {
	from := time.Date(2026, 11, 5, 10, 5, 0, 0, time.UTC)
	ok := KeyReadback{At: from.Add(10 * time.Minute), Holds: true, From: from, Covered: true}
	if proven, why := KeyReadbackProof(ok); !proven {
		t.Fatalf("holding read-back, covered, no success: %s", why)
	}
	for name, r := range map[string]KeyReadback{
		"not inactive": {At: ok.At, Holds: false, From: from, Covered: true},
		"too early":    {At: from, Holds: true, From: from, Covered: true},
		"success":      {At: ok.At, Holds: true, From: from, Covered: true, Successes: 1},
		"not covered":  {At: ok.At, Holds: true, From: from, Covered: false},
	} {
		if proven, why := KeyReadbackProof(r); proven || why == "" {
			t.Errorf("%s: proven=%v %q", name, proven, why)
		}
	}
	// Key scope: only calls signed by that key.
	c, ev := scopedFixture(LevelKey)
	c.Target = "AKIALEAKED"
	c.IdentityARN = "arn:aws:iam::111111111111:user/bot"
	user := func(id, key string) agentruntime.Event {
		e := ev(id, c.CutOff().Add(time.Minute), "", "")
		e.SessionIssuerARN, e.SessionIssuerPrincipalID = "", ""
		e.PrincipalType, e.PrincipalARN, e.PrincipalID, e.AccessKeyID = "IAMUser", c.IdentityARN, c.UniqueID, key
		return e
	}
	if !c.ScopeCovers(user("k", "AKIALEAKED")) || c.ScopeCovers(user("o", "AKIAOTHER")) {
		t.Fatal("the key scope is the key")
	}
	if late := Late(c, []agentruntime.Event{user("other-key-ok", "AKIAOTHER")}); len(late) != 0 {
		t.Fatalf("another key's success says nothing about this stop: %+v", late)
	}
	if late := Late(c, []agentruntime.Event{user("key-ok", "AKIALEAKED")}); len(late) != 1 {
		t.Fatalf("a success signed by the key after the cutoff: the stop failed: %+v", late)
	}
}

func TestScopedProofModelLevel(t *testing.T) {
	c, ev := scopedFixture(LevelModel)
	name := ContainPolicyName(c.UniqueID, c.ID)
	conv := ev("conv", c.CutOff().Add(time.Minute), "AccessDeniedException", denyMsg(name))
	conv.EventSource, conv.EventName, conv.AuthorizationDenied = agentruntime.SourceBedrock, "Converse", true
	subj := ProofSubject{IdentityARN: c.IdentityARN}
	if p, rej, _ := ScopedProof(c, []agentruntime.Event{conv}, priorTable{}.lookup); p != nil || len(rej) != 1 || rej[0].Why != RejectNoPrior {
		t.Fatalf("no earlier success of the model call: not proof: %+v %+v", p, rej)
	}
	failing := priorTable{priorKey(subj, agentruntime.SourceBedrock, "Converse"): {EventID: "conv-denied-before", At: c.IssuedBefore.Add(-time.Hour), Outcome: "denied"}}
	if p, rej, _ := ScopedProof(c, []agentruntime.Event{conv}, failing.lookup); p != nil || len(rej) != 1 || rej[0].Why != RejectFailingBefore {
		t.Fatalf("a model call already refused before the stop never counts: %+v %+v", p, rej)
	}
	ok := priorTable{priorKey(subj, agentruntime.SourceBedrock, "Converse"): {EventID: "conv-ok-before", At: c.IssuedBefore.Add(-time.Hour), Outcome: "success"}}
	if p, _, _ := ScopedProof(c, []agentruntime.Event{conv}, ok.lookup); p == nil || p.PriorEventID != "conv-ok-before" || len(p.EvidenceIDs) != 2 {
		t.Fatalf("the earlier success is cited: %+v", p)
	}
	// A refused non-model call is outside the model stop's scope.
	s3 := ev("s3", c.CutOff().Add(time.Minute), "AccessDenied", denyMsg(name))
	if p, rej, _ := ScopedProof(c, []agentruntime.Event{s3}, ok.lookup); p != nil || len(rej) != 1 || rej[0].Why != RejectOutOfScope {
		t.Fatalf("a refused S3 call does not prove a model stop: %+v %+v", p, rej)
	}
}

func TestScopedProofSourceIdentityNeedsTheAgentsSession(t *testing.T) {
	c, ev := scopedFixture(LevelSourceIdentity)
	c.Target = "agent-7"
	name := ContainPolicyName(c.UniqueID, c.ID)
	prior := priorTable{priorKey(ProofSubject{IdentityARN: c.IdentityARN}, "s3.amazonaws.com", "GetObject"): {EventID: "ok-before", At: c.IssuedBefore.Add(-time.Hour), Outcome: "success"}}
	after := c.CutOff().Add(time.Minute)
	// The same role WITHOUT the agent's SourceIdentity (another workload, a
	// session opened another way): outside the scope, even naming the policy.
	plain := ev("role-no-source", after, "AccessDenied", denyMsg(name))
	if p, rej, _ := ScopedProof(c, []agentruntime.Event{plain}, prior.lookup); p != nil || len(rej) != 1 || rej[0].Why != RejectOutOfScope {
		t.Fatalf("a refusal of the role without the agent's SourceIdentity: %+v %+v", p, rej)
	}
	otherAgent := ev("other-agent", after, "AccessDenied", denyMsg(name))
	otherAgent.SourceIdentity = awsbroker.BrokerSourceIdentity("0b9c6c2e-1111-4222-8333-444455556666", "agent-8")
	if p, _, _ := ScopedProof(c, []agentruntime.Event{otherAgent}, prior.lookup); p != nil {
		t.Fatalf("another agent's session: %+v", p)
	}
	mine := ev("agent-session", after, "AccessDenied", denyMsg(name))
	mine.SourceIdentity = awsbroker.BrokerSourceIdentity("0b9c6c2e-1111-4222-8333-444455556666", "agent-7")
	if p, _, _ := ScopedProof(c, []agentruntime.Event{mine}, prior.lookup); p == nil || p.EventID != "agent-session" {
		t.Fatalf("the agent's session refused naming the policy proves it: %+v", p)
	}
}

func TestScopedProofChainAssumer(t *testing.T) {
	c, ev := scopedFixture(LevelChain)
	c.Assumers = []Assumer{{ARN: "arn:aws:iam::111111111111:role/caller", UniqueID: "AROACALLER0000000001", Enforceable: true}}
	pol := ChainPolicyName("AROACALLER0000000001", c.ID)
	caller := ProofSubject{IdentityARN: "arn:aws:iam::111111111111:role/caller"}
	prior := priorTable{priorKey(caller, "sts.amazonaws.com", "AssumeRole"): {EventID: "assume-ok-before", At: c.IssuedBefore.Add(-time.Hour), Outcome: "success"}}
	assume := func(id, role string) agentruntime.Event {
		e := ev(id, c.CutOff().Add(time.Minute), "AccessDenied", denyMsg(pol))
		e.SessionIssuerARN, e.SessionIssuerPrincipalID = "arn:aws:iam::111111111111:role/caller", "AROACALLER0000000001"
		e.EventSource, e.EventName = "sts.amazonaws.com", "AssumeRole"
		e.RequestFacts = map[string]string{agentruntime.FactRoleARN: role}
		return e
	}
	if p, rej, _ := ScopedProof(c, []agentruntime.Event{assume("other-role", "arn:aws:iam::111111111111:role/unrelated")}, prior.lookup); p != nil ||
		len(rej) != 1 || rej[0].Why != RejectOutOfScope {
		t.Fatalf("the assumer refused on another role: %+v %+v", p, rej)
	}
	if p, _, _ := ScopedProof(c, []agentruntime.Event{assume("on-role", c.IdentityARN)}, prior.lookup); p == nil || p.Policy != pol {
		t.Fatalf("the assumer refused AssumeRole on the role naming the chain deny: %+v", p)
	}
}

// AS-405: a DynamoDB GetItem refusal delivered as a CloudTrail DATA event
// keeps what the proof needs (the error message naming the policy, the
// session, the table) and counts under the same rule: it proves an older
// sessions stop when it names the stop's policy and the session's GetItem
// succeeded before; not naming the policy leaves it unproven.
func TestScopedProofDataEventRefusal(t *testing.T) {
	c, _ := scopedFixture(LevelSessionsBefore)
	name := RevokePolicyName(c.UniqueID, c.ID)
	issued := c.IssuedBefore.Add(-3 * time.Hour)
	rec := func(id string, at time.Time, errCode, msg string) agentruntime.Event {
		raw := `{"eventVersion":"1.09","eventID":"` + id + `","eventTime":"` + at.UTC().Format(time.RFC3339) + `",` +
			`"eventSource":"dynamodb.amazonaws.com","eventName":"GetItem","eventType":"AwsApiCall","eventCategory":"Data","readOnly":true,` +
			`"recipientAccountId":"111111111111","awsRegion":"us-east-1",` +
			`"userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::111111111111:assumed-role/agent-role/orders-fn",` +
			`"principalId":"` + c.UniqueID + `:orders-fn","accountId":"111111111111","accessKeyId":"ASIADATASESSION00001",` +
			`"sessionContext":{"attributes":{"creationDate":"` + issued.UTC().Format(time.RFC3339) + `"},` +
			`"sessionIssuer":{"type":"Role","arn":"` + c.IdentityARN + `","principalId":"` + c.UniqueID + `"}}},` +
			`"resources":[{"accountId":"111111111111","type":"AWS::DynamoDB::Table","ARN":"arn:aws:dynamodb:us-east-1:111111111111:table/orders"}]`
		if errCode != "" {
			raw += `,"errorCode":"` + errCode + `","errorMessage":"` + msg + `"`
		}
		e, err := agentruntime.ParseCloudTrailRecord([]byte(raw + `}`))
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	after := c.CutOff().Add(time.Minute)
	named := rec("ddb-named", after, "AccessDeniedException",
		"User: arn:aws:sts::111111111111:assumed-role/agent-role/orders-fn is not authorized to perform: dynamodb:GetItem on resource: "+
			"arn:aws:dynamodb:us-east-1:111111111111:table/orders with an explicit deny in an identity-based policy: arn:aws:iam::111111111111:policy/authsec/"+name)
	if !named.AuthorizationDenied || named.EventCategory != "Data" || !named.IsAPICall() || named.ErrorMessage == "" ||
		named.SessionCreatedAt == nil || len(named.Resources) != 1 || !c.ScopeCovers(named) {
		t.Fatalf("the parser keeps what the proof needs for a data event: %+v", named)
	}
	before := c.IssuedBefore.Add(-time.Hour)
	subj := c.SubjectOf(named)
	prior := priorTable{priorKey(subj, "dynamodb.amazonaws.com", "GetItem"): {EventID: "ddb-ok-before", At: before, Outcome: "success"}}
	p, _, err := ScopedProof(c, []agentruntime.Event{named}, prior.lookup)
	if err != nil || p == nil || p.Basis != BasisNamedPolicy || p.PriorEventID != "ddb-ok-before" || p.EventSource != "dynamodb.amazonaws.com" {
		t.Fatalf("a data-event refusal naming the stop's policy proves it: %+v %v", p, err)
	}
	unnamed := rec("ddb-unnamed", after, "AccessDeniedException",
		"User: x is not authorized to perform: dynamodb:GetItem with an explicit deny in an identity-based policy")
	p, rej, err := ScopedProof(c, []agentruntime.Event{unnamed}, prior.lookup)
	if err != nil || p != nil || len(rej) != 1 || rej[0].Why != RejectPolicyNotNamed+":"+RefusalExplicitDeny {
		t.Fatalf("not naming the policy leaves it unproven: %+v %+v %v", p, rej, err)
	}
	// Without the earlier success (data events were not delivered before),
	// the same named refusal proves nothing.
	if p, rej, _ := ScopedProof(c, []agentruntime.Event{named}, priorTable{}.lookup); p != nil || len(rej) != 1 || rej[0].Why != RejectNoPrior {
		t.Fatalf("no earlier success: not proof: %+v %+v", p, rej)
	}
}

// AS-405: a scope with no action it last performed successfully before the
// stop cannot be proven by any refusal: cannot_verify's reason, the actions
// and what would make it verifiable. An observable scope says nothing more.
func TestJudgeScopeObservability(t *testing.T) {
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	before, from := now.Add(-time.Hour), now.Add(-31*24*time.Hour)
	if o := JudgeScopeObservability(1, nil, before, from, now); !o.Observable || o.ReasonCode != "" || len(o.Needs) != 0 {
		t.Fatalf("observable: %+v", o)
	}
	o := JudgeScopeObservability(0, nil, before, from, now)
	if o.Observable || o.ReasonCode != ReasonScopeNotObservable || len(o.Actions) != 0 ||
		len(o.Needs) != 2 || o.Needs[0] != NeedDataEvents || o.Needs[1] != NeedManagementCall ||
		!strings.Contains(o.Explanation, "No call by this scope was recorded at all") {
		t.Fatalf("only data-plane history: not observable: %+v", o)
	}
	o = JudgeScopeObservability(0, []ScopeAction{
		{EventSource: "dynamodb.amazonaws.com", EventName: "ListTables", Category: "Management", LastOutcome: "denied", Why: ActionLastNotSuccess},
		{EventSource: "dynamodb.amazonaws.com", EventName: "GetItem", Category: "Data", LastOutcome: "denied", Why: ActionRefusedNeverSucceeded},
		{EventSource: "dynamodb.amazonaws.com", EventName: "GetItem", Category: "Data", LastOutcome: "denied", Why: ActionRefusedNeverSucceeded},
	}, before, from, now)
	if len(o.Actions) != 2 || o.Actions[0].EventName != "GetItem" || !o.Actions[0].DataEvent || o.Actions[1].DataEvent ||
		!strings.Contains(o.Explanation, "never seen succeeding before it: dynamodb:GetItem") ||
		!strings.Contains(o.Explanation, "Already refused or failing before the stop: dynamodb:ListTables") {
		t.Fatalf("names each action once, data events marked: %+v", o)
	}
}
