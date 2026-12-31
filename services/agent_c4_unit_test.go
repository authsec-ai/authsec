package services

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

// SecOps C4 unit tests that need no database.

func c4intp(v int) *int { return &v }

func TestC4SettingsCoverEveryRule(t *testing.T) {
	s := DefaultAgentAlertSettings()
	for _, id := range detect.All {
		if d, ok := s.Detections[string(id)]; !ok || !d.Enabled {
			t.Errorf("%s missing or off by default", id)
		}
	}
	if d := s.Detections[string(detect.RRefusedSweep)]; d.N != 5 || d.Minutes != 10 {
		t.Errorf("R-REFUSED-SWEEP defaults %+v", d)
	}
	next, err := AgentAlertSettingsUpdate{Detections: map[string]*AgentAlertDetectionUpdate{
		string(detect.RSecretSweep): {N: c4intp(4), Minutes: c4intp(30)}}}.apply(s)
	if err != nil {
		t.Fatal(err)
	}
	cfg := next.DetectConfig()
	if th := cfg.Thresholds[detect.RSecretSweep]; th.N != 4 || th.Minutes != 30 {
		t.Errorf("thresholds %+v", cfg.Thresholds)
	}
	k := 2.0
	if _, err := (AgentAlertSettingsUpdate{Detections: map[string]*AgentAlertDetectionUpdate{
		string(detect.RSecretSweep): {K: &k}}}).apply(s); err == nil {
		t.Error("k on R-SECRET-SWEEP accepted")
	}
	if _, err := (AgentAlertSettingsUpdate{Detections: map[string]*AgentAlertDetectionUpdate{
		string(detect.RFastPivot): {Minutes: c4intp(61)}}}).apply(s); err == nil {
		t.Error("R-FAST-PIVOT minutes over 60 accepted")
	}
	if _, err := (AgentAlertSettingsUpdate{Detections: map[string]*AgentAlertDetectionUpdate{
		string(detect.RIndicator): {N: c4intp(2)}}}).apply(s); err == nil {
		t.Error("n on R-INDICATOR accepted")
	}
	if _, err := (AgentAlertSettingsUpdate{Detections: map[string]*AgentAlertDetectionUpdate{"D9": {}}}).apply(s); err == nil ||
		!strings.Contains(err.Error(), "R-GUARDDUTY") {
		t.Errorf("unknown detection: %v", err)
	}
}

func TestC4LooseningCoversRuleThresholds(t *testing.T) {
	cur := DefaultAgentAlertSettings()
	upd := func(id detect.ID, u AgentAlertDetectionUpdate) []string {
		next, err := AgentAlertSettingsUpdate{Detections: map[string]*AgentAlertDetectionUpdate{string(id): &u}}.apply(cur)
		if err != nil {
			t.Fatal(err)
		}
		return agentAlertLoosening(cur, next)
	}
	off := false
	cases := []struct {
		id    detect.ID
		u     AgentAlertDetectionUpdate
		loose bool
	}{
		{detect.RRefusedSweep, AgentAlertDetectionUpdate{N: c4intp(6)}, true},
		{detect.RRefusedSweep, AgentAlertDetectionUpdate{N: c4intp(4)}, false},
		{detect.RRefusedSweep, AgentAlertDetectionUpdate{Minutes: c4intp(5)}, true},
		{detect.RFastPivot, AgentAlertDetectionUpdate{Minutes: c4intp(1)}, true},
		{detect.RFastPivot, AgentAlertDetectionUpdate{Minutes: c4intp(5)}, false},
		{detect.RIndicator, AgentAlertDetectionUpdate{Enabled: &off}, true},
		{detect.RRhythm, AgentAlertDetectionUpdate{N: c4intp(5)}, true},
	}
	for _, c := range cases {
		if got := len(upd(c.id, c.u)) > 0; got != c.loose {
			t.Errorf("%s %+v: loosening %v, want %v", c.id, c.u, got, c.loose)
		}
	}
}

func TestC4UnresolvedPrincipalsAndTitles(t *testing.T) {
	ws := uuid.New()
	cases := []struct {
		e    agentruntime.Event
		key  string
		skip bool
	}{
		{agentruntime.Event{PrincipalType: "AWSService", InvokedBy: "lambda.amazonaws.com"}, "", true},
		{agentruntime.Event{PrincipalType: "Root", PrincipalARN: "arn:aws:iam::111111111111:root", AccessKeyID: "ASIAROOT"}, "root:111111111111", false},
		{agentruntime.Event{PrincipalType: "AWSAccount", PrincipalAccountID: "anonymous", AccountID: "111111111111"}, "anonymous:111111111111", false},
		{agentruntime.Event{PrincipalType: "IAMUser", PrincipalARN: "arn:aws:iam::111111111111:user/x"}, "arn:arn:aws:iam::111111111111:user/x", false},
		{agentruntime.Event{PrincipalType: "AssumedRole", SessionIssuerARN: "arn:aws:iam::999999999999:role/ext"}, "arn:arn:aws:iam::999999999999:role/ext", false},
		{agentruntime.Event{AccessKeyID: "AKIAEXAMPLE"}, "key:AKIAEXAMPLE", false},
	}
	for _, c := range cases {
		key, _, ok := unresolvedPrincipalKey(c.e)
		if ok == c.skip || key != c.key {
			t.Errorf("%+v: key %q ok %v", c.e, key, ok)
		}
	}
	a := unresolvedSubject(ws, uuid.Nil, "key:AKIAEXAMPLE", "access key AKIAEXAMPLE")
	b := unresolvedSubject(ws, uuid.New(), "key:AKIAEXAMPLE", "x")
	if a.IdentityID != b.IdentityID || a.IdentityID == uuid.Nil || a.Label != AgentAlertLabelUnresolved {
		t.Error("an unresolved principal's id is stable per workspace and key")
	}
	if c := unresolvedSubject(uuid.New(), uuid.Nil, "key:AKIAEXAMPLE", "x"); c.IdentityID == a.IdentityID {
		t.Error("another workspace's id must differ")
	}
	for in, want := range map[string]string{"": "identity", agentruntime.LabelPossibleAIWorkload: "identity",
		agentruntime.LabelAgent: "agent", AgentAlertLabelUnresolved: "unresolved"} {
		if got := storedSubjectLabel(in); got != want {
			t.Errorf("storedSubjectLabel(%q) = %q", in, got)
		}
	}
	sweep := detect.Finding{Detection: detect.RRefusedSweep,
		Detail: "attempted and refused on 4 distinct services within 5 minutes (iam, s3, ec2, kms; completed by kms:ListKeys)"}
	title := agentAlertTitle(agentTitleInput{Subject: agentruntime.Subject{Name: "ci-deployer"}, Finding: sweep,
		Event: agentruntime.Event{PrincipalType: "AssumedRole", SessionIssuerARN: "arn:aws:iam::111111111111:role/ci-deployer",
			EventSource: "kms.amazonaws.com", EventName: "ListKeys", ErrorCode: "AccessDenied", AuthorizationDenied: true}})
	if title != "Role `ci-deployer` (IAM role) was refused across 4 services in 5 minutes (iam, s3, ec2, kms), most recently `kms:ListKeys`" {
		t.Errorf("title %q", title)
	}
	if agentEvidenceResult(agentruntime.Event{ErrorCode: "AccessDenied", AuthorizationDenied: true}) != "attempted" ||
		agentEvidenceResult(agentruntime.Event{}) != "succeeded" || agentEvidenceResult(agentruntime.Event{EventType: "GuardDutyFinding"}) != "reported" {
		t.Error("agentEvidenceResult")
	}
}

func TestC4RuleCoverageStates(t *testing.T) {
	ok := needState{detect.CoverageAvailable, ""}
	f := ruleCoverageFacts{needs: map[string]needState{detect.NeedTrail: ok, detect.NeedReadOnly: ok, detect.NeedLogSearch: ok,
		detect.NeedCognito: ok, detect.NeedModelCalls: ok, detect.NeedGuardDuty: ok, detect.NeedSecretReads: ok,
		detect.NeedS3Data:    {detect.CoverageUnavailable, "no S3 data events"},
		detect.NeedAWSRanges: {detect.CoverageUnavailable, "not loaded"}}}
	m := ruleCoverageFrom(f, detect.CoverageDegraded, "stale")
	want := map[detect.ID]string{detect.D3: detect.CoverageAvailable, detect.RAnonS3: detect.CoverageUnavailable,
		detect.RWriteDelete: detect.CoverageUnavailable, detect.ROffAWSRoleCreds: detect.CoverageDegraded,
		detect.RIndicator: detect.CoverageDegraded, detect.RGuardDuty: detect.CoverageAvailable}
	for id, st := range want {
		if m[id].State != st {
			t.Errorf("%s: %s (%s), want %s", id, m[id].State, m[id].Reason, st)
		}
	}
	if !m[detect.RLogSecretSearch].Confirm || m[detect.RLogSecretSearch].Verification != "unverified" {
		t.Errorf("confirm row %+v", m[detect.RLogSecretSearch])
	}
	f.needs[detect.NeedTrail] = needState{detect.CoverageUnavailable, "no trail"}
	m = ruleCoverageFrom(f, detect.CoverageAvailable, "")
	for _, id := range detect.All {
		if id == detect.RGuardDuty {
			continue
		}
		if m[id].State != detect.CoverageUnavailable {
			t.Errorf("%s without a trail: %s", id, m[id].State)
		}
	}
}

func TestC4EvidenceRowIsTheRedactedRecord(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	e := agentruntime.Event{EventID: "ev1", EventTime: now.Add(-time.Second), EventSource: "s3.amazonaws.com", EventName: "PutObject",
		EventType: "AwsApiCall", PrincipalType: "IAMUser", PrincipalARN: "arn:aws:iam::111111111111:user/x", AccessKeyID: "AKIAEXAMPLE",
		SourceIP: "198.51.100.7", UserAgent: "curl/8 password=hunter2-c4", ErrorMessage: "hunter2-c4",
		RequestFacts: map[string]string{agentruntime.FactObjectKey: "a/wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "unlisted": "x"}}
	r, ok := evidenceRowOf(e, now, agentruntime.DeliveryTrailBackfill, uuid.Nil)
	if !ok {
		t.Fatal("refused")
	}
	if r.RawHash != agentruntime.RawHash([]byte(r.Body)) || !agentruntime.VerifyRecordHash([]byte(r.Body), r.RawHash) {
		t.Error("raw_hash must be sha256 over the stored (redacted) record")
	}
	for _, m := range []string{"hunter2-c4", "wJalrXUtnFEMI", "unlisted"} {
		if strings.Contains(r.Body, m) || strings.Contains(r.UserAgent, m) {
			t.Errorf("row keeps %q: %s", m, r.Body)
		}
	}
	if r.AccessKeyID != "AKIAEXAMPLE" || r.SourceIP != "198.51.100.7" || !strings.Contains(r.Body, `"producer":"trail_backfill"`) {
		t.Errorf("typed columns %+v", r)
	}
}

// "AWSAccount" is an anonymous caller, another account's principal or one of
// the account's own that AWS names no further: told apart by the account.
func TestActorKindOfAnUnresolvedAccountCaller(t *testing.T) {
	ws := uuid.New()
	const own, other = "111111111111", "222222222222"
	for name, c := range map[string]struct{ key, subject, resource, want, account string }{
		"another account":        {"account:" + other + ":AIDA1", "principal AIDA1 of account " + other, own, agentruntime.ActorOtherAccount, other},
		"the account itself":     {"account:" + own + ":AIDA1", "principal AIDA1 of account " + own, own, agentruntime.ActorThisAccount, ""},
		"not signed in":          {"anonymous:" + own, "anonymous caller (account " + own + ")", own, agentruntime.ActorAnonymous, ""},
		"a name that isn't true": {"account:" + other + ":AIDA1", "anonymous caller (account " + own + ")", own, agentruntime.ActorUnknown, ""},
	} {
		i := AgentCaseIdentity{IdentityID: unresolvedSubject(ws, uuid.Nil, c.key, "").IdentityID, SubjectName: c.subject,
			SubjectLabel: AgentAlertLabelUnresolved, PrincipalType: "AWSAccount", resourceAccount: c.resource}
		if i.setActorKind(ws); i.ActorKind != c.want || i.AccountID != c.account {
			t.Errorf("%s: %s %q, want %s %q", name, i.ActorKind, i.AccountID, c.want, c.account)
		}
	}
}
