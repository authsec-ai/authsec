package detect

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// SecOps C4 rules: each fires on its pattern and stays quiet next to it.

var c4Now = time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)

// settled is a baseline out of its learning period.
func settled() *Baseline { return NewBaseline(c4Now.Add(-72 * time.Hour)) }

func cev(src, name string, at time.Time) agentruntime.Event {
	return agentruntime.Event{EventID: src + name + at.String(), EventTime: at, EventSource: src, EventName: name,
		EventType: "AwsApiCall", AccountID: "111111111111", Region: "us-east-1", SourceIP: "198.51.100.7",
		UserAgent: "aws-cli/2.15.0", PrincipalType: "IAMUser", PrincipalARN: "arn:aws:iam::111111111111:user/u",
		PrincipalAccountID: "111111111111", AccessKeyID: "AKIAEXAMPLEKEY000001"}
}

func cdenied(e agentruntime.Event) agentruntime.Event {
	e.ErrorCode, e.AuthorizationDenied = "AccessDenied", true
	return e
}

func cfacts(e agentruntime.Event, kv ...string) agentruntime.Event {
	m := map[string]string{}
	for k, v := range e.RequestFacts {
		m[k] = v
	}
	e.RequestFacts = m
	for i := 0; i+1 < len(kv); i += 2 {
		e.RequestFacts[kv[i]] = kv[i+1]
	}
	return e
}

func chas(fs []Finding, id ID) bool {
	for _, f := range fs {
		if f.Detection == id {
			return true
		}
	}
	return false
}

func crun(b *Baseline, x EvalContext, evs ...agentruntime.Event) []Finding {
	var out []Finding
	for _, e := range evs {
		out = append(out, EvaluateCtx(DefaultConfig(), b, e, c4Now, x)...)
	}
	return out
}

func TestC4AIOnlyRulesAndEveryPrincipal(t *testing.T) {
	read := cev("secretsmanager.amazonaws.com", "GetSecretValue", c4Now)
	// N1-5: D1 runs for every principal (§6.5.1).
	if fs := crun(settled(), EvalContext{AI: false}, read); !chas(fs, D1) {
		t.Error("D1 did not fire for a principal that is not AI-labelled")
	}
	if fs := crun(settled(), EvalContext{AI: true}, read); !chas(fs, D1) {
		t.Error("D1 did not fire for an AI subject")
	}
	key := cev("iam.amazonaws.com", "CreateAccessKey", c4Now)
	if fs := crun(settled(), EvalContext{}, key); !chas(fs, D2) {
		t.Error("D2 must run for every principal")
	}
	// The roles AuthSec writes with (remediation rotates keys, enforcement
	// attaches policies) raise nothing for their writes (OwnExpected); a
	// read-only own role doing the same is outside its design and alerts.
	if fs := crun(settled(), EvalContext{AuthSecOwn: true, AuthSecActuator: true}, key, cev("iam.amazonaws.com", "AttachRolePolicy", c4Now)); len(fs) != 0 {
		t.Errorf("AuthSec's own role raised %v", fs)
	}
	if fs := crun(settled(), EvalContext{AuthSecOwn: true}, key); !chas(fs, D2) || !strings.HasPrefix(fs[0].Detail, OwnUnexpectedDetail) {
		t.Errorf("a read-only own role creating a key: %v", fs)
	}
}

func TestC4WidenedD2D3(t *testing.T) {
	unauth := cfacts(cev("cognito-identity.amazonaws.com", "GetCredentialsForIdentity", c4Now), agentruntime.FactCognitoLogins, "false")
	if !chas(crun(settled(), EvalContext{}, unauth), D2) {
		t.Error("D2: unauthenticated Cognito credentials")
	}
	if chas(crun(settled(), EvalContext{}, cfacts(unauth, agentruntime.FactCognitoLogins, "true")), D2) {
		t.Error("D2: an authenticated identity's credentials")
	}
	// IAM user and group calls always raise D3, even while learning.
	for _, n := range []string{"CreateUser", "CreateGroup", "AddUserToGroup", "CreateLoginProfile"} {
		if !chas(crun(NewBeginning(), EvalContext{}, cev("iam.amazonaws.com", n, c4Now)), D3) {
			t.Errorf("D3: %s", n)
		}
	}
	// Lambda and PassRole use: the first time after learning only.
	b := settled()
	code := cev("lambda.amazonaws.com", "UpdateFunctionCode20150331v2", c4Now)
	if !chas(crun(b, EvalContext{}, code), D3) {
		t.Error("D3: first UpdateFunctionCode")
	}
	code.EventID = "again"
	if chas(crun(b, EvalContext{}, code), D3) {
		t.Error("D3: a routine UpdateFunctionCode must not raise again")
	}
	// N1-4: no learning period for the widened D3.
	if !chas(crun(NewBeginning(), EvalContext{}, code), D3) {
		t.Error("D3: a brand-new identity's first UpdateFunctionCode must raise D3")
	}
	env := cfacts(cev("lambda.amazonaws.com", "UpdateFunctionConfiguration20150331v2", c4Now), agentruntime.FactLambdaChange, "environment")
	if chas(crun(settled(), EvalContext{}, env), D3) {
		t.Error("D3: an environment-only change")
	}
	role := cfacts(cev("lambda.amazonaws.com", "UpdateFunctionConfiguration20150331v2", c4Now), agentruntime.FactLambdaChange, "role",
		agentruntime.FactPassedRole, "arn:aws:iam::111111111111:role/admin")
	fs := crun(settled(), EvalContext{}, role)
	if !chas(fs, D3) || !strings.Contains(fs[0].Detail, "PassRole") {
		t.Errorf("D3: role change with PassRole use: %v", fs)
	}
	ri := cfacts(cev("ec2.amazonaws.com", "RunInstances", c4Now), agentruntime.FactInstanceProfile, "arn:aws:iam::111111111111:instance-profile/p")
	b = settled()
	if !chas(crun(b, EvalContext{}, ri), D3) {
		t.Error("D3: RunInstances passing a new instance profile")
	}
	ri.EventID = "ri2"
	if chas(crun(b, EvalContext{}, ri), D3) {
		t.Error("D3: the same profile again")
	}
}

// NewBeginning is a baseline first observed now (learning).
func NewBeginning() *Baseline { return NewBaseline(c4Now) }

func TestC4RefusedSweep(t *testing.T) {
	svcs := []string{"s3", "secretsmanager", "ssm", "sns", "logs", "apigateway", "ecr", "lambda"}
	b := settled()
	var fs []Finding
	for i, s := range svcs[:5] {
		fs = append(fs, crun(b, EvalContext{}, cdenied(cev(s+".amazonaws.com", "List", c4Now.Add(time.Duration(i)*time.Minute))))...)
	}
	n := 0
	for _, f := range fs {
		if f.Detection == RRefusedSweep {
			n++
			if !strings.Contains(f.Detail, "attempted and refused") {
				t.Errorf("claim: %s", f.Detail)
			}
		}
	}
	if n != 1 {
		t.Errorf("R-REFUSED-SWEEP fired %d times, want 1", n)
	}
	// Four services, or five spread over 20 minutes: quiet.
	b = settled()
	fs = nil
	for i, s := range svcs[:5] {
		fs = append(fs, crun(b, EvalContext{}, cdenied(cev(s+".amazonaws.com", "List", c4Now.Add(time.Duration(i)*5*time.Minute))))...)
	}
	if chas(fs, RRefusedSweep) {
		t.Error("R-REFUSED-SWEEP over 20 minutes")
	}
	// The same service refused five times: quiet.
	b = settled()
	fs = nil
	for i := 0; i < 5; i++ {
		fs = append(fs, crun(b, EvalContext{}, cdenied(cev("s3.amazonaws.com", "ListBuckets", c4Now.Add(time.Duration(i)*time.Second))))...)
	}
	if chas(fs, RRefusedSweep) {
		t.Error("R-REFUSED-SWEEP on one service")
	}
}

func TestC4LogSecretSearch(t *testing.T) {
	s := cfacts(cev("logs.amazonaws.com", "FilterLogEvents", c4Now), agentruntime.FactQueryClass, agentruntime.QueryClassCredential,
		agentruntime.FactLimit, "1000", agentruntime.FactLogGroup, "a,b")
	fs := crun(settled(), EvalContext{}, s)
	if !chas(fs, RLogSecretSearch) || !strings.Contains(fs[0].Detail, "searched logs for secrets") {
		t.Errorf("R-LOG-SECRET-SEARCH: %v", fs)
	}
	if chas(crun(settled(), EvalContext{}, cfacts(s, agentruntime.FactQueryClass, agentruntime.QueryClassOther)), RLogSecretSearch) {
		t.Error("an 'other' search")
	}
	if chas(crun(settled(), EvalContext{AuthSecOwn: true}, s), RLogSecretSearch) {
		t.Error("AuthSec's own log reads")
	}
	if fs := crun(settled(), EvalContext{}, cdenied(s)); !chas(fs, RLogSecretSearch) || !strings.Contains(fs[0].Detail, "attempted and refused") {
		t.Errorf("a refused search: %v", fs)
	}
}

func TestC4SecretSweep(t *testing.T) {
	read := func(name string, at time.Time) agentruntime.Event {
		return cfacts(cev("secretsmanager.amazonaws.com", "GetSecretValue", at), agentruntime.FactSecretID, name)
	}
	b := settled()
	fs := crun(b, EvalContext{}, cev("secretsmanager.amazonaws.com", "ListSecrets", c4Now),
		read("a", c4Now.Add(time.Minute)), read("b", c4Now.Add(2*time.Minute)), read("c", c4Now.Add(3*time.Minute)))
	if !chas(fs, RSecretSweep) {
		t.Error("R-SECRET-SWEEP: list then three reads")
	}
	for _, f := range fs {
		if f.Detection == RSecretSweep && (strings.Contains(f.Detail, "\"a\"") || strings.Contains(f.Detail, " a,")) {
			t.Errorf("detail names a secret: %s", f.Detail)
		}
	}
	// No list; or the same secret thrice; or reads after the window.
	if chas(crun(settled(), EvalContext{}, read("a", c4Now), read("b", c4Now), read("c", c4Now)), RSecretSweep) {
		t.Error("reads without a listing")
	}
	if chas(crun(settled(), EvalContext{}, cev("secretsmanager.amazonaws.com", "ListSecrets", c4Now), read("a", c4Now.Add(time.Second)),
		read("a", c4Now.Add(2*time.Second)), read("a", c4Now.Add(3*time.Second))), RSecretSweep) {
		t.Error("one secret read thrice")
	}
	if chas(crun(settled(), EvalContext{}, cev("ssm.amazonaws.com", "DescribeParameters", c4Now),
		cfacts(cev("ssm.amazonaws.com", "GetParameters", c4Now.Add(20*time.Minute)), agentruntime.FactParameter, "p1,p2,p3")), RSecretSweep) {
		t.Error("reads 20 minutes after the listing")
	}
	if !chas(crun(settled(), EvalContext{}, cev("ssm.amazonaws.com", "DescribeParameters", c4Now),
		cfacts(cev("ssm.amazonaws.com", "GetParameters", c4Now.Add(time.Minute)), agentruntime.FactParameter, "p1,p2,p3")), RSecretSweep) {
		t.Error("DescribeParameters then GetParameters of three")
	}
}

func TestC4AnonS3AndWriteDelete(t *testing.T) {
	anon := cfacts(cev("s3.amazonaws.com", "GetObject", c4Now), agentruntime.FactBucket, "b", agentruntime.FactObjectKey, "zzz_nonexistent_abc.txt")
	anon.PrincipalType, anon.PrincipalAccountID, anon.PrincipalARN, anon.AccessKeyID = "AWSAccount", "anonymous", "", ""
	if fs := crun(settled(), EvalContext{}, anon); !chas(fs, RAnonS3) || !strings.Contains(fs[0].Detail, "probe-like") {
		t.Errorf("R-ANON-S3: %v", fs)
	}
	if chas(crun(settled(), EvalContext{}, cfacts(cev("s3.amazonaws.com", "GetObject", c4Now), agentruntime.FactBucket, "b")), RAnonS3) {
		t.Error("R-ANON-S3 for a signed caller")
	}
	put := cfacts(cev("s3.amazonaws.com", "PutObject", c4Now), agentruntime.FactBucket, "b", agentruntime.FactObjectKey, "t.txt")
	del := cfacts(cev("s3.amazonaws.com", "DeleteObject", c4Now.Add(2*time.Minute)), agentruntime.FactBucket, "b", agentruntime.FactObjectKey, "t.txt")
	if !chas(crun(settled(), EvalContext{}, put, del), RWriteDelete) {
		t.Error("R-WRITE-DELETE")
	}
	late := del
	late.EventTime = c4Now.Add(10 * time.Minute)
	if chas(crun(settled(), EvalContext{}, put, late), RWriteDelete) {
		t.Error("R-WRITE-DELETE after 10 minutes")
	}
	other := cfacts(del, agentruntime.FactObjectKey, "other.txt")
	if chas(crun(settled(), EvalContext{}, put, other), RWriteDelete) {
		t.Error("R-WRITE-DELETE on another object")
	}
}

func TestC4Rhythm(t *testing.T) {
	burst := func(start time.Time, pauses ...int) []agentruntime.Event {
		var out []agentruntime.Event
		at := start
		for i := 0; i <= len(pauses); i++ {
			out = append(out, cev("s3.amazonaws.com", "ListBuckets", at), cev("ec2.amazonaws.com", "DescribeInstances", at.Add(time.Second)))
			if i < len(pauses) {
				at = at.Add(time.Second + time.Duration(pauses[i])*time.Second)
			}
		}
		return out
	}
	fs := crun(settled(), EvalContext{}, burst(c4Now, 30, 28, 31, 29)...)
	n := 0
	for _, f := range fs {
		if f.Detection == RRhythm {
			n++
		}
	}
	if n != 1 {
		t.Errorf("R-RHYTHM fired %d times, want 1", n)
	}
	if chas(crun(settled(), EvalContext{}, burst(c4Now, 25, 55, 22, 58)...), RRhythm) {
		t.Error("irregular pauses")
	}
	if chas(crun(settled(), EvalContext{}, burst(c4Now, 300, 300, 300)...), RRhythm) {
		t.Error("five-minute pauses")
	}
}

func TestC4FastPivot(t *testing.T) {
	issued := c4Now
	chain := NewChain()
	chain.Issued["ASIANEWKEY000000001"] = Issued{At: issued, Issuer: "arn:aws:iam::111111111111:user/u", Via: "sts",
		IssueIP: "198.51.100.7", IssueUA: "aws-cli", IssuerIPs: map[string]bool{"198.51.100.7": true}, IssuerUAs: map[string]bool{"aws-cli": true}}
	use := cev("s3.amazonaws.com", "ListBuckets", issued.Add(30*time.Second))
	use.AccessKeyID, use.SourceIP, use.UserAgent = "ASIANEWKEY000000001", "203.0.113.50", "python-requests/2.31"
	if fs := crun(settled(), EvalContext{Chain: chain}, use); !chas(fs, RFastPivot) {
		t.Error("R-FAST-PIVOT: new IP and client within a minute")
	}
	same := use
	same.SourceIP, same.UserAgent = "198.51.100.7", "aws-cli/2.15"
	if chas(crun(settled(), EvalContext{Chain: chain}, same), RFastPivot) {
		t.Error("used from the issuer's own place")
	}
	late := use
	late.EventTime = issued.Add(5 * time.Minute)
	if chas(crun(settled(), EvalContext{Chain: chain}, late), RFastPivot) {
		t.Error("used 5 minutes after issue")
	}
	if chas(crun(settled(), EvalContext{}, use), RFastPivot) {
		t.Error("no issuing call seen")
	}
	// Only the first call of the key counts.
	b := settled()
	second := use
	second.EventID, second.EventTime = "second", use.EventTime.Add(time.Second)
	fs := crun(b, EvalContext{Chain: chain}, use, second)
	n := 0
	for _, f := range fs {
		if f.Detection == RFastPivot {
			n++
		}
	}
	if n != 1 {
		t.Errorf("R-FAST-PIVOT fired %d times", n)
	}
}

func TestC4KeyNewPlace(t *testing.T) {
	b := NewBaseline(c4Now.Add(-72 * time.Hour))
	cfg := DefaultConfig()
	first := cev("s3.amazonaws.com", "ListBuckets", c4Now.Add(-48*time.Hour))
	// The key is first observed 48 h before now: learning then.
	if fs := EvaluateCtx(cfg, b, first, c4Now.Add(-48*time.Hour), EvalContext{}); chas(fs, RKeyNewPlace) {
		t.Error("learning key raised R-KEY-NEW-PLACE")
	}
	same := cev("s3.amazonaws.com", "ListBuckets", c4Now)
	if chas(EvaluateCtx(cfg, b, same, c4Now, EvalContext{}), RKeyNewPlace) {
		t.Error("the key's known network and client")
	}
	moved := cev("s3.amazonaws.com", "ListBuckets", c4Now)
	moved.SourceIP, moved.UserAgent = "103.54.154.40", "Go-http-client/1.1"
	fs := EvaluateCtx(cfg, b, moved, c4Now, EvalContext{})
	if !chas(fs, RKeyNewPlace) {
		t.Error("R-KEY-NEW-PLACE: new network and client")
	}
	temp := moved
	temp.AccessKeyID = "ASIATEMPORARY0000001"
	if chas(EvaluateCtx(cfg, settled(), temp, c4Now, EvalContext{}), RKeyNewPlace) {
		t.Error("R-KEY-NEW-PLACE on a temporary key")
	}
}

func TestC4OffAWSRoleCreds(t *testing.T) {
	outside := func(ip string) (bool, bool) { return ip == "203.0.113.50", true }
	e := cev("s3.amazonaws.com", "ListBuckets", c4Now)
	e.PrincipalType, e.AccessKeyID, e.SessionName, e.EC2RoleDelivery = "AssumedRole", "ASIAEC2SESSION000001", "i-0abc12345def67890", "2.0"
	e.SourceIP = "203.0.113.50"
	b := settled()
	if !chas(crun(b, EvalContext{Outside: outside}, e), ROffAWSRoleCreds) {
		t.Error("R-OFF-AWS-ROLE-CREDS")
	}
	e.EventID = "again"
	if chas(crun(b, EvalContext{Outside: outside}, e), ROffAWSRoleCreds) {
		t.Error("fires once per session")
	}
	in := e
	in.SourceIP = "10.0.0.5"
	if chas(crun(settled(), EvalContext{Outside: outside}, in), ROffAWSRoleCreds) {
		t.Error("an address inside")
	}
	if chas(crun(settled(), EvalContext{}, e), ROffAWSRoleCreds) {
		t.Error("no ranges loaded: the rule says nothing")
	}
	user := cev("s3.amazonaws.com", "ListBuckets", c4Now)
	user.SourceIP = "203.0.113.50"
	if chas(crun(settled(), EvalContext{Outside: outside}, user), ROffAWSRoleCreds) {
		t.Error("an IAM user is not an instance session")
	}
}

func TestC4XAccount(t *testing.T) {
	assume := cfacts(cev("sts.amazonaws.com", "AssumeRole", c4Now), agentruntime.FactRoleARN, "arn:aws:iam::222222222222:role/deploy",
		agentruntime.FactTargetAccount, "222222222222")
	b := settled()
	if !chas(crun(b, EvalContext{}, assume), RXAccount) {
		t.Error("R-XACCOUNT: first AssumeRole into another account")
	}
	assume.EventID = "again"
	if chas(crun(b, EvalContext{}, assume), RXAccount) {
		t.Error("a known cross-account role")
	}
	// N1-4: no learning period for R-XACCOUNT.
	if !chas(crun(NewBeginning(), EvalContext{}, assume), RXAccount) {
		t.Error("a new identity's first cross-account AssumeRole")
	}
	ext := cev("s3.amazonaws.com", "ListBuckets", c4Now)
	ext.PrincipalAccountID, ext.PrincipalARN = "999999999999", "arn:aws:iam::999999999999:user/x"
	if !chas(crun(NewBeginning(), EvalContext{Unresolved: true}, ext), RXAccount) {
		t.Error("an unresolved principal of another account: no learning period")
	}
	share := cfacts(cev("ec2.amazonaws.com", "ModifySnapshotAttribute", c4Now), agentruntime.FactSharedAccounts, "111111111111,333333333333")
	if fs := crun(settled(), EvalContext{}, share); !chas(fs, RXAccount) || !strings.Contains(fs[0].Detail, "333333333333") ||
		strings.Contains(fs[0].Detail, "111111111111,") {
		t.Errorf("sharing to an external account: %v", fs)
	}
	if chas(crun(settled(), EvalContext{}, cfacts(share, agentruntime.FactSharedAccounts, "111111111111")), RXAccount) {
		t.Error("sharing within the account")
	}
	same := cfacts(cev("sts.amazonaws.com", "AssumeRole", c4Now), agentruntime.FactTargetAccount, "111111111111")
	if chas(crun(settled(), EvalContext{}, same), RXAccount) {
		t.Error("AssumeRole in the same account")
	}
}

func TestC4ModelThenAct(t *testing.T) {
	model := cev("bedrock.amazonaws.com", "Converse", c4Now)
	attach := cev("iam.amazonaws.com", "AttachRolePolicy", c4Now.Add(2*time.Minute))
	fs := crun(settled(), EvalContext{Compute: true}, model, attach)
	if !chas(fs, RModelThenAct) {
		t.Errorf("R-MODEL-THEN-ACT: %v", fs)
	}
	if chas(crun(settled(), EvalContext{}, model, attach), RModelThenAct) {
		t.Error("not a compute or AI identity")
	}
	late := attach
	late.EventTime = c4Now.Add(20 * time.Minute)
	if chas(crun(settled(), EvalContext{Compute: true}, model, late), RModelThenAct) {
		t.Error("20 minutes later")
	}
	read := cev("s3.amazonaws.com", "GetObject", c4Now.Add(time.Minute))
	if chas(crun(settled(), EvalContext{Compute: true}, model, read), RModelThenAct) {
		t.Error("a read is not sensitive")
	}
	// An action the identity took before is not new.
	b := settled()
	crun(b, EvalContext{Compute: true}, cev("iam.amazonaws.com", "AttachRolePolicy", c4Now.Add(-time.Hour)))
	if chas(crun(b, EvalContext{Compute: true}, model, attach), RModelThenAct) {
		t.Error("a known action")
	}
}

func TestC4CognitoChain(t *testing.T) {
	// L2-6: the sign-up is linked by the identity's user pool, not the
	// account; the identity must be new (first seen after the sign-up).
	const pool, key = "us-east-1_open", "ASIACOGNITO000000001"
	chain := NewChain()
	chain.SignUps[pool] = []time.Time{c4Now}
	chain.CognitoIDs["us-east-1:new-user"] = CognitoIdentity{FirstSeen: c4Now.Add(3 * time.Minute), UserPools: []string{pool}}
	chain.Issued[key] = Issued{At: c4Now.Add(4 * time.Minute), Via: "cognito", CognitoIdentity: "us-east-1:new-user"}
	call := cev("s3.amazonaws.com", "ListBuckets", c4Now.Add(10*time.Minute))
	call.PrincipalType, call.WebIDProvider, call.AccessKeyID = "AssumedRole", "cognito-identity.amazonaws.com", key
	b := settled()
	if !chas(crun(b, EvalContext{Chain: chain}, call), RCognitoChain) {
		t.Error("R-COGNITO-CHAIN")
	}
	call.EventID = "again"
	if chas(crun(b, EvalContext{Chain: chain}, call), RCognitoChain) {
		t.Error("fires once per session")
	}
	late := call
	late.EventTime = c4Now.Add(40 * time.Minute)
	if chas(crun(settled(), EvalContext{Chain: chain}, late), RCognitoChain) {
		t.Error("40 minutes after the sign-up")
	}
	plain := cev("s3.amazonaws.com", "ListBuckets", c4Now.Add(5*time.Minute))
	if chas(crun(settled(), EvalContext{Chain: chain}, plain), RCognitoChain) {
		t.Error("not a Cognito session")
	}
	// The review's case: an EXISTING user's session in the same account
	// minutes after someone else's sign-up does not fire.
	chain.CognitoIDs["us-east-1:old-user"] = CognitoIdentity{FirstSeen: c4Now.Add(-48 * time.Hour), UserPools: []string{pool}}
	chain.Issued["ASIACOGNITOOLDUSER01"] = Issued{At: c4Now.Add(5 * time.Minute), Via: "cognito", CognitoIdentity: "us-east-1:old-user"}
	old := call
	old.EventID, old.AccessKeyID = "old-user", "ASIACOGNITOOLDUSER01"
	if chas(crun(settled(), EvalContext{Chain: chain}, old), RCognitoChain) {
		t.Error("an existing user's session after another user's sign-up")
	}
	// A new identity of ANOTHER pool of the same account does not fire.
	chain.CognitoIDs["us-east-1:other-pool"] = CognitoIdentity{FirstSeen: c4Now.Add(2 * time.Minute), UserPools: []string{"us-east-1_staff"}}
	chain.Issued["ASIACOGNITOOTHERP001"] = Issued{At: c4Now.Add(2 * time.Minute), Via: "cognito", CognitoIdentity: "us-east-1:other-pool"}
	other := call
	other.EventID, other.AccessKeyID = "other-pool", "ASIACOGNITOOTHERP001"
	if chas(crun(settled(), EvalContext{Chain: chain}, other), RCognitoChain) {
		t.Error("a new identity of another user pool")
	}
	// Unlinked: a web-identity session the chain cannot tie to an identity
	// id does not fire (L2-6: no "unlinked" alert).
	web := call
	web.EventID, web.AccessKeyID = "web", "ASIAWEBIDENTITY00001"
	if chas(crun(settled(), EvalContext{Chain: chain}, web), RCognitoChain) {
		t.Error("an unlinked web-identity session")
	}
}

func TestC4Indicator(t *testing.T) {
	ind := NewIndicators([]Indicator{{Kind: "ip", Value: "103.54.154.40", Source: "ARTEX"}, {Kind: "user_agent", Value: "artex-test-agent", Source: "test"},
		{Kind: "ip", Value: "not-an-ip"}})
	if ind.Len() != 2 {
		t.Errorf("indicators %d", ind.Len())
	}
	e := cev("s3.amazonaws.com", "ListBuckets", c4Now)
	e.SourceIP = "103.54.154.40"
	if !chas(crun(settled(), EvalContext{Indicators: ind}, e), RIndicator) {
		t.Error("indicator IP")
	}
	e2 := cev("s3.amazonaws.com", "ListBuckets", c4Now)
	e2.UserAgent = "Artex-Test-Agent/1.0"
	if !chas(crun(settled(), EvalContext{Indicators: ind}, e2), RIndicator) {
		t.Error("indicator user agent")
	}
	if chas(crun(settled(), EvalContext{Indicators: ind}, cev("s3.amazonaws.com", "ListBuckets", c4Now)), RIndicator) {
		t.Error("no indicator")
	}
}

func TestC4Helpers(t *testing.T) {
	for ua, want := range map[string]string{"aws-cli/2.15.0 Python/3.11": "aws-cli", "Boto3/1.34 md/Botocore": "boto3",
		"[S3Console/0.4, aws-internal/3]": "s3console", "AWS Internal": "aws internal", "": ""} {
		if got := UAFamily(ua); got != want {
			t.Errorf("UAFamily(%q) = %q, want %q", ua, got, want)
		}
	}
	if NetworkOf("198.51.100.7") != "198.51.100.0/24" || NetworkOf("2001:db8::1") != "2001:db8::/48" || NetworkOf("ec2.amazonaws.com") != "" {
		t.Error("NetworkOf")
	}
	e := cev("s3.amazonaws.com", "x", c4Now)
	if SessionKey(e) != "key:AKIAEXAMPLEKEY000001" {
		t.Errorf("SessionKey %s", SessionKey(e))
	}
	c := MinimalClassifier{}
	for k, want := range map[[2]string]string{{"iam", "AttachRolePolicy"}: ClassPermissions, {"iam", "CreateAccessKey"}: ClassCredentials,
		{"iam", "ListUsers"}: ClassRead, {"s3", "DeleteObject"}: ClassDelete, {"s3", "PutBucketPolicy"}: ClassPermissions,
		{"secretsmanager", "GetSecretValue"}: ClassCredentials, {"ec2", "RunInstances"}: ClassWrite, {"s3", "GetObject"}: ClassRead,
		{"x", "Frobnicate"}: ClassUnknown} {
		if got := c.ClassOf(k[0]+".amazonaws.com", k[1]); got != want {
			t.Errorf("ClassOf(%v) = %s, want %s", k, got, want)
		}
	}
}

func TestC4RegistryAndTelemetryCoverEveryRule(t *testing.T) {
	for _, id := range All {
		if _, ok := TelemetryOf(id); !ok {
			t.Errorf("%s has no telemetry contract row", id)
		}
		if Name(id) == string(id) {
			t.Errorf("%s has no name", id)
		}
		if !Valid(id) {
			t.Errorf("%s not valid", id)
		}
	}
	for id, spec := range ParamSpecs {
		if (spec.N && (spec.DefN < 1 || spec.MaxN < spec.DefN)) || (spec.Minutes && (spec.DefMinutes < 1 || spec.MaxMinutes < spec.DefMinutes)) {
			t.Errorf("%s: bad spec %+v", id, spec)
		}
	}
	if DefaultSeverity(RRefusedSweep) != SeverityHigh || DefaultSeverity(RAnonS3) != SeverityMedium {
		t.Error("default severities")
	}
}

// F2 (review of PR #114): a leaked long-term key whose calls are all refused
// still raises R-KEY-NEW-PLACE ("attempted and refused"); refused calls never
// teach the key's places (DECISION F2-4); a refused sweep from one place
// raises it once; a later success from that place raises it again
// ("succeeded"); the learning period still holds.
func TestF2KeyNewPlaceFiresOnRefusedCalls(t *testing.T) {
	cfg := DefaultConfig()
	b := NewBaseline(c4Now.Add(-72 * time.Hour))
	// The key's owner, 48 h ago, from its usual place: learning then.
	if fs := EvaluateCtx(cfg, b, cev("s3.amazonaws.com", "ListBuckets", c4Now.Add(-48*time.Hour)), c4Now.Add(-48*time.Hour), EvalContext{}); chas(fs, RKeyNewPlace) {
		t.Fatal("learning key raised R-KEY-NEW-PLACE")
	}
	attack := func(i int, src, name string) agentruntime.Event {
		e := cdenied(cev(src, name, c4Now.Add(time.Duration(i)*10*time.Second)))
		e.EventID = fmt.Sprintf("f2-artex-%d", i)
		e.SourceIP, e.UserAgent = "103.54.154.40", "python-requests/2.31"
		return e
	}
	var fired []Finding
	for i, c := range [][2]string{{"s3.amazonaws.com", "ListBuckets"}, {"secretsmanager.amazonaws.com", "ListSecrets"},
		{"ssm.amazonaws.com", "DescribeParameters"}, {"sns.amazonaws.com", "ListTopics"}} {
		for _, f := range EvaluateCtx(cfg, b, attack(i, c[0], c[1]), c4Now, EvalContext{}) {
			if f.Detection == RKeyNewPlace {
				fired = append(fired, f)
			}
		}
	}
	if len(fired) != 1 || !strings.HasPrefix(fired[0].Detail, "attempted and refused: long-term key") ||
		!strings.Contains(fired[0].Detail, "103.54.154.0/24") || !strings.Contains(fired[0].Detail, "client ") {
		t.Fatalf("an all-refused sweep from a new place: one attempted alert, got %+v", fired)
	}
	// The attacker's place was not learned from the refusals.
	if b.Seen(KindKeyNet, "AKIAEXAMPLEKEY000001|103.54.154.0/24") || b.Seen(KindKeyUA, "AKIAEXAMPLEKEY000001|"+UAFamily("python-requests/2.31")) {
		t.Fatal("a refused call taught the key's baseline")
	}
	// A success from that place: raised again, as succeeded; then learned.
	ok := cev("s3.amazonaws.com", "ListBuckets", c4Now.Add(time.Minute))
	ok.SourceIP, ok.UserAgent = "103.54.154.40", "python-requests/2.31"
	fs := EvaluateCtx(cfg, b, ok, c4Now, EvalContext{})
	if !chas(fs, RKeyNewPlace) || !strings.HasPrefix(cdetail(fs, RKeyNewPlace), "succeeded:") {
		t.Fatalf("a success from the attempted place: %+v", fs)
	}
	if chas(EvaluateCtx(cfg, b, ok, c4Now, EvalContext{}), RKeyNewPlace) {
		t.Fatal("the place is learned once it succeeded")
	}
	// The learning period holds for refused calls too: a key first seen now.
	fresh := attack(9, "s3.amazonaws.com", "ListBuckets")
	fresh.AccessKeyID = "AKIAEXAMPLEKEY000002"
	if chas(EvaluateCtx(cfg, NewBaseline(c4Now.Add(-72*time.Hour)), fresh, c4Now, EvalContext{}), RKeyNewPlace) {
		t.Fatal("a key in its learning period raised R-KEY-NEW-PLACE")
	}
	// A refused call from the key's KNOWN place raises nothing.
	home := cdenied(cev("s3.amazonaws.com", "GetObject", c4Now.Add(2*time.Minute)))
	if chas(EvaluateCtx(cfg, b, home, c4Now, EvalContext{}), RKeyNewPlace) {
		t.Fatal("a refused call from the key's known place")
	}
}

func cdetail(fs []Finding, id ID) string {
	for _, f := range fs {
		if f.Detection == id {
			return f.Detail
		}
	}
	return ""
}
