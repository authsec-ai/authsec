package detect

import (
	"testing"
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// L2 (PR #114 review §1.3): known automation is context; declarations make
// a declared identity's normal automation quiet; real attacks stay loud.

const (
	l2TerraformUA = "APN/1.0 HashiCorp/1.0 Terraform/1.9.0 (+https://www.terraform.io) terraform-provider-aws/5.50.0 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.27.0 os/linux"
	l2TFRole      = "arn:aws:iam::111111111111:role/terraform-ci"
	l2GHRole      = "arn:aws:iam::111111111111:role/gh-deploy"
	l2ESORole     = "arn:aws:iam::111111111111:role/external-secrets"
	l2GHProvider  = "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"
)

func l2Role(e agentruntime.Event, role, key string) agentruntime.Event {
	e.PrincipalType, e.SessionIssuerARN, e.AccessKeyID = "AssumedRole", role, key
	e.PrincipalARN = "arn:aws:sts::111111111111:assumed-role/" + role[len("arn:aws:iam::111111111111:role/"):] + "/s"
	e.SessionName = "s"
	return e
}

func findingOf(fs []Finding, id ID) *Finding {
	for i := range fs {
		if fs[i].Detection == id {
			return &fs[i]
		}
	}
	return nil
}

func TestL2RecognizeAutomation(t *testing.T) {
	p := UAProducts(l2TerraformUA)
	if !p["terraform"] || !p["apn"] || p["(+https:"] || p["+https:"] {
		t.Errorf("products %v", p)
	}
	tf := cev("iam.amazonaws.com", "CreateRole", c4Now)
	tf.UserAgent = l2TerraformUA
	gh := cev("s3.amazonaws.com", "PutObject", c4Now)
	gh.WebIDProvider = l2GHProvider
	cfn := cev("iam.amazonaws.com", "CreateRole", c4Now)
	cfn.InvokedBy = "cloudformation.amazonaws.com"
	cdk := cev("iam.amazonaws.com", "CreateRole", c4Now)
	cdk.UserAgent = "aws-sdk-js/2.1 aws-cdk/2.150.0"
	eso := cev("secretsmanager.amazonaws.com", "GetSecretValue", c4Now)
	eso.UserAgent = "aws-sdk-go/1.50 (go1.22; linux; amd64) external-secrets/v0.9.0"
	for e, want := range map[*agentruntime.Event]string{&tf: AutoTerraform, &gh: AutoGitHubActions, &cfn: AutoCloudFormation,
		&cdk: AutoCDK, &eso: AutoExternalSecrets} {
		if got := RecognizeAutomation(*e); got != want {
			t.Errorf("%s: %q, want %q", e.UserAgent, got, want)
		}
	}
	if RecognizeAutomation(cev("s3.amazonaws.com", "ListBuckets", c4Now)) != "" {
		t.Error("aws-cli is not automation")
	}
}

func TestL2GlobAndScope(t *testing.T) {
	if !GlobMatch("arn:aws:iam::111111111111:role/terraform-*", l2TFRole) || GlobMatch("arn:aws:iam::111111111111:role/x", l2TFRole) ||
		!GlobMatch(l2TFRole, l2TFRole) || GlobMatch("", "") || GlobMatch("arn:aws:iam::*:role/a.b", "arn:aws:iam::1:role/aXb") {
		t.Error("glob")
	}
	e := l2Role(cev("iam.amazonaws.com", "CreateRole", c4Now), l2TFRole, "ASIATF00000000000001")
	e.UserAgent = l2TerraformUA
	sc := Scope{PrincipalPattern: "arn:aws:iam::111111111111:role/terraform-*", UserAgentProduct: "Terraform"}
	if !sc.Matches(e) {
		t.Error("scope should match the Terraform role's Terraform call")
	}
	e.UserAgent = "aws-cli/2.15.0"
	if sc.Matches(e) {
		t.Error("the same role from aws-cli is outside a Terraform-only scope")
	}
	if (Scope{PrincipalPattern: l2TFRole, SessionNamePattern: "gh-*"}).Matches(e) {
		t.Error("session name pattern")
	}
}

func TestL2D3DeclaredIaC(t *testing.T) {
	call := l2Role(cev("iam.amazonaws.com", "CreateRole", c4Now), l2TFRole, "ASIATF00000000000001")
	call.UserAgent = l2TerraformUA
	// Recognition alone never lowers D3 (DECISION L2-3).
	f := findingOf(crun(settled(), EvalContext{}, call), D3)
	if f == nil || f.Severity != SeverityHigh || f.Automation != AutoTerraform || f.Quiet {
		t.Fatalf("undeclared Terraform D3: %+v", f)
	}
	low := []Automation{{ID: "decl-low", Kind: DeclIaC, Scope: Scope{PrincipalPattern: l2TFRole, UserAgentProduct: "terraform"}, D3Effect: EffectLow}}
	f = findingOf(crun(settled(), EvalContext{Automations: low}, call), D3)
	if f == nil || f.Severity != SeverityLow || f.DeclaredBy != "decl-low" || f.Quiet {
		t.Errorf("declared low: %+v", f)
	}
	quiet := []Automation{{ID: "decl-q", Kind: DeclIaC, Scope: Scope{PrincipalPattern: l2TFRole}, D3Effect: EffectQuiet}}
	f = findingOf(crun(settled(), EvalContext{Automations: quiet}, call), D3)
	if f == nil || !f.Quiet || f.DeclaredBy != "decl-q" {
		t.Errorf("declared quiet: %+v", f)
	}
	// The declared role used from another client: outside the declaration.
	cli := call
	cli.UserAgent = "aws-cli/2.15.0"
	f = findingOf(crun(settled(), EvalContext{Automations: low}, cli), D3)
	if f == nil || f.Severity != SeverityHigh || f.DeclaredBy != "" {
		t.Errorf("the declared role from aws-cli: %+v", f)
	}
	// A secrets_sync declaration does not cover D3.
	sync := []Automation{{ID: "decl-s", Kind: DeclSecretsSync, Scope: Scope{PrincipalPattern: l2TFRole}}}
	if f = findingOf(crun(settled(), EvalContext{Automations: sync}, call), D3); f == nil || f.Severity != SeverityHigh {
		t.Errorf("another kind's declaration: %+v", f)
	}
}

// l2Sweep is one hourly External Secrets sweep: ListSecrets then reads.
func l2Sweep(at time.Time, key string, secrets ...string) []agentruntime.Event {
	out := []agentruntime.Event{l2Role(cev("secretsmanager.amazonaws.com", "ListSecrets", at), l2ESORole, key)}
	for i, s := range secrets {
		e := l2Role(cev("secretsmanager.amazonaws.com", "GetSecretValue", at.Add(time.Duration(i+1)*time.Second)), l2ESORole, key)
		e.EventID += s
		out = append(out, cfacts(e, agentruntime.FactSecretID, s))
	}
	return out
}

func TestL2SecretSweepCadence(t *testing.T) {
	decl := []Automation{{ID: "decl-eso", Kind: DeclSecretsSync, Scope: Scope{PrincipalPattern: l2ESORole}}}
	x := EvalContext{Automations: decl}
	b := settled()
	// The first sweep reads secrets the role never read: it fires (loud).
	f := findingOf(crun(b, x, l2Sweep(c4Now, "ASIAESO0000000000001", "app/a", "app/b", "app/c")...), RSecretSweep)
	if f == nil || f.Quiet {
		t.Fatalf("first sweep: %+v", f)
	}
	// An hour later, the same secrets: its normal cadence, quiet.
	f = findingOf(crun(b, x, l2Sweep(c4Now.Add(time.Hour), "ASIAESO0000000000002", "app/a", "app/b", "app/c")...), RSecretSweep)
	if f == nil || !f.Quiet || f.DeclaredBy != "decl-eso" {
		t.Errorf("hourly sweep of the same secrets: %+v", f)
	}
	// Without the declaration the same sweep fires.
	b2 := settled()
	crun(b2, EvalContext{}, l2Sweep(c4Now, "ASIAESO0000000000001", "app/a", "app/b", "app/c")...)
	f = findingOf(crun(b2, EvalContext{}, l2Sweep(c4Now.Add(time.Hour), "ASIAESO0000000000002", "app/a", "app/b", "app/c")...), RSecretSweep)
	if f == nil || f.Quiet {
		t.Errorf("undeclared hourly sweep: %+v", f)
	}
	// A sweep that reaches a secret the role never read: loud.
	f = findingOf(crun(b, x, l2Sweep(c4Now.Add(2*time.Hour), "ASIAESO0000000000003", "app/a", "prod/root-db", "app/c")...), RSecretSweep)
	if f == nil || f.Quiet {
		t.Errorf("a sweep reaching a new secret: %+v", f)
	}
}

func TestL2FastPivotGitHubOIDC(t *testing.T) {
	chainFor := func(key string, at time.Time) *Chain {
		c := NewChain()
		c.Issued[key] = Issued{At: at, Issuer: "web identity", Via: "sts", IssueIP: "203.0.113.200", IssueUA: "aws-sdk-js"}
		return c
	}
	run := func(b *Baseline, x EvalContext, key, ip, ua string, at time.Time) bool {
		e := l2Role(cev("s3.amazonaws.com", "PutObject", at), l2GHRole, key)
		e.WebIDProvider, e.SourceIP, e.UserAgent = l2GHProvider, ip, ua
		x.Chain = chainFor(key, at.Add(-10*time.Second))
		return chas(crun(b, x, e), RFastPivot)
	}
	b := settled()
	// Yesterday's run teaches the role (and fires nothing: the role was
	// learning). Today's run from the same runner network and client: quiet.
	if run(NewBaseline(c4Now), EvalContext{}, "ASIAGHRUN00000000001", "198.51.100.40", "aws-cli/2.15.0", c4Now) {
		t.Error("the role's learning period")
	}
	run(b, EvalContext{}, "ASIAGHRUN00000000002", "198.51.100.40", "aws-cli/2.15.0", c4Now.Add(-24*time.Hour))
	if run(b, EvalContext{}, "ASIAGHRUN00000000003", "198.51.100.41", "aws-cli/2.15.0", c4Now) {
		t.Error("a GitHub Actions run like yesterday's raised R-FAST-PIVOT")
	}
	// A client the role never used: loud.
	if !run(b, EvalContext{}, "ASIAGHRUN00000000004", "198.51.100.42", "python-requests/2.31", c4Now.Add(time.Minute)) {
		t.Error("a new client for the role")
	}
	// A new network: loud without a declaration, quiet with a ci_oidc one.
	if !run(b, EvalContext{}, "ASIAGHRUN00000000005", "192.0.2.10", "aws-cli/2.15.0", c4Now.Add(2*time.Minute)) {
		t.Error("a new network for an undeclared role")
	}
	decl := []Automation{{ID: "decl-gh", Kind: DeclCIOIDC, Scope: Scope{PrincipalPattern: l2GHRole}}}
	if run(b, EvalContext{Automations: decl}, "ASIAGHRUN00000000006", "203.0.113.9", "aws-cli/2.15.0", c4Now.Add(3*time.Minute)) {
		t.Error("a hosted runner's new network for a declared ci_oidc role")
	}
	// Not a GitHub session: the issuer's places decide, as before.
	plain := l2Role(cev("s3.amazonaws.com", "PutObject", c4Now), l2GHRole, "ASIAPLAIN00000000001")
	plain.SourceIP, plain.UserAgent = "198.51.100.40", "aws-cli/2.15.0"
	if !chas(crun(settled(), EvalContext{Chain: chainFor("ASIAPLAIN00000000001", c4Now.Add(-10*time.Second))}, plain), RFastPivot) {
		t.Error("a non-OIDC pivot from a place its issuer never used")
	}
}

func TestL2XAccountOwnAccounts(t *testing.T) {
	share := cfacts(cev("ec2.amazonaws.com", "ModifySnapshotAttribute", c4Now), agentruntime.FactSharedAccounts, "333333333333")
	if !chas(crun(settled(), EvalContext{}, share), RXAccount) {
		t.Error("sharing to an external account")
	}
	if chas(crun(settled(), EvalContext{OwnAccounts: map[string]bool{"333333333333": true}}, share), RXAccount) {
		t.Error("sharing to another connected account of the workspace")
	}
}

// L2 x N1-5 (next-PR merge): D1 runs for every principal; a declared
// secrets_sync identity reading a secret it read before is quiet (counted
// on the declaration), a secret it never read alerts, and without the
// declaration every read alerts.
func TestL2SecretsSyncQuietsRepeatD1(t *testing.T) {
	decl := []Automation{{ID: "decl-eso", Kind: DeclSecretsSync, Scope: Scope{PrincipalPattern: l2ESORole}}}
	x := EvalContext{Automations: decl}
	d1s := func(fs []Finding) (loud, quiet int) {
		for _, f := range fs {
			if f.Detection == D1 {
				if f.Quiet && f.DeclaredBy == "decl-eso" {
					quiet++
				} else if !f.Quiet {
					loud++
				}
			}
		}
		return
	}
	b := settled()
	if loud, quiet := d1s(crun(b, x, l2Sweep(c4Now, "ASIAESO0000000000001", "app/a", "app/b")...)); loud != 2 || quiet != 0 {
		t.Fatalf("first reads of new secrets: loud %d quiet %d", loud, quiet)
	}
	if loud, quiet := d1s(crun(b, x, l2Sweep(c4Now.Add(time.Hour), "ASIAESO0000000000002", "app/a", "app/b")...)); loud != 0 || quiet != 2 {
		t.Errorf("repeat reads by the declared identity: loud %d quiet %d", loud, quiet)
	}
	if loud, _ := d1s(crun(b, x, l2Sweep(c4Now.Add(2*time.Hour), "ASIAESO0000000000003", "prod/root-db")...)); loud != 1 {
		t.Errorf("a secret the identity never read: loud %d", loud)
	}
	b2 := settled()
	crun(b2, EvalContext{}, l2Sweep(c4Now, "ASIAESO0000000000001", "app/a")...)
	if loud, quiet := d1s(crun(b2, EvalContext{}, l2Sweep(c4Now.Add(time.Hour), "ASIAESO0000000000002", "app/a")...)); loud != 1 || quiet != 0 {
		t.Errorf("undeclared repeat read: loud %d quiet %d", loud, quiet)
	}
}
