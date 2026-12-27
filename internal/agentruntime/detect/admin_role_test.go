package detect

import (
	"strings"
	"testing"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// AS-447: in an identity's learning period D7 is raised once for a role the
// caller knows is an administrator, and for nothing else.
func TestAdminRoleOpenedWhileLearning(t *testing.T) {
	const admin, plain = "arn:aws:iam::111111111111:role/ops-admin", "arn:aws:iam::111111111111:role/reader"
	x := EvalContext{AdminRole: func(e agentruntime.Event) bool { return e.RequestFacts[agentruntime.FactRoleARN] == admin }}
	open := func(role string) agentruntime.Event {
		return cfacts(cev("sts.amazonaws.com", "AssumeRole", c4Now), agentruntime.FactRoleARN, role)
	}
	d7 := func(fs []Finding) (out []string) {
		for _, f := range fs {
			if f.Detection == D7 {
				out = append(out, f.Detail)
			}
		}
		return out
	}
	b := NewBaseline(c4Now)
	if got := d7(crun(b, x, open(plain), open(admin), open(admin))); len(got) != 1 || got[0] != "assumed "+admin+AdminRoleDetail {
		t.Fatalf("first day: %q, want one, for the administrator role", got)
	}
	if got := d7(crun(NewBaseline(c4Now), EvalContext{}, open(admin))); len(got) != 0 {
		t.Errorf("a role not known to be an administrator: %q", got)
	}
	if got := d7(crun(NewBaseline(c4Now), x, cdenied(open(admin)))); len(got) != 0 {
		t.Errorf("a refused call: %q", got)
	}
	if got := d7(crun(settled(), x, open(admin))); len(got) != 1 || strings.Contains(got[0], "learning") {
		t.Errorf("after the first day: %q, want the ordinary D7", got)
	}
	// Another account's caller is R-XACCOUNT's, which never waits.
	outside := open(admin)
	outside.PrincipalAccountID = "222222222222"
	if fs := crun(NewBaseline(c4Now), x, outside); len(d7(fs)) != 0 || !chas(fs, RXAccount) {
		t.Errorf("a caller of another account: %+v, want R-XACCOUNT alone", fs)
	}
	own := x
	own.DiscoveryAssume = func(agentruntime.Event) bool { return true }
	if got := d7(crun(NewBaseline(c4Now), own, open(admin))); len(got) != 0 {
		t.Errorf("AuthSec opening its own role: %q", got)
	}
}

// AS-458: a sign-in through an identity provider raises D7 when the caller says
// it is the first of an administrator role, and never by itself.
func TestAdminRoleOpenedByFederatedSignIn(t *testing.T) {
	const admin = "arn:aws:iam::111111111111:role/ops-admin"
	x := EvalContext{FederatedAdmin: func(agentruntime.Event) bool { return true }}
	for _, name := range []string{"AssumeRoleWithSAML", "AssumeRoleWithWebIdentity"} {
		e := cfacts(cev("sts.amazonaws.com", name, c4Now), agentruntime.FactRoleARN, admin)
		if fs := crun(NewBaseline(c4Now), x, e); len(fs) != 1 || fs[0].Detection != D7 || fs[0].Severity != SeverityMedium ||
			fs[0].Detail != "assumed "+admin+FederatedAdminDetail {
			t.Errorf("%s: %+v, want one medium D7", name, fs)
		}
		if fs := crun(settled(), EvalContext{}, e); len(fs) != 0 {
			t.Errorf("%s, not known to be an administrator: %+v", name, fs)
		}
		if fs := crun(NewBaseline(c4Now), x, cdenied(e)); chas(fs, D7) {
			t.Errorf("%s, refused: %+v", name, fs)
		}
	}
}
