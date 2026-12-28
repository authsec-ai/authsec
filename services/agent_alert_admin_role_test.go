package services

import (
	"encoding/json"
	"testing"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

func TestAdminByPolicies(t *testing.T) {
	doc := func(statements string) json.RawMessage {
		return json.RawMessage(`{"Version":"2012-10-17","Statement":[` + statements + `]}`)
	}
	const (
		all        = `{"Effect":"Allow","Action":"*","Resource":"*"}`
		iam        = `{"Effect":"Allow","Action":"iam:*","Resource":"*"}`
		oneBucket  = `{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::example/*"}`
		onlyMFA    = `{"Effect":"Allow","Action":"*","Resource":"*","Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}}`
		denyTrail  = `{"Effect":"Deny","Action":"cloudtrail:StopLogging","Resource":"*"}`
		denyAll    = `{"Effect":"Deny","Action":"*","Resource":"*"}`
		denyAllBut = `{"Effect":"Deny","NotAction":"s3:GetObject","Resource":"*"}`
	)
	attached := func(s string) agentAdminPolicy { return agentAdminPolicy{Attachment: "attached", Document: doc(s)} }
	boundary := func(s string) agentAdminPolicy { return agentAdminPolicy{Attachment: "boundary", Document: doc(s)} }
	for name, c := range map[string]struct {
		ps   []agentAdminPolicy
		want bool
	}{
		"everything":                        {[]agentAdminPolicy{attached(all)}, true},
		"every IAM action":                  {[]agentAdminPolicy{attached(oneBucket), {Attachment: "inline", Document: doc(iam)}}, true},
		"a narrow deny beside it":           {[]agentAdminPolicy{attached(all), attached(denyTrail)}, true},
		"a boundary that allows everything": {[]agentAdminPolicy{attached(all), boundary(all)}, true},
		"a boundary with a narrow deny":     {[]agentAdminPolicy{attached(all), boundary(all + "," + denyTrail)}, true},
		"nothing":                           {nil, false},
		"one bucket":                        {[]agentAdminPolicy{attached(oneBucket)}, false},
		"only under a condition":            {[]agentAdminPolicy{attached(onlyMFA)}, false},
		"everything denied":                 {[]agentAdminPolicy{attached(all), attached(denyAll)}, false},
		"nearly everything denied":          {[]agentAdminPolicy{attached(all), attached(denyAllBut)}, false},
		"held by its boundary":              {[]agentAdminPolicy{attached(all), boundary(oneBucket)}, false},
		"a boundary that was not read":      {[]agentAdminPolicy{attached(all), {Attachment: "boundary"}}, false},
		"only the boundary allows it":       {[]agentAdminPolicy{boundary(all)}, false},
		"a policy that was not read":        {[]agentAdminPolicy{{Attachment: "attached"}}, false},
	} {
		if got := adminByPolicies(c.ps); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// The first day's alert says what the role is, never "for the first time".
func TestDisplayTitleOfAnAdminRoleOpened(t *testing.T) {
	const role = "arn:aws:iam::111122223333:role/ops-admin"
	e := agentruntime.Event{EventID: "e1", EventSource: "sts.amazonaws.com", EventName: "AssumeRole", AccountID: "111122223333",
		PrincipalType: "IAMUser", PrincipalAccountID: "111122223333", PrincipalARN: "arn:aws:iam::111122223333:user/example",
		RequestFacts: map[string]string{agentruntime.FactRoleARN: role}}
	for detail, want := range map[string]string{
		"assumed " + role + detect.AdminRoleDetail: "Assumed role ops-admin, a role configured with administrative permissions",
		"assumed " + role:                          "Assumed role ops-admin for the first time",
	} {
		if got := displayFinding(detect.Finding{Detection: detect.D7, Detail: detail}, e, false); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}
