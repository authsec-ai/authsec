package services

import (
	"reflect"
	"strings"
	"testing"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
)

func TestC6ClassifyActionNeverDefaultsToRead(t *testing.T) {
	cases := map[string][]string{
		"s3:GetObject":         {ActionClassRead},
		"s3:PutObject":         {ActionClassWrite},
		"s3:DeleteObject":      {ActionClassDelete},
		"s3:PutBucketPolicy":   {ActionClassPermissions},
		"iam:CreateAccessKey":  {ActionClassCredentials},
		"iam:AttachRolePolicy": {ActionClassPermissions},
		"iam:PassRole":         {ActionClassPermissions},
		"iam:GetRole":          {ActionClassRead},
		"sts:AssumeRole":       {ActionClassCredentials},
		"cognito-identity:GetCredentialsForIdentity": {ActionClassCredentials},
		"cognito-identity:SetIdentityPoolRoles":      {ActionClassPermissions},
		"logs:FilterLogEvents":                       {ActionClassRead},
		"ec2:Frobnicate":                             {ActionClassUnknown},
		"nonsense":                                   {ActionClassUnknown},
		"s3:Get*":                                    {ActionClassRead},
	}
	for a, want := range cases {
		if got := classifyActionFallback(a); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %v, want %v", a, got, want)
		}
	}
	if got := classifyActionFallback("*"); len(got) != 5 {
		t.Errorf("* must be every class: %v", got)
	}
	if got := classifyActionFallback("iam:*"); !reflect.DeepEqual(got, allActionClasses) {
		t.Errorf("iam:* %v", got)
	}
	if got := classifyActionFallback("s3:*"); strings.Join(got, ",") != "delete,permissions,read,write" {
		t.Errorf("s3:* %v", got)
	}
}

func TestC6Severities(t *testing.T) {
	unknown := ExposureReach{Known: false}
	read := ExposureReach{Known: true, Classes: []string{ActionClassRead}}
	write := ExposureReach{Known: true, Classes: []string{ActionClassRead, ActionClassWrite}}
	perms := ExposureReach{Known: true, Classes: []string{ActionClassPermissions}}
	jewel := ExposureReach{Known: true, Classes: []string{ActionClassRead},
		CrownJewels: []ExposureReachResource{{Ref: "arn:aws:s3:::crown", Classes: []string{ActionClassRead}}}}
	jewelW := ExposureReach{Known: true, Classes: []string{ActionClassWrite},
		CrownJewels: []ExposureReachResource{{Ref: "arn:aws:s3:::crown", Classes: []string{ActionClassWrite}}}}
	none := ExposureReach{Known: true}
	for _, c := range []struct {
		got, want string
	}{
		{SeverityUnauthRole(unknown), "high"}, {SeverityUnauthRole(read), "high"}, {SeverityUnauthRole(write), "critical"},
		{SeverityUnauthRole(jewel), "critical"}, {SeverityUnauthRole(none), "medium"},
		{SeveritySelfSignUp(read), "medium"}, {SeveritySelfSignUp(write), "high"}, {SeveritySelfSignUp(perms), "critical"},
		{SeveritySelfSignUp(jewel), "critical"}, {SeveritySelfSignUp(none), "low"}, {SeveritySelfSignUp(unknown), "medium"},
		{SeverityPublicBucket("read", false), "high"}, {SeverityPublicBucket("write", false), "critical"}, {SeverityPublicBucket("read", true), "critical"},
		{SeverityOldKey(jewel), "high"}, {SeverityOldKey(jewelW), "critical"},
	} {
		if c.got != c.want {
			t.Errorf("got %s want %s", c.got, c.want)
		}
	}
	if !none.Empty() || read.Empty() || unknown.Empty() {
		t.Error("Empty")
	}
}

func TestC6MergeReach(t *testing.T) {
	a := ExposureReach{Known: true, Source: ExposureReachFallbackName, Classes: []string{ActionClassRead},
		CrownJewels: []ExposureReachResource{{Ref: "j1"}}}
	b := ExposureReach{Known: false, Source: ExposureReachFallbackName, Classes: []string{ActionClassWrite},
		CrownJewels: []ExposureReachResource{{Ref: "j1"}, {Ref: "j2"}}}
	m := mergeReach(a, b)
	if m.Known || len(m.CrownJewels) != 2 || strings.Join(m.Classes, ",") != "read,write" || m.Statement != reachStatement {
		t.Errorf("merged %+v", m)
	}
}

func TestC6ArnPatternMatch(t *testing.T) {
	for _, c := range []struct {
		pat, arn string
		want     bool
	}{
		{"*", "arn:aws:s3:::crown", true},
		{"arn:aws:s3:::crown", "arn:aws:s3:::crown", true},
		{"arn:aws:s3:::crown/*", "arn:aws:s3:::crown", true},
		{"arn:aws:s3:::cro*", "arn:aws:s3:::crown", true},
		{"arn:aws:s3:::other", "arn:aws:s3:::crown", false},
		{"arn:aws:dynamodb:us-east-1:1:table/*", "arn:aws:dynamodb:us-east-1:1:table/payments", true},
		{"arn:aws:dynamodb:us-east-1:1:table/a*", "arn:aws:dynamodb:us-east-1:1:table/payments", false},
	} {
		if got := arnPatternMatch(c.pat, c.arn); got != c.want {
			t.Errorf("%s vs %s: %v", c.pat, c.arn, got)
		}
	}
	if !actionsTouchService([]string{"s3:GetObject"}, nil, "arn:aws:s3:::x") || actionsTouchService([]string{"sqs:SendMessage"}, nil, "arn:aws:s3:::x") {
		t.Error("actionsTouchService")
	}
}

// The log-search exposure reads only the log group, outcome and query class
// from the alert's evidence: never a search pattern.
func TestC6LogSearchFromEvidence(t *testing.T) {
	ev := `[{"event_name":"FilterLogEvents","request_facts":{"log_group_arn":"arn:aws:logs:us-east-1:111122223333:log-group:app:*",
	   "query_class":"credential_like","filter_pattern":"AKIA"},"outcome":"success"},
	  {"log_group":"arn:aws:logs:us-east-1:111122223333:log-group:app:*","query_class":"other","outcome":"denied"},
	  {"event_name":"ListBuckets"}]`
	got := logSearchFromEvidence(ev)
	if len(got) != 1 || got[0].Searches != 2 || got[0].Outcome != "succeeded" || got[0].Region != "us-east-1" ||
		got[0].AccountID != "111122223333" || !reflect.DeepEqual(got[0].QueryClasses, []string{"credential_like"}) {
		t.Fatalf("got %+v", got)
	}
	if strings.Contains(jsonOf(got), "AKIA") {
		t.Error("a search pattern leaked into the observation")
	}
}

func TestC6ExposureFixMode(t *testing.T) {
	p := &remPlan{kind: RemediationCognitoSignUp, mode: RemediationModeWrite}
	exposureFixMode(p, &RemediationBinding{TemplateVersion: "2026-11-25"})
	if p.mode != RemediationModePrepared || p.modeReason != RemReasonTemplateOutdated {
		t.Errorf("an old remediation stack must prepare: %+v", p)
	}
	p = &remPlan{kind: RemediationCognitoSignUp, mode: RemediationModeWrite}
	exposureFixMode(p, &RemediationBinding{TemplateVersion: awsdiscovery.ExposureFixTemplateVersion})
	if p.mode != RemediationModeWrite {
		t.Error("a current stack writes")
	}
	p = &remPlan{kind: RemediationRotateIAMKey, mode: RemediationModeWrite}
	exposureFixMode(p, &RemediationBinding{TemplateVersion: "2026-11-25"})
	if p.mode != RemediationModeWrite {
		t.Error("other kinds are unchanged")
	}
	if !mapsEqual(map[string]string{"a": "x", "b": ""}, map[string]string{"a": "x"}) || mapsEqual(map[string]string{"a": "x"}, map[string]string{"a": "y"}) {
		t.Error("mapsEqual")
	}
	for _, k := range exposureFixKinds {
		if !validRemediationKind(k) {
			t.Errorf("%s is not a remediation kind", k)
		}
	}
	if exposureProofMissing(&remediationRow{Kind: RemediationIAMDeleteUser}) == "" {
		t.Error("an unapproved deletion is never proven")
	}
}

func TestC6TierMap(t *testing.T) {
	for route, action := range map[string]string{"POST /api/iga/v1/exposures/scan": "exposure.scan",
		"POST /api/iga/v1/exposures/:id/reassess": "exposure.reassess",
		"POST /api/iga/v1/exposures/:id/accept":   "exposure.accept", "POST /api/iga/v1/exposures/:id/reopen": "exposure.reopen"} {
		m, p, _ := strings.Cut(route, " ")
		got, ok := GovRouteAction(m, p)
		if !ok || got != action {
			t.Errorf("%s -> %s %v", route, got, ok)
		}
		if !GovInTieredSurface(p) {
			t.Errorf("%s not in a tiered surface", p)
		}
	}
	if a, _ := GovActionFor("exposure.accept"); a.Tier != GovTier3 {
		t.Error("accepting an exposure is tier 3")
	}
}
