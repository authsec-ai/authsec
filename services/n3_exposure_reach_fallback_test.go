package services

import (
	"strings"
	"testing"
)

// DECISION N3-6: the exposure reach fallback applies unconditional explicit
// denies and the permissions boundary from the stored documents; a boundary
// that was not collected makes the reach unknown.
func TestN3FallbackReachAppliesDeniesAndBoundary(t *testing.T) {
	jewels := []fallbackJewel{
		{NativeID: "arn:aws:dynamodb:us-east-1:111122223333:table/payments", Name: "payments"},
		{NativeID: "arn:aws:s3:::crown-backups", Name: "crown-backups"},
	}
	admin := fallbackPolicy{Path: "policy Admin", Document: `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`}

	// No deny, no boundary: every class, both jewels (the old answer).
	r := fallbackIdentityReach([]fallbackPolicy{admin}, jewels)
	if !r.Known || len(r.CrownJewels) != 2 || !r.HasClass(ActionClassPermissions) {
		t.Fatalf("unbounded: %+v", r)
	}

	// An explicit deny on the payments table removes that jewel; a
	// conditional deny is not applied, and the reach says so.
	deny := fallbackPolicy{Path: "policy DenyPayments", Document: `{"Statement":[
		{"Effect":"Deny","Action":"dynamodb:*","Resource":"arn:aws:dynamodb:us-east-1:111122223333:table/payments"},
		{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"Bool":{"aws:MultiFactorAuthPresent":"false"}}}]}`}
	ddb := fallbackPolicy{Path: "policy Dynamo", Document: `{"Statement":[{"Effect":"Allow","Action":"dynamodb:*","Resource":"*"}]}`}
	r = fallbackIdentityReach([]fallbackPolicy{ddb, deny}, jewels)
	if !r.Known || len(r.CrownJewels) != 0 {
		t.Fatalf("a deny on the jewel must remove it: %+v", r.CrownJewels)
	}
	if !strings.Contains(strings.Join(r.Notes, ";"), "conditional denies are not applied") {
		t.Errorf("notes: %v", r.Notes)
	}
	// A deny covering the whole grant removes it entirely.
	denyAll := fallbackPolicy{Path: "policy DenyDynamo", Document: `{"Statement":[{"Effect":"Deny","Action":"dynamodb:*","Resource":"*"}]}`}
	if r = fallbackIdentityReach([]fallbackPolicy{ddb, denyAll}, jewels); len(r.Resources) != 0 || len(r.Classes) != 0 ||
		!strings.Contains(strings.Join(r.Notes, ";"), "explicit deny covers") {
		t.Fatalf("a deny covering the grant: %+v", r)
	}

	// A permissions boundary that allows only S3 reads: Admin is narrowed
	// to s3:Get*/List* -- the bucket jewel read-only, no table, no
	// permissions or credentials class.
	boundary := fallbackPolicy{Path: "boundary ReadS3", Boundary: true,
		Document: `{"Statement":[{"Effect":"Allow","Action":["s3:Get*","s3:List*"],"Resource":"*"}]}`}
	r = fallbackIdentityReach([]fallbackPolicy{admin, boundary}, jewels)
	if !r.Known || r.HasClass(ActionClassPermissions, ActionClassCredentials, ActionClassWrite, ActionClassDelete) {
		t.Fatalf("the boundary must narrow the reach to reads: %+v", r)
	}
	if len(r.CrownJewels) != 1 || r.CrownJewels[0].Name != "crown-backups" || strings.Join(r.CrownJewels[0].Classes, ",") != ActionClassRead {
		t.Fatalf("jewels within the boundary: %+v", r.CrownJewels)
	}
	// A boundary on another resource only: nothing reaches the jewels.
	elsewhere := fallbackPolicy{Path: "boundary Elsewhere", Boundary: true,
		Document: `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"arn:aws:s3:::scratch/*"}]}`}
	if r = fallbackIdentityReach([]fallbackPolicy{admin, elsewhere}, jewels); len(r.CrownJewels) != 0 {
		t.Fatalf("a boundary elsewhere: %+v", r.CrownJewels)
	}
	// A boundary deny counts as a deny.
	bdeny := fallbackPolicy{Path: "boundary DenyBackups", Boundary: true, Document: `{"Statement":[
		{"Effect":"Allow","Action":"*","Resource":"*"},
		{"Effect":"Deny","Action":"s3:*","Resource":"arn:aws:s3:::crown-backups"}]}`}
	if r = fallbackIdentityReach([]fallbackPolicy{admin, bdeny}, jewels); len(r.CrownJewels) != 1 || r.CrownJewels[0].Name != "payments" {
		t.Fatalf("a boundary deny: %+v", r.CrownJewels)
	}

	// A boundary whose document was not collected: unknown, never the
	// unbounded grants.
	missing := fallbackPolicy{Path: "boundary Missing", Boundary: true}
	if r = fallbackIdentityReach([]fallbackPolicy{admin, missing}, jewels); r.Known || len(r.CrownJewels) != 0 || len(r.Classes) != 0 ||
		!strings.Contains(strings.Join(r.Notes, ";"), "not collected") {
		t.Fatalf("an uncollected boundary must make the reach unknown: %+v", r)
	}
}
