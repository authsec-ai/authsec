package igaread

import (
	"testing"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/awsactions"
)

func stmt(actions, notActions []string, pos ...string) *reachStmt {
	s := &reachStmt{ID: uuid.New(), PolicyID: uuid.New(), actions: actions, notActions: notActions}
	for _, p := range pos {
		s.pos = append(s.pos, reachTarget{Text: p})
	}
	return s
}

func TestReachApplicable(t *testing.T) {
	s := stmt([]string{"s3:GetObject", "dynamodb:Query", "s3:DeleteObject"}, nil)
	acts := reachApplicable(s, "s3")
	if len(acts) != 2 {
		t.Fatalf("only S3's actions apply to a bucket: %+v", acts)
	}
	if acts := reachApplicable(stmt([]string{"sts:AssumeRole"}, nil), "iam"); len(acts) != 1 || acts[0].Class != awsactions.ClassCredentials {
		t.Fatalf("sts:AssumeRole applies to a role ARN: %+v", acts)
	}
	if acts := reachApplicable(stmt([]string{"*"}, nil), "s3"); len(acts) != 1 || acts[0].Class != awsactions.ClassPermissions {
		t.Fatalf("* on a bucket is S3's highest class: %+v", acts)
	}
	if acts := reachApplicable(stmt([]string{"*"}, nil), ""); len(acts) != 1 || acts[0].Class != awsactions.ClassCredentials {
		t.Fatalf("* on a selector is everything: %+v", acts)
	}
	if acts := reachApplicable(stmt(nil, []string{"s3:*"}), "s3"); acts != nil {
		t.Fatalf("NotAction s3:* leaves nothing of S3: %+v", acts)
	}
	if acts := reachApplicable(stmt(nil, []string{"s3:Put*"}), "s3"); len(acts) != 1 || acts[0].Class != awsactions.ClassPermissions {
		t.Fatalf("NotAction s3:Put* on a bucket: %+v", acts)
	}
	if acts := reachApplicable(stmt([]string{"madeup:Thing"}, nil), ""); len(acts) != 1 || acts[0].Class != awsactions.ClassUnknown {
		t.Fatalf("an unknown action is unknown, never read: %+v", acts)
	}
}

func TestReachDeniesAndBoundary(t *testing.T) {
	row := &ReachResource{Text: "arn:aws:s3:::b"}
	read := []ReachAction{{Action: "s3:GetObject", Class: awsactions.ClassRead}}
	both := []ReachAction{{Action: "s3:GetObject"}, {Action: "s3:PutObject"}}
	n := &reachNode{}

	n.denies = []*reachStmt{stmt([]string{"s3:*"}, nil, "*")}
	if d := reachDenies(n, row, read); len(d) != 1 || d[0].Covers != "all" || !reachFullyDenied(d) {
		t.Fatalf("s3:* on *: %+v", d)
	}
	n.denies = []*reachStmt{stmt([]string{"s3:Put*"}, nil, "arn:aws:s3:::b")}
	if d := reachDenies(n, row, both); len(d) != 1 || d[0].Covers != "some" || reachFullyDenied(d) {
		t.Fatalf("a deny of one of two actions: %+v", d)
	}
	n.denies = []*reachStmt{stmt([]string{"s3:*"}, nil, "arn:aws:s3:::other")}
	if d := reachDenies(n, row, read); len(d) != 0 {
		t.Fatalf("a deny of another bucket: %+v", d)
	}
	cond := stmt([]string{"*"}, nil, "*")
	cond.Conditional = true
	n.denies = []*reachStmt{cond}
	if d := reachDenies(n, row, read); len(d) != 1 || !d[0].Conditional || reachFullyDenied(d) {
		t.Fatalf("a conditional deny never fully denies: %+v", d)
	}
	// NotAction deny: denies everything except iam:* -> covers S3.
	n.denies = []*reachStmt{stmt(nil, []string{"iam:*"}, "*")}
	if d := reachDenies(n, row, read); len(d) != 1 || d[0].Covers != "all" {
		t.Fatalf("NotAction deny: %+v", d)
	}
	// NotResource on the deny excludes the bucket.
	nr := stmt([]string{"s3:*"}, nil, "*")
	nr.neg = []reachTarget{{Text: "arn:aws:s3:::b"}}
	n.denies = []*reachStmt{nr}
	if d := reachDenies(n, row, read); len(d) != 0 {
		t.Fatalf("NotResource excludes: %+v", d)
	}
	// AS-500: a boundary's own Deny refuses whatever the boundary allows, and
	// is named as the boundary's.
	own := stmt([]string{"s3:*"}, nil, "*")
	own.PolicyName, own.PolicyKind = "Ceiling", "boundary"
	n = &reachNode{boundary: []*reachStmt{stmt([]string{"*"}, nil, "*")}, boundaryDenies: []*reachStmt{own}}
	n.Boundary = &ReachPolicyRef{Name: "Ceiling"}
	if d := reachDenies(n, row, read); len(d) != 1 || d[0].Policy.Name != "Ceiling" || !reachFullyDenied(d) {
		t.Fatalf("the boundary's own deny: %+v", d)
	}

	n = &reachNode{}
	if reachBoundaryOf(n, row, read) != nil {
		t.Fatal("no boundary, no verdict")
	}
	n.Boundary = &ReachPolicyRef{Name: "b"}
	n.boundary = []*reachStmt{stmt([]string{"s3:Get*"}, nil, "*")}
	if b := reachBoundaryOf(n, row, read); b.Allows != "inside" {
		t.Fatalf("inside: %+v", b)
	}
	if b := reachBoundaryOf(n, row, both); b.Allows != "partly" {
		t.Fatalf("partly: %+v", b)
	}
	if b := reachBoundaryOf(n, row, []ReachAction{{Action: "s3:PutObject"}}); b.Allows != "outside" {
		t.Fatalf("outside: %+v", b)
	}
}

func TestReachTrust(t *testing.T) {
	role := "arn:aws:iam::111122223333:role/Admin"
	me := uuid.New()
	n := &reachNode{id: me, ReachPrincipal: ReachPrincipal{Account: "111122223333"}}
	acct, star, other := "aws_account", "*", "444455556666"
	mine := "111122223333"

	if via, _ := reachTrustFrom(n, reachAssumeRow{Src: &me}, role); via != "names_principal" {
		t.Fatalf("names: %s", via)
	}
	if via, _ := reachTrustFrom(n, reachAssumeRow{Resolved: &me}, role); via != "resolved_principal" {
		t.Fatalf("resolved: %s", via)
	}
	// Account trust without the principal's own permission: not followed.
	if via, _ := reachTrustFrom(n, reachAssumeRow{ExtKind: &acct, SubjectClaim: &mine}, role); via != "" {
		t.Fatalf("account trust without permission: %s", via)
	}
	n.allows = []*reachStmt{stmt([]string{"sts:AssumeRole"}, nil, "arn:aws:iam::111122223333:role/*")}
	if via, by := reachTrustFrom(n, reachAssumeRow{ExtKind: &acct, SubjectClaim: &mine}, role); via != "account_trust" || by == "" {
		t.Fatalf("account trust with permission: %s %s", via, by)
	}
	if via, _ := reachTrustFrom(n, reachAssumeRow{ExtKind: &acct, SubjectClaim: &star}, role); via != "account_trust" {
		t.Fatalf("any-principal trust with permission: %s", via)
	}
	if via, _ := reachTrustFrom(n, reachAssumeRow{ExtKind: &acct, SubjectClaim: &other}, role); via != "" {
		t.Fatalf("another account's trust: %s", via)
	}
	n.allows = []*reachStmt{stmt(nil, []string{"sts:*"}, "*")}
	if via, _ := reachTrustFrom(n, reachAssumeRow{ExtKind: &acct, SubjectClaim: &mine}, role); via != "" {
		t.Fatalf("NotAction sts:* never covers AssumeRole: %s", via)
	}
}

func TestReachRowState(t *testing.T) {
	for _, c := range []struct {
		conf, den, out int
		want           string
	}{
		{1, 0, 0, ReachConfigured}, {1, 3, 2, ReachConfigured}, {0, 2, 0, ReachDenied},
		{0, 0, 1, ReachOutsideBoundary}, {0, 1, 1, ReachRestricted},
	} {
		if got := reachRowState(c.conf, c.den, c.out); got != c.want {
			t.Errorf("reachRowState(%d, %d, %d) = %s, want %s", c.conf, c.den, c.out, got, c.want)
		}
	}
}
