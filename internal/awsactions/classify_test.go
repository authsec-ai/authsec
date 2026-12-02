package awsactions

import (
	"sort"
	"strings"
	"testing"
)

func TestClassifyExactActions(t *testing.T) {
	cases := map[string]Class{
		// Read and list (AWS Read / List levels).
		"s3:GetObject":                  ClassRead,
		"s3:ListBucket":                 ClassRead,
		"logs:FilterLogEvents":          ClassRead,
		"secretsmanager:GetSecretValue": ClassRead, // reads a secret, creates none (C3-2)
		"sts:GetCallerIdentity":         ClassRead,
		"ec2:DescribeInstances":         ClassRead,
		// Write, tagging included.
		"s3:PutObject":          ClassWrite,
		"s3:PutObjectTagging":   ClassWrite,
		"iam:TagRole":           ClassWrite,
		"lambda:InvokeFunction": ClassWrite,
		// Delete: destructive verbs, and the curated / igagov lists.
		"s3:DeleteObject":              ClassDelete,
		"ec2:TerminateInstances":       ClassDelete,
		"sqs:PurgeQueue":               ClassDelete,
		"kms:ScheduleKeyDeletion":      ClassDelete,
		"kms:DisableKey":               ClassDelete,
		"s3:PutLifecycleConfiguration": ClassDelete,
		// Permissions: the reference's IsPermissionManagement and the curated list.
		"iam:PutRolePolicy":                     ClassPermissions,
		"iam:AttachRolePolicy":                  ClassPermissions,
		"iam:UpdateAssumeRolePolicy":            ClassPermissions,
		"iam:PassRole":                          ClassPermissions,
		"iam:CreateRole":                        ClassPermissions,
		"iam:AddUserToGroup":                    ClassPermissions,
		"iam:DeleteRolePolicy":                  ClassPermissions, // permission change beats delete
		"s3:PutBucketPolicy":                    ClassPermissions,
		"s3:PutBucketPublicAccessBlock":         ClassPermissions,
		"lambda:AddPermission":                  ClassPermissions, // in igagov's read block list
		"kms:CreateGrant":                       ClassPermissions,
		"cognito-identity:SetIdentityPoolRoles": ClassPermissions,
		"ec2:AssociateIamInstanceProfile":       ClassPermissions,
		// Credentials.
		"iam:CreateAccessKey":                        ClassCredentials,
		"iam:CreateLoginProfile":                     ClassCredentials,
		"sts:AssumeRole":                             ClassCredentials,
		"sts:GetSessionToken":                        ClassCredentials,
		"cognito-idp:SignUp":                         ClassCredentials,
		"cognito-idp:InitiateAuth":                   ClassCredentials,
		"cognito-identity:GetCredentialsForIdentity": ClassCredentials,
		"ec2:CreateKeyPair":                          ClassCredentials,
		"ecr:GetAuthorizationToken":                  ClassCredentials,
		// Unknown: never read.
		"s3:NoSuchAction":      ClassUnknown,
		"madeup:GetEverything": ClassUnknown,
		"not-an-action":        ClassUnknown,
		"":                     ClassUnknown,
	}
	for action, want := range cases {
		if got := Classify(action); got.Class != want {
			t.Errorf("Classify(%q) = %s (%+v), want %s", action, got.Class, got, want)
		}
	}
	// Case does not matter for action names (IAM matches them case-insensitively).
	if Classify("S3:getobject").Class != ClassRead || Classify("IAM:passrole").Class != ClassPermissions {
		t.Fatal("action names are case-insensitive")
	}
}

func TestClassifyPatterns(t *testing.T) {
	cases := map[string]Class{
		"*":                ClassCredentials,
		"*:*":              ClassCredentials,
		"s3:*":             ClassPermissions,
		"s3:Get*":          ClassRead, // GetObject, GetBucketPolicy... all Read in the reference
		"s3:Put*":          ClassPermissions,
		"s3:Delete*":       ClassPermissions, // DeleteBucketPolicy
		"s3:DeleteObject*": ClassDelete,
		"iam:Get*":         ClassRead,
		"iam:List*":        ClassRead,
		"iam:Create*":      ClassCredentials,
		"sts:*":            ClassCredentials,
		"logs:*":           ClassPermissions,
		"dynamodb:Query":   ClassRead,
		"s3:Nope*":         ClassUnknown, // matches nothing known
		"madeup:*":         ClassUnknown, // a service whose actions cannot be listed
		"madeup:Get*":      ClassUnknown,
	}
	for p, want := range cases {
		got := Classify(p)
		if got.Class != want {
			t.Errorf("Classify(%q) = %s (%+v), want %s", p, got.Class, got, want)
		}
		if want != ClassUnknown && got.Matched == 0 {
			t.Errorf("Classify(%q) matched nothing yet claims %s", p, got.Class)
		}
	}
}

func TestClassifyOnAService(t *testing.T) {
	// * on an S3 bucket means S3's actions there: the highest is permissions,
	// not IAM's credentials.
	if r, ok := ClassifyOn("*", "s3"); !ok || r.Class != ClassPermissions {
		t.Fatalf("* on s3: %+v %v", r, ok)
	}
	if r, ok := ClassifyOn("s3:GetObject", "s3"); !ok || r.Class != ClassRead {
		t.Fatalf("s3:GetObject on s3: %+v %v", r, ok)
	}
	if _, ok := ClassifyOn("dynamodb:Query", "s3"); ok {
		t.Fatal("a DynamoDB action applies to no S3 resource")
	}
	if r, ok := ClassifyOn("s*:Get*", "s3"); !ok || r.Class != ClassRead {
		t.Fatalf("service wildcard on s3: %+v %v", r, ok)
	}
}

func TestClassifyExcept(t *testing.T) {
	// NotAction s3:* on S3: nothing of S3 is left.
	if r := ClassifyExcept("s3", []string{"s3:*"}); r.Class != ClassUnknown || r.Matched != 0 {
		t.Fatalf("NotAction s3:* on s3: %+v", r)
	}
	// NotAction of the writes leaves reads... and permissions (Put* excluded,
	// DeleteBucketPolicy is not).
	r := ClassifyExcept("s3", []string{"s3:Put*"})
	if r.Class != ClassPermissions || r.Matched == 0 {
		t.Fatalf("NotAction s3:Put* on s3: %+v", r)
	}
	if r := ClassifyExcept("iam", []string{"iam:*"}); r.Matched != 0 {
		t.Fatalf("NotAction iam:* on iam: %+v", r)
	}
	if r := ClassifyExcept("madeup", nil); r.Class != ClassUnknown {
		t.Fatalf("unvendored service: %+v", r)
	}
	if r := ClassifyExcept("*", []string{"iam:*", "sts:*"}); r.Class != ClassCredentials {
		// cognito-idp:SignUp and ec2:CreateKeyPair are still in.
		t.Fatalf("NotAction iam/sts on *: %+v", r)
	}
}

func TestGlobAndCovers(t *testing.T) {
	for _, c := range []struct {
		p, s string
		want bool
	}{
		{"*", "anything", true}, {"s3:Get*", "s3:GetObject", true}, {"s3:Get?bject", "s3:GetObject", true},
		{"s3:Get*", "s3:PutObject", false}, {"a*b*c", "aXXbYYc", true}, {"a*b*c", "aXXbYY", false},
		{"", "", true}, {"", "x", false},
	} {
		if got := Match(c.p, c.s); got != c.want {
			t.Errorf("Match(%q, %q) = %v", c.p, c.s, got)
		}
	}
	if !MatchARN("arn:aws:s3:::pay*", "arn:aws:s3:::payroll") || MatchARN("arn:aws:s3:::Pay*", "arn:aws:s3:::payroll") {
		t.Fatal("ARN matching is case-sensitive")
	}
	for _, c := range []struct{ outer, inner, want string }{
		{"*", "s3:GetObject", "all"}, {"s3:*", "s3:GetObject", "all"}, {"s3:Get*", "s3:GetObject", "all"},
		{"s3:Put*", "s3:GetObject", "none"}, {"s3:*", "s3:Get*", "all"}, {"s3:Get*", "s3:*", "some"},
		{"s3:GetObject", "s3:Get*", "some"}, {"dynamodb:*", "s3:Get*", "none"},
	} {
		if got := Covers(c.outer, c.inner); got != c.want {
			t.Errorf("Covers(%q, %q) = %s, want %s", c.outer, c.inner, got, c.want)
		}
	}
}

// The vendored table is well formed and says where it came from.
func TestServiceReferenceTable(t *testing.T) {
	src := ReferenceSource()
	if !strings.Contains(src, "servicereference.us-east-1.amazonaws.com/v1/") || !strings.Contains(src, "read 20") {
		t.Fatalf("table header does not name its source and date: %q", src)
	}
	seenSvc := map[string]bool{}
	lines := strings.Split(serviceReferenceTSV, "\n")
	var data []string
	for i, l := range lines {
		l = strings.TrimRight(l, "\r")
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		parts := strings.Split(l, "\t")
		if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
			t.Fatalf("line %d malformed: %q", i+1, l)
		}
		if strings.Trim(parts[2], "WLPT") != "" && parts[2] != "-" {
			t.Fatalf("line %d flags %q", i+1, parts[2])
		}
		seenSvc[parts[0]] = true
		data = append(data, l)
	}
	if !sort.StringsAreSorted(data) {
		t.Fatal("table is not sorted (regenerate it with gen/main.go)")
	}
	for i := 1; i < len(data); i++ {
		if data[i] == data[i-1] {
			t.Fatalf("duplicate line %q", data[i])
		}
	}
	for _, svc := range VendoredServices {
		if !seenSvc[svc] {
			t.Errorf("service %s is declared vendored but has no actions in the table", svc)
		}
		delete(seenSvc, svc)
	}
	if len(seenSvc) != 0 {
		t.Errorf("table has services not declared in VendoredServices: %v", seenSvc)
	}
}

// Every curated action of a vendored service exists in the vendored table:
// a misspelt entry would classify nothing.
func TestCuratedActionsExist(t *testing.T) {
	ref := reference()
	for _, a := range curatedActions() {
		svc, act, ok := strings.Cut(strings.ToLower(a), ":")
		if !ok {
			t.Errorf("curated entry %q is not service:action", a)
			continue
		}
		if strings.ContainsAny(act, "*?") {
			t.Errorf("curated entry %q is a pattern; list actions", a)
			continue
		}
		if !Vendored(svc) {
			continue
		}
		if _, ok := ref.index[svc+":"+act]; !ok {
			t.Errorf("curated action %s is not in the AWS service reference for %s", a, svc)
		}
	}
}
