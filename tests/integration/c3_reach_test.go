package integration

// GET /api/iga/v1/identities/:id/reach and the services.IdentityReach Go API
// (C3, SPEC-authsec-iga-backend.md §6.3), over a real scan and projection:
//
//   - a user's own, group and boundary policies; an account-root trust
//     followed only because the user's own Allow covers sts:AssumeRole on the
//     role; a role-to-role trust; the hop bound (truncated assume_hops) and
//     assume_hops=3 lifting it;
//   - a crown jewel known only from its AWS tag, reached through a selector;
//   - action classes per resource (delete, permissions, credentials, read),
//     an explicit Deny kept on the path (some / all -> denied), a statement
//     outside the user's boundary (outside_boundary), a Condition kept;
//   - an access key id resolves to its user;
//   - workspace B: 404 on the route and NotFound from the Go API, for the
//     identity and for the key.
//
// Needs IGA_TEST_DSN (skipped otherwise).

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/authsec-ai/authsec/internal/igaread"
	"github.com/authsec-ai/authsec/services"
)

const (
	c3DevKey   = "AKIAC3DEVKEY00000001"
	c3Payroll  = "arn:aws:s3:::c3-reach-payroll"
	c3OpsLogs  = "arn:aws:s3:::c3-ops-logs"
	c3Function = "arn:aws:lambda:us-east-1:" + accountA + ":function:c3-billing"
)

func c3Table() string { return "arn:aws:dynamodb:us-east-1:" + accountA + ":table/c3-orders" }
func c3Secret() string {
	return "arn:aws:secretsmanager:us-east-1:" + accountA + ":secret:c3-vault-AbCdEf"
}
func c3Key() string {
	return "arn:aws:kms:us-east-1:" + accountA + ":key/1234abcd-12ab-34cd-56ef-1234567890ab"
}

// c3ReachLab builds the account the reach test walks.
func c3ReachLab(t *testing.T) (*p2Lab, *p2Account) {
	t.Helper()
	l := newP2Lab(t, "c3-reach-a", true)
	a := l.account(accountA)
	userARN := "arn:aws:iam::" + accountA + ":user/c3-dev"
	adminARN := "arn:aws:iam::" + accountA + ":role/C3AdminRole"

	boundary := a.managed("C3DevBoundary", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow",`+
		`"Action":["dynamodb:*","s3:*","sts:AssumeRole"],"Resource":"*"}]}`)
	a.iam.users = append(a.iam.users, iamtypes.User{
		Arn: aws.String(userARN), UserName: aws.String("c3-dev"), UserId: aws.String("AIDAC3DEVUSER0000001"),
		Path: aws.String("/"), CreateDate: ago(0),
		PermissionsBoundary: &iamtypes.AttachedPermissionsBoundary{PermissionsBoundaryArn: aws.String(boundary),
			PermissionsBoundaryType: iamtypes.PermissionsBoundaryAttachmentTypePolicy},
	})
	dev := a.managed("C3DevPolicy", `{"Version":"2012-10-17","Statement":[`+
		`{"Sid":"Orders","Effect":"Allow","Action":["dynamodb:Query","dynamodb:DeleteItem"],"Resource":"`+c3Table()+`"},`+
		`{"Sid":"NoDelete","Effect":"Deny","Action":"dynamodb:DeleteItem","Resource":"`+c3Table()+`"},`+
		`{"Sid":"Admin","Effect":"Allow","Action":"sts:AssumeRole","Resource":"`+adminARN+`"},`+
		`{"Sid":"Buckets","Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::*",`+
		`"Condition":{"Bool":{"aws:SecureTransport":"true"}}},`+
		`{"Sid":"Billing","Effect":"Allow","Action":"lambda:InvokeFunction","Resource":"`+c3Function+`"}]}`)
	a.iam.attachedUserPolicies["c3-dev"] = []iamtypes.AttachedPolicy{{PolicyArn: aws.String(dev), PolicyName: aws.String("C3DevPolicy")}}
	a.iam.keys["c3-dev"] = []iamtypes.AccessKeyMetadata{{AccessKeyId: aws.String(c3DevKey), UserName: aws.String("c3-dev"),
		Status: iamtypes.StatusTypeActive, CreateDate: ago(0)}}

	ops := a.managed("C3OpsRead", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"`+c3OpsLogs+`"}]}`)
	a.iam.groups = append(a.iam.groups, iamtypes.GroupDetail{
		Arn: aws.String("arn:aws:iam::" + accountA + ":group/c3-ops"), GroupName: aws.String("c3-ops"),
		GroupId: aws.String("AGPAC3OPSGROUP000001"), Path: aws.String("/"), CreateDate: ago(0),
		AttachedManagedPolicies: []iamtypes.AttachedPolicy{{PolicyArn: aws.String(ops), PolicyName: aws.String("C3OpsRead")}},
	})
	a.iam.userGroups["c3-dev"] = []string{"c3-ops"}

	// The admin role trusts the account; the chain role trusts the admin
	// role; the deep role trusts the chain role.
	trustRole(a, "C3AdminRole", "AROAC3ADMINROLE00001", trustDoc(trustAllow(`{"AWS":"arn:aws:iam::`+accountA+`:root"}`, "sts:AssumeRole")))
	a.attach("C3AdminRole", a.managed("C3AdminPolicy", `{"Version":"2012-10-17","Statement":[`+
		`{"Effect":"Allow","Action":"iam:*","Resource":"*"},`+
		`{"Effect":"Allow","Action":"secretsmanager:GetSecretValue","Resource":"`+c3Secret()+`"}]}`))
	trustRole(a, "C3ChainRole", "AROAC3CHAINROLE00001", trustDoc(trustAllow(`{"AWS":"`+adminARN+`"}`, "sts:AssumeRole")))
	a.attach("C3ChainRole", a.managed("C3ChainKeys", `{"Version":"2012-10-17","Statement":[`+
		`{"Effect":"Allow","Action":"kms:Decrypt","Resource":"`+c3Key()+`"},`+
		`{"Effect":"Deny","Action":"kms:*","Resource":"*"}]}`))
	trustRole(a, "C3DeepRole", "AROAC3DEEPROLE000001", trustDoc(trustAllow(`{"AWS":"arn:aws:iam::`+accountA+`:role/C3ChainRole"}`, "sts:AssumeRole")))
	a.attach("C3DeepRole", a.managed("C3DeepPolicy", `{"Version":"2012-10-17","Statement":[`+
		`{"Effect":"Allow","Action":"dynamodb:Scan","Resource":"`+c3Table()+`"}]}`))

	// A crown jewel no statement names: known only from its tag.
	a.tagging = newFakeTagging()
	a.tagging.tag("us-east-1", services.DefaultCrownJewelTagKey, services.DefaultCrownJewelTagValue, c3Payroll)
	return l, a
}

func c3Row(t *testing.T, body map[string]any, text string) map[string]any {
	t.Helper()
	for _, r := range digl(body, "data", "resources") {
		if m, _ := r.(map[string]any); m != nil && m["text"] == text {
			return m
		}
	}
	return nil
}

func TestC3IdentityReach(t *testing.T) {
	l, a := c3ReachLab(t)
	l.scanAndProject(a)
	var userID, chainID string
	l.db.Raw(`SELECT id::text FROM iga_identity_accounts WHERE workspace_id = ? AND display_name = 'c3-dev'`, l.ws).Scan(&userID)
	l.db.Raw(`SELECT id::text FROM iga_identity_accounts WHERE workspace_id = ? AND display_name = 'C3ChainRole'`, l.ws).Scan(&chainID)
	if userID == "" || chainID == "" {
		t.Fatal("the projection wrote no identity for c3-dev or C3ChainRole")
	}
	api := l.api()

	code, body := api.get("/identities/identity:" + userID + "/reach")
	mustStatus(t, "reach", code, body, http.StatusOK)
	if digs(body, "data", "claim") != igaread.ReachClaim || digs(body, "data", "claim_text") == "" {
		t.Fatalf("claim: %v", dig(body, "data", "claim"))
	}
	if len(digl(body, "data", "limitations")) == 0 || digs(body, "meta", "graph_state") == "not_published" {
		t.Fatalf("limitations and meta: %v", body["meta"])
	}

	// Principals: the user, the admin role by account trust (permitted by
	// the user's own statement), the chain role by a trust naming the admin
	// role. The deep role is past the default two hops.
	principals := digl(body, "data", "principals")
	names := map[string]map[string]any{}
	for _, p := range principals {
		m := p.(map[string]any)
		names[m["name"].(string)] = m
	}
	if len(principals) != 3 || names["c3-dev"] == nil || names["C3AdminRole"] == nil || names["C3ChainRole"] == nil {
		t.Fatalf("principals: %v", principals)
	}
	adminHop := digl(names["C3AdminRole"], "path")
	if len(adminHop) != 2 || digs(adminHop[1], "via") != "account_trust" || digs(adminHop[1], "permitted_by") == "" {
		t.Fatalf("admin role path: %v", adminHop)
	}
	if chainHop := digl(names["C3ChainRole"], "path"); len(chainHop) != 3 || digs(chainHop[2], "via") != "names_principal" {
		t.Fatalf("chain role path: %v", chainHop)
	}
	if digs(names["c3-dev"], "boundary", "name") != "C3DevBoundary" || len(digl(names["c3-dev"], "groups")) != 1 {
		t.Fatalf("user boundary and groups: %v", names["c3-dev"])
	}
	if digs(body, "data", "truncated", "bound_by") != "assume_hops" {
		t.Fatalf("the hop bound must be stated: %v", dig(body, "data", "truncated"))
	}

	// The crown jewel, through the selector, first.
	rows := digl(body, "data", "resources")
	first := rows[0].(map[string]any)
	if first["text"] != c3Payroll || first["matched_by"] != "selector" || dig(first, "classification", "crown_jewel") != true ||
		first["class"] != "permissions" || first["highlight"] != true || first["conditional"] != true {
		t.Fatalf("crown jewel row: %v", first)
	}
	if p := digl(first, "paths"); len(p) == 0 || dig(p[0], "statement", "condition") == nil {
		t.Fatalf("the path keeps its condition: %v", first["paths"])
	}
	if num(body, "data", "summary", "crown_jewels") != 1 {
		t.Fatalf("summary: %v", dig(body, "data", "summary"))
	}

	// The table: delete (DeleteItem) beats read; the explicit Deny of
	// DeleteItem is kept and covers some of the path; inside the boundary.
	table := c3Row(t, body, c3Table())
	if table == nil || table["class"] != "delete" || table["state"] != "configured" {
		t.Fatalf("table row: %v", table)
	}
	tp := digl(table, "paths")[0]
	if d := digl(tp, "denies"); len(d) != 1 || digs(d[0], "covers") != "some" || digs(tp, "boundary", "allows") != "inside" {
		t.Fatalf("table path restrictions: %v", tp)
	}
	// The group's bucket: read, via the group.
	if ops := c3Row(t, body, c3OpsLogs); ops == nil || ops["class"] != "read" || digs(digl(ops, "paths")[0], "via_group", "name") != "c3-ops" {
		t.Fatalf("group row: %v", ops)
	}
	// The admin role itself: sts:AssumeRole is credentials.
	if role := c3Row(t, body, "arn:aws:iam::"+accountA+":role/C3AdminRole"); role == nil || role["class"] != "credentials" {
		t.Fatalf("assumable role row: %v", role)
	}
	// Through the admin role: the secret (read, two steps) and iam:* on *.
	if sec := c3Row(t, body, c3Secret()); sec == nil || sec["class"] != "read" || len(digl(digl(sec, "paths")[0], "steps")) != 2 {
		t.Fatalf("secret row: %v", sec)
	}
	if star := c3Row(t, body, "*"); star == nil || star["selector"] != true || star["class"] != "credentials" {
		t.Fatalf("iam:* on * row: %v", star)
	}
	// Through the chain role: kms:Decrypt, denied by the role's own kms:* Deny.
	if key := c3Row(t, body, c3Key()); key == nil || key["state"] != "denied" {
		t.Fatalf("denied key row: %v", key)
	}
	// Outside the user's boundary: lambda is not in it.
	if fn := c3Row(t, body, c3Function); fn == nil || fn["state"] != "outside_boundary" || fn["class"] != "write" {
		t.Fatalf("function row: %v", fn)
	}

	// assume_hops=3 walks the deep role and lifts the bound.
	code, body3 := api.get("/identities/" + userID + "/reach?assume_hops=3")
	mustStatus(t, "reach hops 3", code, body3, http.StatusOK)
	if len(digl(body3, "data", "principals")) != 4 || dig(body3, "data", "truncated") != nil {
		t.Fatalf("hops 3: principals %v truncated %v", digl(body3, "data", "principals"), dig(body3, "data", "truncated"))
	}
	if code, b := api.get("/identities/" + userID + "/reach?assume_hops=9"); code != http.StatusBadRequest {
		t.Fatalf("assume_hops over the ceiling: %d %v", code, b)
	}

	// The access key resolves to its user.
	code, bodyKey := api.get("/identities/" + c3DevKey + "/reach")
	mustStatus(t, "reach by key", code, bodyKey, http.StatusOK)
	if digs(bodyKey, "data", "identity", "ref") != "identity:"+userID || digs(bodyKey, "data", "access_key", "id") != c3DevKey ||
		len(digl(bodyKey, "data", "resources")) != len(rows) {
		t.Fatalf("reach by key: %v", dig(bodyKey, "data", "identity"))
	}

	// The Go API answers the same.
	ctx := context.Background()
	view, err := services.IdentityReach(ctx, l.db, l.ws, refUUID(t, "identity:"+userID), igaread.ReachOptions{})
	if err != nil || len(view.Resources) != len(rows) || view.Resources[0].Text != c3Payroll {
		t.Fatalf("Go API: %v %+v", err, view)
	}
	if kv, err := services.AccessKeyReach(ctx, l.db, l.ws, c3DevKey, igaread.ReachOptions{}); err != nil || kv.AccessKey == nil {
		t.Fatalf("Go API by key: %v %+v", err, kv)
	}

	// Workspace B: nothing of A's, by route or Go API.
	wsB := newWorkspace(t, l.db, "c3-reach-b")
	apiB := l.api().asWorkspace(wsB)
	for _, path := range []string{"/identities/" + userID + "/reach", "/identities/" + c3DevKey + "/reach",
		"/identities/" + chainID + "/reach"} {
		if code, b := apiB.get(path); code != http.StatusNotFound {
			t.Fatalf("B reading %s: %d %v", path, code, b)
		}
	}
	var ge *igaread.Error
	if _, err := services.IdentityReach(ctx, l.db, wsB, refUUID(t, "identity:"+userID), igaread.ReachOptions{}); !errors.As(err, &ge) || ge.Status != http.StatusNotFound {
		t.Fatalf("Go API for B: %v", err)
	}
	if _, err := services.AccessKeyReach(ctx, l.db, wsB, c3DevKey, igaread.ReachOptions{}); !errors.As(err, &ge) || ge.Status != http.StatusNotFound {
		t.Fatalf("Go API by key for B: %v", err)
	}
	// A context carrying another workspace is refused, never re-scoped.
	if _, err := services.IdentityReach(wsCtx(ctx, wsB), l.db, l.ws, refUUID(t, "identity:"+userID), igaread.ReachOptions{}); err == nil {
		t.Fatal("a mismatched context workspace must be refused")
	}
}

// AS-504: the list is ranked before it is cut, so what a pattern matches last
// is kept when it matters most.
func TestC3ReachKeepsTheMostSensitiveWhenCut(t *testing.T) {
	l, a := c3ReachLab(t)
	l.scanAndProject(a)
	p3exec(t, l.db, `INSERT INTO cloud_resource (id, workspace_id, connector_id, kind, native_id, name, sensitivity)
		SELECT gen_random_uuid(), c.workspace_id, c.connector_id, 's3_bucket', 'arn:aws:s3:::c3-' || b.name, 'c3-' || b.name, b.sensitivity
		  FROM (SELECT workspace_id, connector_id FROM cloud_resource WHERE workspace_id = ? LIMIT 1) c,
		       (SELECT 'a-' || lpad(n::text, 4, '0') AS name, 'med' AS sensitivity FROM generate_series(1, ?) n
		        UNION ALL SELECT 'z-last', 'high') b`, l.ws, igaread.ReachRowCap+100)
	var userID string
	l.db.Raw(`SELECT id::text FROM iga_identity_accounts WHERE workspace_id = ? AND display_name = 'c3-dev'`, l.ws).Scan(&userID)

	code, body := l.api().get("/identities/" + userID + "/reach?assume_hops=3")
	mustStatus(t, "reach", code, body, http.StatusOK)
	rows := digl(body, "data", "resources")
	if len(rows) != igaread.ReachRowCap || digs(body, "data", "truncated", "bound_by") != "resources" {
		t.Fatalf("rows %d, truncated %v", len(rows), dig(body, "data", "truncated"))
	}
	if digs(rows[0], "text") != c3Payroll || c3Row(t, body, "arn:aws:s3:::c3-z-last") == nil {
		t.Fatalf("the crown jewel and the highly sensitive bucket must be kept: first %v", dig(rows[0], "text"))
	}
}
