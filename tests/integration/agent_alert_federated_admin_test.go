package integration

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// AS-458, through the CloudTrail poll parser with the record shapes AWS
// documents: an administrator role opened through an identity provider raises
// D7 once per person, repository or identity pool, however AWS names each
// sign-in.
func TestFederatedSignInOpensAnAdminRole(t *testing.T) {
	const (
		admin  = "arn:aws:iam::" + c4Account + ":role/sso-admin"
		reader = "arn:aws:iam::" + c4Account + ":role/sso-reader"
		full   = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`
		narrow = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`
		ci     = "arn:aws:iam::" + c4Account + ":oidc-provider/ci.example.com"
		pool   = "cognito-identity.amazonaws.com:us-east-1:00000000-0000-0000-0000-000000000001"
	)
	db := igaDB(t)
	c4Setup(t, db)
	now := time.Now().UTC().Truncate(time.Second)
	n := 0
	at := func() time.Time { n++; return now.Add(time.Duration(n)*time.Second - 10*time.Minute) }
	// Each SAML name id is new; the session name is the person's.
	saml := func(role, person string, at time.Time) map[string]any {
		name := "_" + uuid.NewString()
		return c4Rec("fed-"+uuid.NewString(), at, "sts.amazonaws.com", "AssumeRoleWithSAML",
			map[string]any{"type": "SAMLUser", "principalId": "EXAMPLE/idp=:" + name, "userName": name, "identityProvider": "EXAMPLE/idp="},
			map[string]any{"requestParameters": map[string]any{"roleArn": role, "roleSessionName": person},
				"responseElements": map[string]any{"subject": name, "subjectType": "transient", "nameQualifier": "EXAMPLE/idp="}})
	}
	web := func(provider, subject string) map[string]any {
		return c4Rec("fed-"+uuid.NewString(), at(), "sts.amazonaws.com", "AssumeRoleWithWebIdentity",
			map[string]any{"type": "WebIdentityUser", "principalId": provider + ":" + subject, "userName": subject, "identityProvider": provider},
			map[string]any{"requestParameters": map[string]any{"roleArn": admin, "roleSessionName": "s"}})
	}
	world := func(name, adminDocument string) *c4World {
		w := c4NewWorld(t, db, name)
		adminRoleSeed(t, db, w, admin, adminDocument)
		adminRoleSeed(t, db, w, reader, narrow)
		return w
	}
	titles := func(w *c4World) []string {
		var out []string
		if err := db.Raw(`SELECT detection || ' ' || severity || ' ' || title FROM agent_alert WHERE workspace_id = ? ORDER BY first_seen`,
			w.g.ws).Scan(&out).Error; err != nil {
			t.Fatal(err)
		}
		return out
	}

	a := world("federated-a", full)
	c4Poll(t, a.g.ws, a.g.conn, saml(reader, "alex@example.com", at()), saml(admin, "alex@example.com", at()),
		saml(admin, "alex@example.com", at()), saml(admin, "sam@example.com", at()))
	c4Poll(t, a.g.ws, a.g.conn, saml(admin, "alex@example.com", at()),
		web(ci+":sts.amazonaws.com", "repo:acme/app:ref:refs/heads/main"), web(ci+":sts.amazonaws.com", "repo:acme/app:ref:refs/heads/fix"),
		web(pool, "us-east-1:"+uuid.NewString()), web(pool, "us-east-1:"+uuid.NewString()))
	got := titles(a)
	for i, who := range []string{"`alex@example.com`", "`sam@example.com`", "`repo:acme/app:ref:refs/heads/main`", "`us-east-1:"} {
		if len(got) != 4 || !strings.HasPrefix(got[i], "D7 medium ") || !strings.Contains(got[i], who) ||
			!strings.HasSuffix(got[i], ", a role configured with administrative permissions") {
			t.Fatalf("want one D7 each for two people, a repository and a pool:\n%s", strings.Join(got, "\n"))
		}
	}

	// A provider whose tokens name every run differently: six a day, not one per run.
	b := world("federated-b", full)
	for i := 0; i < 9; i++ {
		c4Poll(t, b.g.ws, b.g.conn, web(ci+":sts.amazonaws.com", "run-"+uuid.NewString()))
	}
	if got := titles(b); len(got) != 6 {
		t.Fatalf("%d alerts for nine runs, want 6:\n%s", len(got), strings.Join(got, "\n"))
	}

	// The same role name is no administrator in another workspace.
	c := world("federated-c", narrow)
	c4Poll(t, c.g.ws, c.g.conn, saml(admin, "alex@example.com", at()))
	if got := titles(c); len(got) != 0 {
		t.Fatalf("workspace C judged by A's inventory: %v", got)
	}

	// Opened before AuthSec watched the account: known, and not new later.
	d := world("federated-d", full)
	arExec(t, db, `UPDATE cloud_connector SET attrs = attrs || ?::jsonb WHERE workspace_id = ? AND id = ?`,
		fmt.Sprintf(`{"monitoring_since":%q}`, now.Add(-2*time.Hour).Format(time.RFC3339)), d.g.ws, d.g.conn)
	c4Poll(t, d.g.ws, d.g.conn, saml(admin, "alex@example.com", now.Add(-72*time.Hour)))
	c4Poll(t, d.g.ws, d.g.conn, saml(admin, "alex@example.com", at()))
	if got := titles(d); len(got) != 0 {
		t.Fatalf("a role this person opened before: %v", got)
	}
}
