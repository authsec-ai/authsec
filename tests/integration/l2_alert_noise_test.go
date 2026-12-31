package integration

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/services"
)

// L2 (PR #114 review §1.3): known automation is quiet in a reviewable way,
// real attacks stay loud. Sanitized CloudTrail records enter through the REAL
// stream endpoint (and the poll parser for day 1); declarations and
// suppressions go through the production routes with two people.

const (
	l2TFRole  = "arn:aws:iam::111111111111:role/terraform-ci"
	l2ESORole = "arn:aws:iam::111111111111:role/external-secrets"
	l2GHRole  = "arn:aws:iam::111111111111:role/gh-deploy"
	l2GHOIDC  = "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"
	l2TFUA    = "APN/1.0 HashiCorp/1.0 Terraform/1.9.0 (+https://www.terraform.io) terraform-provider-aws/5.50.0 aws-sdk-go-v2/1.27.0 os/linux"
	l2ESOUA   = "aws-sdk-go/1.50.0 (go1.22; linux; amd64) external-secrets/v0.9.0"
)

// l2Session is an assumed-role userIdentity of role with key, issued at
// created; ctx adds sessionContext fields (webIdFederationData).
func l2Session(role, sess, key string, created time.Time, ctx map[string]any) map[string]any {
	name := role[strings.LastIndex(role, "/")+1:]
	sc := map[string]any{"sessionIssuer": map[string]any{"type": "Role", "arn": role, "principalId": "AROA" + strings.ToUpper(strings.ReplaceAll(name, "-", ""))},
		"attributes": map[string]any{"creationDate": created.UTC().Format(time.RFC3339)}}
	for k, v := range ctx {
		sc[k] = v
	}
	return map[string]any{"type": "AssumedRole", "arn": "arn:aws:sts::111111111111:assumed-role/" + name + "/" + sess, "accountId": c4Account,
		"accessKeyId": key, "principalId": "AROA" + strings.ToUpper(strings.ReplaceAll(name, "-", "")) + ":" + sess, "sessionContext": sc}
}

// l2Rec is one record with its own source address and user agent.
func l2Rec(id string, at time.Time, src, name string, ident map[string]any, ip, ua string, extra map[string]any) map[string]any {
	r := c4Rec(id, at, src, name, ident, extra)
	r["sourceIPAddress"], r["userAgent"] = ip, ua
	return r
}

// l2Day is one normal day of automation from base: a Terraform apply that
// changes IAM (a CreateRole whose trust policy carries a 12-digit ExternalId),
// External Secrets' hourly sweeps of the same three secrets, and a GitHub
// Actions run (OIDC credentials issued to the runner and used at once).
func l2Day(base time.Time, day string) []map[string]any {
	var out []map[string]any
	id := func() string { return fmt.Sprintf("l2-%s-%02d-%s", day, len(out), uuid.NewString()[:6]) }
	// Terraform.
	tf := l2Session(l2TFRole, "tf-"+day, "ASIATF"+strings.ToUpper(day)+"00000001", base, nil)
	trust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole",` +
		`"Condition":{"StringEquals":{"sts:ExternalId":"123456789012"}}}]}`
	out = append(out, l2Rec(id(), base.Add(5*time.Second), "iam.amazonaws.com", "CreateRole", tf, "198.51.100.60", l2TFUA,
		map[string]any{"requestParameters": map[string]any{"roleName": "app-" + day, "assumeRolePolicyDocument": trust,
			"description": "managed by terraform, build 444444444444"}}))
	out = append(out, l2Rec(id(), base.Add(8*time.Second), "iam.amazonaws.com", "AttachRolePolicy", tf, "198.51.100.60", l2TFUA,
		map[string]any{"requestParameters": map[string]any{"roleName": "app-" + day, "policyArn": "arn:aws:iam::aws:policy/AWSLambdaExecute"}}))
	out = append(out, l2Rec(id(), base.Add(9*time.Second), "iam.amazonaws.com", "PutRolePolicy", tf, "198.51.100.60", l2TFUA,
		map[string]any{"requestParameters": map[string]any{"roleName": "app-" + day, "policyName": "inline"}}))
	// External Secrets: three hourly sweeps.
	for h := 0; h < 3; h++ {
		at := base.Add(time.Duration(h)*time.Hour + time.Minute)
		eso := l2Session(l2ESORole, "eso-"+day, fmt.Sprintf("ASIAESO%s%07d", strings.ToUpper(day), h), at, nil)
		out = append(out, l2Rec(id(), at, "secretsmanager.amazonaws.com", "ListSecrets", eso, "10.0.12.5", l2ESOUA, nil))
		for i, s := range []string{"app/db", "app/api", "app/cache"} {
			out = append(out, l2Rec(id(), at.Add(time.Duration(i+1)*time.Second), "secretsmanager.amazonaws.com", "GetSecretValue", eso,
				"10.0.12.5", l2ESOUA, map[string]any{"requestParameters": map[string]any{"secretId": s}, "readOnly": true}))
		}
	}
	// GitHub Actions: the runner exchanges its OIDC token, then deploys.
	ghKey := "ASIAGH" + strings.ToUpper(day) + "0000000001"
	at := base.Add(10 * time.Minute)
	webUser := map[string]any{"type": "WebIdentityUser", "principalId": l2GHOIDC + ":sts.amazonaws.com:repo:acme/app:ref:refs/heads/main",
		"userName": "repo:acme/app:ref:refs/heads/main", "identityProvider": l2GHOIDC}
	out = append(out, l2Rec(id(), at, "sts.amazonaws.com", "AssumeRoleWithWebIdentity", webUser, "198.51.100.70", "aws-sdk-nodejs/2.1 configure-aws-credentials",
		map[string]any{"requestParameters": map[string]any{"roleArn": l2GHRole, "roleSessionName": "GitHubActions"},
			"responseElements": map[string]any{"credentials": map[string]any{"accessKeyId": ghKey}}}))
	gh := l2Session(l2GHRole, "GitHubActions", ghKey, at, map[string]any{"webIdFederationData": map[string]any{"federatedProvider": l2GHOIDC}})
	out = append(out, l2Rec(id(), at.Add(5*time.Second), "s3.amazonaws.com", "PutObject", gh, "198.51.100.71", "aws-cli/2.15.0",
		map[string]any{"requestParameters": map[string]any{"bucketName": "artifacts", "key": "build/" + day + ".zip"}, "eventCategory": "Data"}))
	out = append(out, l2Rec(id(), at.Add(9*time.Second), "lambda.amazonaws.com", "UpdateFunctionCode20150331v2", gh, "198.51.100.71", "aws-cli/2.15.0",
		map[string]any{"requestParameters": map[string]any{"functionName": "api"}}))
	return out
}

// l2Declare requests a declaration as the author and approves it as the
// approver (the author may not), returning the declaration's id.
func l2Declare(t *testing.T, db *gorm.DB, api *p3OwnersAPI, tokAuthor, tokApprover string, ws uuid.UUID, body map[string]any) uuid.UUID {
	t.Helper()
	code, out := arCall(t, api, http.MethodPost, "/automation-identities", tokAuthor, body)
	pc := digs(out, "pending_change_id")
	if code != http.StatusAccepted || pc == "" || digs(out, "pending_kind") != services.ApprovalKindPendingChange ||
		digs(out, "data", "pending_change", "state") != "pending" {
		t.Fatalf("declare: %d %v", code, out)
	}
	if n := arCount(t, db, `SELECT count(*) FROM agent_automation_identity WHERE workspace_id = ?
	                          AND principal_pattern = ? AND state = 'active'`, ws, body["principal_pattern"]); n != 0 {
		t.Fatalf("a declaration is in force before a second person approved it")
	}
	if code, out := pcCall(t, api, http.MethodPost, "/pending-changes/"+pc+"/approve", tokAuthor, nil); code != http.StatusForbidden ||
		!strings.Contains(mustJSONString(out), "self_approval") {
		t.Fatalf("the requester approved their own declaration: %d %v", code, out)
	}
	if code, out := pcCall(t, api, http.MethodPost, "/pending-changes/"+pc+"/approve", tokApprover, nil); code != http.StatusOK {
		t.Fatalf("approve: %d %v", code, out)
	}
	var ids []uuid.UUID
	db.Raw(`SELECT id FROM agent_automation_identity WHERE workspace_id = ? AND principal_pattern = ? AND state = 'active'`,
		ws, body["principal_pattern"]).Scan(&ids)
	if len(ids) != 1 {
		t.Fatalf("declaration rows %v", ids)
	}
	return ids[0]
}

func TestL2NormalAutomationDayRaisesNoNewHighAlert(t *testing.T) {
	db := igaDB(t)
	r := c4Setup(t, db)
	w := c4NewWorld(t, db, "l2-normal-day")
	b := c4NewWorld(t, db, "l2-normal-day-b")
	arGrantApprove(t, db, w.g.ws, w.g.author)
	arGrantApprove(t, db, w.g.ws, w.g.approver)
	for _, role := range []string{l2TFRole, l2ESORole, l2GHRole} {
		r.set(w.g.ws, role, agentruntime.Subject{IdentityID: uuid.New(), ConnectorID: w.g.conn, Name: role[strings.LastIndex(role, "/")+1:]})
	}
	api := p3NewOwnersAPI(t, db)
	tokAuthor := api.token(w.g.ws, w.g.author, w.g.authorMember, arAll)
	tokApprover := api.token(w.g.ws, w.g.approver, w.g.membershipOf(w.g.approver), arAll)
	tokB := api.token(b.g.ws, b.g.author, b.g.authorMember, arAll)
	now := time.Now().UTC().Truncate(time.Second)

	// Day 1, two days ago: the identities are new and learn (alerts may open).
	agentruntime.ResetSinks() // also clears the resolver
	agentruntime.SetResolver(r)
	agentruntime.RegisterSink(services.NewAgentEvidenceSink(db))
	agentruntime.RegisterSink(services.NewAgentAlertSink(db).WithClock(func() time.Time { return now.Add(-50 * time.Hour) }))
	c4Poll(t, w.g.ws, w.g.conn, l2Day(now.Add(-49*time.Hour), "d1")...)
	if n := arCount(t, db, `SELECT count(*) FROM agent_alert WHERE workspace_id = ? AND detection = 'R-XACCOUNT'`, w.g.ws); n != 0 {
		t.Errorf("a CreateRole whose policy holds a 12-digit number raised R-XACCOUNT (%d)", n)
	}
	before := arCount(t, db, `SELECT count(*) FROM agent_alert WHERE workspace_id = ? AND severity = 'high'`, w.g.ws)

	// The workspace declares its automation (data, two people).
	tfDecl := l2Declare(t, db, api, tokAuthor, tokApprover, w.g.ws, map[string]any{"kind": "iac", "principal_pattern": l2TFRole,
		"user_agent_product": "terraform", "d3_effect": "quiet", "reason": "Terraform pipeline"})
	esoDecl := l2Declare(t, db, api, tokAuthor, tokApprover, w.g.ws, map[string]any{"kind": "secrets_sync", "principal_pattern": l2ESORole,
		"user_agent_product": "external-secrets", "reason": "External Secrets Operator"})
	if code, out := arCall(t, api, http.MethodGet, "/automation-identities?state=active", tokAuthor, nil); code != http.StatusOK || len(digl(out, "data")) != 2 {
		t.Errorf("A lists its declarations: %d %v", code, out)
	}
	if code, out := arCall(t, api, http.MethodGet, "/automation-identities", tokB, nil); code != http.StatusOK || len(digl(out, "data")) != 0 {
		t.Errorf("B lists A's declarations: %d %v", code, out)
	}
	if code, _ := arCall(t, api, http.MethodPost, "/automation-identities/"+tfDecl.String()+"/end", tokB, map[string]any{"reason": "x"}); code != http.StatusNotFound {
		t.Errorf("B ends A's declaration: %d", code)
	}

	// Day 2, now, through the stream: the same work.
	agentruntime.ResetSinks() // also clears the resolver
	agentruntime.SetResolver(r)
	agentruntime.RegisterSink(services.NewAgentEvidenceSink(db))
	agentruntime.RegisterSink(services.NewAgentAlertSink(db))
	var envs []map[string]any
	for _, rec := range l2Day(now.Add(-150*time.Minute), "d2") {
		envs = append(envs, c4Envelope(rec))
	}
	if code, body := c4Post(t, c4Engine(db), w.secret, envs...); code != http.StatusAccepted {
		t.Fatalf("stream ingest: %d %s", code, body)
	}
	var newHigh []c4AlertRow
	db.Raw(`SELECT detection, title, severity FROM agent_alert WHERE workspace_id = ? AND severity = 'high' AND created_at >= ?`,
		w.g.ws, now.Add(-time.Minute)).Scan(&newHigh)
	if len(newHigh) != 0 {
		t.Errorf("a normal automation day opened %d new high alert(s): %+v (day 1: %d)", len(newHigh), newHigh, before)
	}
	for _, d := range []string{"R-XACCOUNT", "R-FAST-PIVOT"} {
		if n := arCount(t, db, `SELECT count(*) FROM agent_alert WHERE workspace_id = ? AND detection = ?`, w.g.ws, d); n != 0 {
			t.Errorf("%s raised %d alert(s) on automation", d, n)
		}
	}
	// What the declarations quieted is counted, not dropped.
	if n := arCount(t, db, `SELECT hit_count FROM agent_automation_identity WHERE workspace_id = ? AND id = ?`, w.g.ws, tfDecl); n != 3 {
		t.Errorf("Terraform declaration counted %d quiet D3 hits, want 3", n)
	}
	// External Secrets: its 3 quiet sweeps, plus each repeat GetSecretValue
	// D1 would have raised (N1-5: D1 runs for every principal; a declared
	// secrets_sync identity's repeat read is quiet, counted here).
	if n := arCount(t, db, `SELECT hit_count FROM agent_automation_identity WHERE workspace_id = ? AND id = ?`, w.g.ws, esoDecl); n < 3 {
		t.Errorf("External Secrets declaration counted %d quiet hits, want at least its 3 sweeps", n)
	}

	// Real attacks stay loud: the Terraform role used from aws-cli to create a
	// user, and External Secrets reading a secret it never read.
	tf := l2Session(l2TFRole, "stolen", "ASIATFSTOLEN00000001", now.Add(-10*time.Minute), nil)
	eso := l2Session(l2ESORole, "eso-x", "ASIAESOSTOLEN0000001", now.Add(-9*time.Minute), nil)
	at := now.Add(-9 * time.Minute)
	attack := []map[string]any{
		c4Envelope(l2Rec("l2-atk-1-"+uuid.NewString()[:6], at, "iam.amazonaws.com", "CreateUser", tf, "203.0.113.99", "aws-cli/2.15.0",
			map[string]any{"requestParameters": map[string]any{"userName": "backdoor"}})),
		c4Envelope(l2Rec("l2-atk-2-"+uuid.NewString()[:6], at.Add(time.Second), "secretsmanager.amazonaws.com", "ListSecrets", eso, "10.0.12.5", l2ESOUA, nil)),
	}
	for i, s := range []string{"app/db", "prod/root-db", "app/cache"} {
		attack = append(attack, c4Envelope(l2Rec(fmt.Sprintf("l2-atk-r%d-%s", i, uuid.NewString()[:6]), at.Add(time.Duration(i+2)*time.Second),
			"secretsmanager.amazonaws.com", "GetSecretValue", eso, "10.0.12.5", l2ESOUA, map[string]any{"requestParameters": map[string]any{"secretId": s}})))
	}
	if code, body := c4Post(t, c4Engine(db), w.secret, attack...); code != http.StatusAccepted {
		t.Fatalf("stream ingest: %d %s", code, body)
	}
	for _, d := range []string{"D3", "R-SECRET-SWEEP"} {
		var rows []c4AlertRow
		db.Raw(`SELECT detection, severity, title FROM agent_alert WHERE workspace_id = ? AND detection = ? AND severity = 'high'
		          AND created_at >= ? AND suppressed_by IS NULL AND automation_id IS NULL`, w.g.ws, d, now.Add(-time.Minute)).Scan(&rows)
		if len(rows) != 1 {
			t.Errorf("attack %s: %d new high alert(s), want 1", d, len(rows))
		}
	}
}

func TestL2HarmfulSuppressionScopedSecondPersonCapCountsHits(t *testing.T) {
	db := igaDB(t)
	r := c4Setup(t, db)
	w := c4NewWorld(t, db, "l2-sup-a")
	b := c4NewWorld(t, db, "l2-sup-b")
	const role = "arn:aws:iam::111111111111:role/deployer"
	ident := uuid.New()
	r.set(w.g.ws, role, agentruntime.Subject{IdentityID: ident, ConnectorID: w.g.conn, Name: "deployer"})
	api := p3NewOwnersAPI(t, db)
	// The author is the workspace's ONLY approver: a loosening of another
	// detection could be applied alone (break-glass); a harmful one cannot.
	arGrantApprove(t, db, w.g.ws, w.g.author)
	tokAuthor := api.token(w.g.ws, w.g.author, w.g.authorMember, arAll)
	tokApprover := api.token(w.g.ws, w.g.approver, w.g.membershipOf(w.g.approver), arAll)
	tokB := api.token(b.g.ws, b.g.author, b.g.authorMember, arAll)

	// By identity: refused; a wide scope: refused.
	if code, out := arCall(t, api, http.MethodPost, "/suppressions", tokAuthor, map[string]any{"identity_id": ident, "detection": "D3",
		"reason": "terraform"}); code != http.StatusBadRequest || digs(out, "error", "code") != services.GovCodeSuppressionScopeRequired {
		t.Fatalf("identity suppression of D3: %d %v", code, out)
	}
	if code, out := arCall(t, api, http.MethodPost, "/suppressions", tokAuthor, map[string]any{"principal_pattern": "arn:aws:iam::*:role/deployer",
		"user_agent_product": "terraform", "detection": "D3", "reason": "terraform"}); code != http.StatusBadRequest {
		t.Fatalf("a suppression of D3 for every account: %d %v", code, out)
	}
	code, out := arCall(t, api, http.MethodPost, "/suppressions", tokAuthor, map[string]any{"principal_pattern": role,
		"user_agent_product": "terraform", "detection": "D3", "reason": "Terraform applies", "days": 14})
	supID := digs(out, "data", "suppression", "id")
	if code != http.StatusAccepted || digs(out, "data", "suppression", "state") != "proposed" || digs(out, "pending_change_id") != supID ||
		digs(out, "data", "break_glass") == "true" {
		t.Fatalf("scoped D3 suppression by the only approver: %d %v (want 202 waiting, no break-glass)", code, out)
	}
	if code, _ := arCall(t, api, http.MethodPost, "/suppressions/"+supID+"/approve", tokAuthor, map[string]any{"reason": "self"}); code != http.StatusForbidden {
		t.Fatalf("the requester approved: %d", code)
	}
	if code, _ := arCall(t, api, http.MethodGet, "/suppressions/"+supID, tokB, nil); code != http.StatusNotFound {
		t.Errorf("B reads A's suppression: %d", code)
	}
	arGrantApprove(t, db, w.g.ws, w.g.approver)
	if code, out := arCall(t, api, http.MethodPost, "/suppressions/"+supID+"/approve", tokApprover, map[string]any{"reason": "reviewed"}); code != http.StatusOK ||
		digs(out, "data", "suppression", "state") != "active" {
		t.Fatalf("approve: %d %v", code, out)
	}

	// Two Terraform sessions change IAM: stored and suppressed, counted.
	now := time.Now().UTC().Truncate(time.Second)
	eng := c4Engine(db)
	var envs []map[string]any
	for i := 0; i < 2; i++ {
		s := l2Session(role, fmt.Sprintf("tf-%d", i), fmt.Sprintf("ASIATFSUP%011d", i), now.Add(-20*time.Minute), nil)
		envs = append(envs, c4Envelope(l2Rec(fmt.Sprintf("l2-sup-tf-%d-%s", i, uuid.NewString()[:6]), now.Add(time.Duration(i-19)*time.Minute),
			"iam.amazonaws.com", "AttachRolePolicy", s, "198.51.100.60", l2TFUA,
			map[string]any{"requestParameters": map[string]any{"roleName": "x", "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}})))
	}
	if code, body := c4Post(t, eng, w.secret, envs...); code != http.StatusAccepted {
		t.Fatalf("ingest: %d %s", code, body)
	}
	if n := arCount(t, db, `SELECT count(*) FROM agent_alert WHERE workspace_id = ? AND detection = 'D3' AND suppressed_by = ?`, w.g.ws, supID); n != 2 {
		t.Errorf("suppressed D3 alerts %d, want 2 (one per session, stored)", n)
	}
	if n := arCount(t, db, `SELECT hit_count FROM agent_alert_suppression WHERE workspace_id = ? AND id = ?`, w.g.ws, supID); n != 2 {
		t.Errorf("suppression hit_count %d, want 2", n)
	}
	if code, out := arCall(t, api, http.MethodGet, "/alerts?suppressed=true&detection=D3", tokAuthor, nil); code != http.StatusOK || len(digl(out, "data")) != 2 {
		t.Errorf("suppressed alerts listed: %d %v", code, out)
	}

	// The same role from aws-cli, nine sessions: outside the scope, never
	// folded into a suppressed alert, and capped at 6 per day with the rest
	// counted as "N more".
	envs = nil
	for i := 0; i < 9; i++ {
		s := l2Session(role, fmt.Sprintf("cli-%d", i), fmt.Sprintf("ASIACLISUP%010d", i), now.Add(-15*time.Minute), nil)
		envs = append(envs, c4Envelope(l2Rec(fmt.Sprintf("l2-sup-cli-%d-%s", i, uuid.NewString()[:6]), now.Add(time.Duration(i*10-900)*time.Second),
			"iam.amazonaws.com", "CreateUser", s, "203.0.113.99", "aws-cli/2.15.0",
			map[string]any{"requestParameters": map[string]any{"userName": fmt.Sprintf("u%d", i)}})))
	}
	if code, body := c4Post(t, eng, w.secret, envs...); code != http.StatusAccepted {
		t.Fatalf("ingest: %d %s", code, body)
	}
	if n := arCount(t, db, `SELECT count(*) FROM agent_alert WHERE workspace_id = ? AND detection = 'D3' AND suppressed_by = ?`, w.g.ws, supID); n != 2 {
		t.Errorf("an aws-cli call joined a suppressed alert: %d suppressed", n)
	}
	if n := arCount(t, db, `SELECT count(*) FROM agent_alert WHERE workspace_id = ? AND detection = 'D3' AND suppressed_by IS NULL
	                          AND severity = 'high'`, w.g.ws); n != 6 {
		t.Errorf("delivered D3 alerts %d, want the daily cap of 6", n)
	}
	if n := arCount(t, db, `SELECT COALESCE(sum(over_cap_count), 0) FROM agent_alert WHERE workspace_id = ? AND detection = 'D3'
	                          AND suppressed_by IS NULL`, w.g.ws); n != 3 {
		t.Errorf("past-cap hits counted %d, want 3", n)
	}
	if n := arCount(t, db, `SELECT count(*) FROM agent_alert WHERE workspace_id = ?`, b.g.ws); n != 0 {
		t.Errorf("workspace B alerts: %d", n)
	}
}

// TestL2CognitoChainLinksByPoolAndNewIdentity: R-COGNITO-CHAIN through the
// stream (L2-6). A sign-up in a pool, then a NEW identity whose logins name
// that pool gets credentials that make calls: it fires. An existing user's
// identity (first seen hours before the sign-up) in the same account does
// not, nor does a new identity of another pool. Cognito's principal-less
// calls (SignUp with userIdentity type Unknown) still feed the chain.
func TestL2CognitoChainLinksByPoolAndNewIdentity(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	w := c4NewWorld(t, db, "l2-cognito")
	now := time.Now().UTC().Truncate(time.Second)
	const pool, otherPool = "us-east-1_open", "us-east-1_staff"
	anon := map[string]any{"type": "Unknown"}
	poolRes := func(p string) []any {
		return []any{map[string]any{"ARN": "arn:aws:cognito-idp:us-east-1:111111111111:userpool/" + p}}
	}
	logins := func(p string) map[string]any {
		return map[string]any{"cognito-idp.us-east-1.amazonaws.com/" + p: "HIDDEN_DUE_TO_SECURITY_REASONS"}
	}
	getID := func(id string, at time.Time, p, identity string) map[string]any {
		return c4Rec(id, at, "cognito-identity.amazonaws.com", "GetId", map[string]any{"type": "Unknown", "principalId": "Unknown"},
			map[string]any{"requestParameters": map[string]any{"identityPoolId": "us-east-1:app", "logins": logins(p)},
				"responseElements": map[string]any{"identityId": identity}})
	}
	creds := func(id string, at time.Time, p, identity, key string) map[string]any {
		return c4Rec(id, at, "cognito-identity.amazonaws.com", "GetCredentialsForIdentity", map[string]any{"type": "Unknown", "principalId": "Unknown"},
			map[string]any{"requestParameters": map[string]any{"identityId": identity, "logins": logins(p)},
				"responseElements": map[string]any{"credentials": map[string]any{"accessKeyId": key}}})
	}
	call := func(id string, at time.Time, key string) map[string]any {
		s := l2Session("arn:aws:iam::111111111111:role/Cognito_appAuth_Role", "CognitoIdentityCredentials", key, at,
			map[string]any{"webIdFederationData": map[string]any{"federatedProvider": "cognito-identity.amazonaws.com"}})
		return c4Rec(id, at, "s3.amazonaws.com", "ListBuckets", s, nil)
	}
	sfx := uuid.NewString()[:6]
	recs := []map[string]any{
		// An existing user, first seen three hours ago.
		getID("l2c-old-id-"+sfx, now.Add(-3*time.Hour), pool, "us-east-1:old-user"),
		// The sign-up (no principal), then the new user's identity.
		c4Rec("l2c-signup-"+sfx, now.Add(-20*time.Minute), "cognito-idp.amazonaws.com", "SignUp", anon,
			map[string]any{"requestParameters": map[string]any{"clientId": "abc"}, "resources": poolRes(pool)}),
		getID("l2c-new-id-"+sfx, now.Add(-18*time.Minute), pool, "us-east-1:new-user"),
		creds("l2c-new-cr-"+sfx, now.Add(-18*time.Minute+time.Second), pool, "us-east-1:new-user", "ASIACOGNITONEW000001"),
		// The existing user logs in again after the sign-up.
		creds("l2c-old-cr-"+sfx, now.Add(-17*time.Minute), pool, "us-east-1:old-user", "ASIACOGNITOOLD000001"),
		// A new identity of another pool.
		getID("l2c-oth-id-"+sfx, now.Add(-16*time.Minute), otherPool, "us-east-1:staff-user"),
		creds("l2c-oth-cr-"+sfx, now.Add(-16*time.Minute+time.Second), otherPool, "us-east-1:staff-user", "ASIACOGNITOOTH000001"),
	}
	var envs []map[string]any
	for _, r := range recs {
		envs = append(envs, c4Envelope(r))
	}
	eng := c4Engine(db)
	if code, body := c4Post(t, eng, w.secret, envs...); code != http.StatusAccepted {
		t.Fatalf("ingest: %d %s", code, body)
	}
	// The calls arrive in a later delivery, as the stream would.
	envs = []map[string]any{c4Envelope(call("l2c-call-new-"+sfx, now.Add(-15*time.Minute), "ASIACOGNITONEW000001")),
		c4Envelope(call("l2c-call-old-"+sfx, now.Add(-15*time.Minute), "ASIACOGNITOOLD000001")),
		c4Envelope(call("l2c-call-oth-"+sfx, now.Add(-15*time.Minute), "ASIACOGNITOOTH000001"))}
	if code, body := c4Post(t, eng, w.secret, envs...); code != http.StatusAccepted {
		t.Fatalf("ingest: %d %s", code, body)
	}
	var keys []string
	db.Raw(`SELECT access_key_id FROM agent_alert WHERE workspace_id = ? AND detection = 'R-COGNITO-CHAIN' ORDER BY access_key_id`, w.g.ws).Scan(&keys)
	if len(keys) != 1 || keys[0] != "ASIACOGNITONEW000001" {
		t.Errorf("R-COGNITO-CHAIN alerts for keys %v, want only the new user's ASIACOGNITONEW000001", keys)
	}
	if n := arCount(t, db, `SELECT count(*) FROM agent_alert WHERE workspace_id = ? AND detection = 'D2'`, w.g.ws); n != 0 {
		t.Errorf("D2 fired on authenticated Cognito credentials: %d", n)
	}
}
