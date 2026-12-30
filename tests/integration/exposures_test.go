package integration

// Exposures and their fixes (SPEC-authsec-iga-backend.md §6.3, §7.1
// Cognito row, §7.2; SecOps batch 3, track c6) against a real database:
// the exposure scan through fake discovery clients, every kind evaluated
// with what it reaches and its fix, a denied read that never "fixes" an
// exposure, accept (tier 3, second person) and reopen, and the fixes as W8
// remediations on a fake account whose writes are authorised by the
// remediation template's real policy (remediatetest): Cognito sign-up off
// (applied, read back, INCONCLUSIVE until a refused SignUp), S3 Block Public
// Access, and an IAM user deletion that is only ever a prepared change
// approved by a second person. Workspace B never sees, accepts or fixes A's.
//
// Needs IGA_TEST_DSN (skipped otherwise).

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentity"
	citypes "github.com/aws/aws-sdk-go-v2/service/cognitoidentity/types"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	cidptypes "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
	"github.com/aws/smithy-go"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	platform "github.com/authsec-ai/authsec/controllers/platform"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/awsremediate"
	"github.com/authsec-ai/authsec/internal/awsremediate/remediatetest"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/services"
)

type expAPIErr struct{ code string }

func (e expAPIErr) Error() string                 { return e.code }
func (e expAPIErr) ErrorCode() string             { return e.code }
func (e expAPIErr) ErrorMessage() string          { return e.code }
func (e expAPIErr) ErrorFault() smithy.ErrorFault { return smithy.FaultClient }

// expAWS is one fake account's Cognito and S3, as discovery reads them.
type expAWS struct {
	mu          sync.Mutex
	account     string
	selfSignUp  bool
	guests      bool
	authRole    string
	guestRole   string
	listDenied  bool
	bucketWrite bool
	// open-data's Block Public Access (nil: none is set) and its policy ("":
	// everyone may read everything).
	bucket *remediatetest.Bucket
	policy string
	// readFails is the code every read of one pool or bucket fails with.
	readFails string
}

func (f *expAWS) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

func (f *expAWS) readErr() error {
	if f.readFails == "" {
		return nil
	}
	return expAPIErr{f.readFails}
}

func (f *expAWS) ListUserPools(context.Context, *cognitoidentityprovider.ListUserPoolsInput, ...func(*cognitoidentityprovider.Options)) (*cognitoidentityprovider.ListUserPoolsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listDenied {
		return nil, expAPIErr{"AccessDeniedException"}
	}
	return &cognitoidentityprovider.ListUserPoolsOutput{UserPools: []cidptypes.UserPoolDescriptionType{{Id: aws.String("us-east-1_open")}}}, nil
}

func (f *expAWS) DescribeUserPool(context.Context, *cognitoidentityprovider.DescribeUserPoolInput, ...func(*cognitoidentityprovider.Options)) (*cognitoidentityprovider.DescribeUserPoolOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.readErr(); err != nil {
		return nil, err
	}
	return &cognitoidentityprovider.DescribeUserPoolOutput{UserPool: &cidptypes.UserPoolType{Id: aws.String("us-east-1_open"), Name: aws.String("customers"),
		AdminCreateUserConfig: &cidptypes.AdminCreateUserConfigType{AllowAdminCreateUserOnly: !f.selfSignUp}, MfaConfiguration: cidptypes.UserPoolMfaTypeOff}}, nil
}

func (f *expAWS) ListIdentityPools(context.Context, *cognitoidentity.ListIdentityPoolsInput, ...func(*cognitoidentity.Options)) (*cognitoidentity.ListIdentityPoolsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listDenied {
		return nil, expAPIErr{"AccessDeniedException"}
	}
	return &cognitoidentity.ListIdentityPoolsOutput{IdentityPools: []citypes.IdentityPoolShortDescription{{IdentityPoolId: aws.String("us-east-1:guest")}}}, nil
}

func (f *expAWS) DescribeIdentityPool(context.Context, *cognitoidentity.DescribeIdentityPoolInput, ...func(*cognitoidentity.Options)) (*cognitoidentity.DescribeIdentityPoolOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.readErr(); err != nil {
		return nil, err
	}
	return &cognitoidentity.DescribeIdentityPoolOutput{IdentityPoolId: aws.String("us-east-1:guest"), IdentityPoolName: aws.String("app"),
		AllowUnauthenticatedIdentities: f.guests,
		CognitoIdentityProviders: []citypes.CognitoIdentityProvider{{ProviderName: aws.String("cognito-idp.us-east-1.amazonaws.com/us-east-1_open"),
			ClientId: aws.String("client")}}}, nil
}

func (f *expAWS) GetIdentityPoolRoles(context.Context, *cognitoidentity.GetIdentityPoolRolesInput, ...func(*cognitoidentity.Options)) (*cognitoidentity.GetIdentityPoolRolesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return &cognitoidentity.GetIdentityPoolRolesOutput{Roles: map[string]string{"authenticated": f.authRole, "unauthenticated": f.guestRole}}, nil
}

func (f *expAWS) ListBuckets(context.Context, *s3.ListBucketsInput, ...func(*s3.Options)) (*s3.ListBucketsOutput, error) {
	return &s3.ListBucketsOutput{Buckets: []s3types.Bucket{{Name: aws.String("open-data"), BucketRegion: aws.String("us-east-1")},
		{Name: aws.String("private-data"), BucketRegion: aws.String("us-east-1")}}}, nil
}
func (f *expAWS) GetBucketLocation(context.Context, *s3.GetBucketLocationInput, ...func(*s3.Options)) (*s3.GetBucketLocationOutput, error) {
	return &s3.GetBucketLocationOutput{}, nil
}
func (f *expAWS) GetPublicAccessBlock(_ context.Context, in *s3.GetPublicAccessBlockInput, _ ...func(*s3.Options)) (*s3.GetPublicAccessBlockOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.readErr(); err != nil {
		return nil, err
	}
	if aws.ToString(in.Bucket) != "open-data" || f.bucket == nil || !f.bucket.Block.Configured {
		return nil, expAPIErr{"NoSuchPublicAccessBlockConfiguration"}
	}
	b := f.bucket.Block
	return &s3.GetPublicAccessBlockOutput{PublicAccessBlockConfiguration: &s3types.PublicAccessBlockConfiguration{BlockPublicAcls: aws.Bool(b.BlockPublicAcls),
		IgnorePublicAcls: aws.Bool(b.IgnorePublicAcls), BlockPublicPolicy: aws.Bool(b.BlockPublicPolicy), RestrictPublicBuckets: aws.Bool(b.RestrictPublicBuckets)}}, nil
}
func (f *expAWS) GetBucketPolicyStatus(_ context.Context, in *s3.GetBucketPolicyStatusInput, _ ...func(*s3.Options)) (*s3.GetBucketPolicyStatusOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.readErr(); err != nil {
		return nil, err
	}
	if aws.ToString(in.Bucket) != "open-data" {
		return nil, expAPIErr{"NoSuchBucketPolicy"}
	}
	return &s3.GetBucketPolicyStatusOutput{PolicyStatus: &s3types.PolicyStatus{IsPublic: aws.Bool(true)}}, nil
}
func (f *expAWS) GetBucketAcl(context.Context, *s3.GetBucketAclInput, ...func(*s3.Options)) (*s3.GetBucketAclOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.readErr(); err != nil {
		return nil, err
	}
	return &s3.GetBucketAclOutput{}, nil
}
func (f *expAWS) GetBucketPolicy(context.Context, *s3.GetBucketPolicyInput, ...func(*s3.Options)) (*s3.GetBucketPolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.readErr(); err != nil {
		return nil, err
	}
	if f.policy != "" {
		return &s3.GetBucketPolicyOutput{Policy: aws.String(f.policy)}, nil
	}
	act := `"s3:GetObject"`
	if f.bucketWrite {
		act = `["s3:GetObject","s3:PutObject"]`
	}
	return &s3.GetBucketPolicyOutput{Policy: aws.String(`{"Statement":[{"Effect":"Allow","Principal":"*","Action":` + act + `,"Resource":"*"}]}`)}, nil
}

type expControl struct{}

func (expControl) GetPublicAccessBlock(context.Context, *s3control.GetPublicAccessBlockInput, ...func(*s3control.Options)) (*s3control.GetPublicAccessBlockOutput, error) {
	return nil, expAPIErr{"NoSuchPublicAccessBlockConfiguration"}
}

// expClients serves each connector its own fake account.
type expClients struct{ byConn map[uuid.UUID]*expAWS }

func (c expClients) Cognito(_ context.Context, _, conn uuid.UUID, _ string) (awsdiscovery.CognitoClients, error) {
	f := c.byConn[conn]
	return awsdiscovery.CognitoClients{IDP: f, Identity: f}, nil
}
func (c expClients) S3Public(_ context.Context, _, conn uuid.UUID, _ string) (awsdiscovery.S3PublicClients, error) {
	return awsdiscovery.S3PublicClients{S3: c.byConn[conn], Control: expControl{}}, nil
}

func expConnectorTemplate(t *testing.T, db *gorm.DB, w *remWorld, version string) {
	t.Helper()
	arExec(t, db, `UPDATE cloud_connector SET attrs = ?::jsonb WHERE workspace_id = ? AND id = ?`,
		fmt.Sprintf(`{"regions":["us-east-1"],"partition":"aws","template_version":%q,"template_version_source":"stack"}`, version), w.ws, w.conn)
}

// expGrant gives the world's role a managed policy and makes a bucket a
// crown jewel it can write to.
func expGrant(t *testing.T, db *gorm.DB, w *remWorld, doc string) string {
	t.Helper()
	pid := uuid.New()
	arExec(t, db, `INSERT INTO cloud_policy (id, workspace_id, connector_id, policy_kind, native_id, name, document, last_seen_generation)
		VALUES (?, ?, ?, 'managed', ?, 'AppWrite', ?::jsonb, 1)`, pid, w.ws, w.conn, "arn:aws:iam::"+w.account+":policy/AppWrite", doc)
	arExec(t, db, `INSERT INTO cloud_policy_attachment (workspace_id, connector_id, policy_row_id, principal_identity_id, attachment_kind, last_seen_generation)
		VALUES (?, ?, ?, ?, 'attached', 1)`, w.ws, w.conn, pid, w.roleIdentity)
	jewel := "arn:aws:s3:::crown-" + w.account
	arExec(t, db, `INSERT INTO cloud_resource (id, workspace_id, connector_id, kind, native_id, name, crown_jewel) VALUES (?, ?, ?, 's3_bucket', ?, 'crown', true)`,
		uuid.New(), w.ws, w.conn, jewel)
	return jewel
}

func expCleanup(t *testing.T, db *gorm.DB, ws uuid.UUID) {
	t.Cleanup(func() {
		for _, tbl := range []string{"exposure", "exposure_scan_state", "cloud_cognito_identity_pool_role", "cloud_cognito_identity_pool",
			"cloud_cognito_user_pool", "cloud_s3_public_access", "cloud_policy_attachment", "cloud_policy", "cloud_resource", "cloud_secret"} {
			db.Exec(`DELETE FROM `+tbl+` WHERE workspace_id = ?`, ws)
		}
	})
}

type expAPI struct{ *remAPI }

func newExpAPI(t *testing.T, db *gorm.DB) *expAPI {
	a := newRemAPI(t, db)
	g := a.eng.Group("/api/iga/v1")
	g.Use(func(c *gin.Context) {
		if a.ws != uuid.Nil {
			tenancy.Set(c, tenancy.Context{WorkspaceID: a.ws, PrincipalKind: "user"})
		}
		for k, v := range a.claims {
			c.Set(k, v)
		}
		c.Next()
	})
	platform.RegisterExposureRoutes(g, platform.NewExposureControllerWith(db), func(string, string) gin.HandlerFunc {
		return func(c *gin.Context) { c.Next() }
	})
	return &expAPI{a}
}

func (a *expAPI) as(ws, user, membership uuid.UUID) *expAPI {
	a.remAPI.as(ws, user, membership)
	return a
}

func expList(t *testing.T, api *expAPI, query string) []map[string]any {
	t.Helper()
	code, body := api.do("GET", "/exposures"+query, nil)
	if code != 200 {
		t.Fatalf("list %s: %d %v", query, code, body)
	}
	raw, _ := body["data"].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, x := range raw {
		out = append(out, x.(map[string]any))
	}
	return out
}

func expByKind(l []map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, e := range l {
		out[e["kind"].(string)] = e
	}
	return out
}

func TestExposuresScanEvaluateAcceptAndIsolation(t *testing.T) {
	db := igaDB(t)
	w := remSeed(t, db, "expa", false)
	b := remSeed(t, db, "expb", false)
	expCleanup(t, db, w.ws)
	expCleanup(t, db, b.ws)
	expConnectorTemplate(t, db, w, awsdiscovery.TemplateVersion)
	expConnectorTemplate(t, db, b, "2026-11-07") // an older stack: nothing is read
	jewel := expGrant(t, db, w, fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObject","s3:GetObject"],"Resource":"%s/*"}]}`,
		"arn:aws:s3:::crown-"+w.account))
	fa := &expAWS{account: w.account, selfSignUp: true, guests: true, authRole: w.roleARN, guestRole: w.roleARN}
	fb := &expAWS{account: b.account, selfSignUp: true, guests: true, authRole: b.roleARN, guestRole: b.roleARN}
	t.Cleanup(services.SetExposureScanClients(expClients{byConn: map[uuid.UUID]*expAWS{w.conn: fa, b.conn: fb}}))
	now := time.Now().UTC()
	t.Cleanup(services.SetExposureScanKick(func(ws, conn uuid.UUID) {
		if _, err := services.ScanExposures(context.Background(), db, ws, conn, now); err != nil {
			t.Errorf("scan: %v", err)
		}
	}))
	api := newExpAPI(t, db)

	// A scan through the route (tier 1), run synchronously here.
	if code, body := api.as(w.ws, w.requester, w.requesterM).do("POST", "/exposures/scan", map[string]any{"connector_id": w.conn.String()}); code != 200 {
		t.Fatalf("scan: %d %v", code, body)
	}
	// B's connector is 404 to A, and B's old stack reads nothing.
	if code, _ := api.as(w.ws, w.requester, w.requesterM).do("POST", "/exposures/scan", map[string]any{"connector_id": b.conn.String()}); code != 404 {
		t.Fatalf("A scanned B's connector: %d", code)
	}
	resB, err := services.ScanExposures(context.Background(), db, b.ws, b.conn, now)
	if err != nil || resB.Coverage.S3Public.State != awsdiscovery.CoverageNotCollected || resB.UserPools != 0 {
		t.Fatalf("old template must read nothing: %+v %v", resB, err)
	}

	list := expList(t, api.as(w.ws, w.bystander, w.bystanderM), "")
	byKind := expByKind(list)
	unauth, signup, pub := byKind[services.ExposureCognitoUnauth], byKind[services.ExposureCognitoSelfSign], byKind[services.ExposurePublicS3]
	if unauth == nil || signup == nil || pub == nil || len(list) != 3 {
		t.Fatalf("exposures %v", list)
	}
	if unauth["severity"] != "critical" || signup["severity"] != "critical" {
		t.Errorf("a role writing a crown jewel: unauth %v, signup %v", unauth["severity"], signup["severity"])
	}
	// AS-441: a sweep three hours on reads nothing from AWS, so each exposure
	// was still last confirmed by the scan.
	if _, err := services.RefreshExposures(context.Background(), db, w.ws, now.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	for kind, e := range expByKind(expList(t, api, "")) {
		expSeen(t, kind, e, now, now)
	}
	reaches, _ := unauth["reaches"].(map[string]any)
	if jw, _ := reaches["crown_jewels"].([]any); len(jw) != 1 || !strings.Contains(fmt.Sprint(jw), jewel) ||
		reaches["statement"] != "configured path, not proven access" {
		t.Errorf("reaches %v", reaches)
	}
	fix, _ := unauth["fix"].(map[string]any)
	if fix["remediation_kind"] != services.RemediationCognitoUnauth {
		t.Errorf("fix %v", fix)
	}
	if fx, _ := pub["fix"].(map[string]any); fx["remediation_kind"] != services.RemediationS3BlockPublic || pub["severity"] != "high" {
		t.Errorf("public bucket %v", pub)
	}
	// Filters.
	if l := expList(t, api, "?kind=public_s3_bucket&severity=high&account="+w.account); len(l) != 1 {
		t.Errorf("filtered %v", l)
	}
	if code, _ := api.do("GET", "/exposures?severity=urgent", nil); code != 400 {
		t.Errorf("bad severity: %d", code)
	}
	// The Cognito inventory links the pool's roles to the role identity.
	_, body := api.do("GET", "/exposures/cognito", nil)
	inv := remData(body)
	ips, _ := inv["identity_pools"].([]any)
	if len(ips) != 1 || !strings.Contains(fmt.Sprint(ips[0]), w.roleIdentity.String()) || !strings.Contains(fmt.Sprint(ips[0]), "anonymous_internet") {
		t.Fatalf("identity pools %v", ips)
	}

	// B sees, reads, accepts nothing of A's.
	if l := expList(t, api.as(b.ws, b.requester, b.requesterM), ""); len(l) != 0 {
		t.Fatalf("B sees %v", l)
	}
	uid := unauth["id"].(string)
	for _, r := range [][2]string{{"GET", "/exposures/" + uid}, {"POST", "/exposures/" + uid + "/accept"}, {"POST", "/exposures/" + uid + "/reopen"}} {
		code, _ := api.as(b.ws, b.requester, b.requesterM).do(r[0], r[1], map[string]any{"reason": "not mine"})
		if code != 404 {
			t.Fatalf("B %s %s: %d, want 404", r[0], r[1], code)
		}
	}
	_, body = api.as(b.ws, b.requester, b.requesterM).do("GET", "/exposures/cognito", nil)
	if ips, _ := remData(body)["identity_pools"].([]any); len(ips) != 0 {
		t.Fatal("B sees A's identity pools")
	}

	// Accept is tier 3: another approver decides.
	code, body := api.as(w.ws, w.requester, w.requesterM).do("POST", "/exposures/"+uid+"/accept", map[string]any{"reason": "demo pool"})
	if code != 200 {
		t.Fatalf("accept: %d %v", code, body)
	}
	res := remData(body)
	pcv, _ := res["pending_change"].(map[string]any)
	if pcv == nil || res["break_glass"] == true || res["exposure"].(map[string]any)["status"] != "open" {
		t.Fatalf("accept result %v", res)
	}
	pcs := services.NewPendingChangeService(db)
	pcID := uuid.MustParse(pcv["id"].(string))
	if _, _, err := pcs.Approve(context.Background(), w.ws, pcID, w.requester); err == nil {
		t.Fatal("the requester accepted their own exposure")
	}
	if _, _, err := pcs.Approve(context.Background(), w.ws, pcID, w.approver); err != nil {
		t.Fatalf("approve: %v", err)
	}
	_, body = api.do("GET", "/exposures/"+uid, nil)
	if e := remData(body); e["status"] != "accepted" || e["accepted_by"] != w.approver.String() {
		t.Fatalf("accepted %v", e)
	}
	// A rescan keeps it accepted; reopen makes it open.
	if _, err := services.ScanExposures(context.Background(), db, w.ws, w.conn, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	_, body = api.do("GET", "/exposures/"+uid, nil)
	if remData(body)["status"] != "accepted" {
		t.Fatal("a rescan reopened an accepted exposure")
	}
	if code, body := api.do("POST", "/exposures/"+uid+"/reopen", map[string]any{"reason": "pool is live"}); code != 200 || remData(body)["status"] != "open" {
		t.Fatalf("reopen: %d %v", code, body)
	}

	// A denied read never fixes an exposure.
	fa.mu.Lock()
	fa.listDenied = true
	fa.mu.Unlock()
	r2, err := services.ScanExposures(context.Background(), db, w.ws, w.conn, now.Add(2*time.Hour))
	if err != nil || r2.Coverage.Cognito[0].State != awsdiscovery.CoverageDenied {
		t.Fatalf("denied scan %+v %v", r2, err)
	}
	if l := expList(t, api, "?status=open"); len(l) != 3 {
		t.Fatalf("a denied read changed the exposures: %v", l)
	}
	// Sign-up off and guests off in AWS: both close as fixed.
	fa.mu.Lock()
	fa.listDenied, fa.selfSignUp, fa.guests = false, false, false
	fa.mu.Unlock()
	if _, err := services.ScanExposures(context.Background(), db, w.ws, w.conn, now.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	byKind = expByKind(expList(t, api, "?status=all"))
	if byKind[services.ExposureCognitoUnauth]["status"] != "fixed" || byKind[services.ExposureCognitoSelfSign]["status"] != "fixed" ||
		byKind[services.ExposurePublicS3]["status"] != "open" {
		t.Fatalf("after the fix: %v", byKind)
	}
	if n := len(aiEvents(t, db, b.ws, services.GovEventExposureOpened)); n != 0 {
		t.Fatal("B got A's exposure events")
	}
}

func TestExposuresOldKeyOnCrownJewelPathAndLogSearch(t *testing.T) {
	db := igaDB(t)
	w := remSeed(t, db, "expk", false)
	expCleanup(t, db, w.ws)
	// The user (not the role) holds the crown-jewel grant here.
	pid := uuid.New()
	arExec(t, db, `INSERT INTO cloud_policy (id, workspace_id, connector_id, policy_kind, native_id, name, document, last_seen_generation)
		VALUES (?, ?, ?, 'managed', ?, 'Payments', ?::jsonb, 1)`, pid, w.ws, w.conn, "arn:aws:iam::"+w.account+":policy/Payments",
		`{"Statement":[{"Effect":"Allow","Action":"dynamodb:*","Resource":"*"}]}`)
	arExec(t, db, `INSERT INTO cloud_policy_attachment (workspace_id, connector_id, policy_row_id, principal_identity_id, attachment_kind, last_seen_generation)
		VALUES (?, ?, ?, ?, 'attached', 1)`, w.ws, w.conn, pid, w.userIdentity)
	arExec(t, db, `INSERT INTO cloud_resource (id, workspace_id, connector_id, kind, native_id, name, crown_jewel)
		VALUES (?, ?, ?, 'dynamodb_table', ?, 'payments', true)`, uuid.New(), w.ws, w.conn, "arn:aws:dynamodb:us-east-1:"+w.account+":table/payments")
	old := time.Now().UTC().Add(-200 * 24 * time.Hour)
	arExec(t, db, `INSERT INTO cloud_secret (workspace_id, connector_id, identity_id, kind, native_id, created_at, last_used_at, status)
		VALUES (?, ?, ?, 'access_key', 'AKIAEXPOSUREOLD0001', ?, ?, 'active')`, w.ws, w.conn, w.userIdentity, old, old)
	// A fresh key on the same user is not an exposure.
	arExec(t, db, `INSERT INTO cloud_secret (workspace_id, connector_id, identity_id, kind, native_id, created_at, last_used_at, status)
		VALUES (?, ?, ?, 'access_key', 'AKIAEXPOSURENEW0001', now(), now(), 'active')`, w.ws, w.conn, w.userIdentity)
	read, searched := time.Now().UTC().Add(-3*time.Hour), time.Now().UTC().Add(-26*time.Hour)
	arExec(t, db, `UPDATE cloud_secret SET last_seen_at = ? WHERE workspace_id = ?`, read, w.ws)
	// C4's alerts, through the source interface.
	t.Cleanup(services.SetLogSecretSearchSource(expLogSource{ws: w.ws, at: searched,
		lg: "arn:aws:logs:us-east-1:" + w.account + ":log-group:/app/prod:*"}))

	res, err := services.RefreshExposures(context.Background(), db, w.ws, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if res.ByKind[services.ExposureOldAccessKey] != 1 || res.ByKind[services.ExposureLogSearched] != 1 {
		t.Fatalf("refresh %+v", res)
	}
	api := newExpAPI(t, db)
	byKind := expByKind(expList(t, api.as(w.ws, w.bystander, w.bystanderM), ""))
	key := byKind[services.ExposureOldAccessKey]
	if key["resource_ref"] != "AKIAEXPOSUREOLD0001" || key["severity"] != "critical" {
		t.Fatalf("old key %v", key)
	}
	if fx, _ := key["fix"].(map[string]any); fx["remediation_kind"] != services.RemediationRotateIAMKey {
		t.Errorf("old key fix %v", fx)
	}
	lg := byKind[services.ExposureLogSearched]
	why, _ := lg["why"].(string)
	if !strings.Contains(why, "can't say whether a secret was there to find") || !strings.HasPrefix(why, "intruder searched") || strings.Contains(strings.ToLower(lg["title"].(string)), "exposed") {
		t.Errorf("claim boundary: %v / %v", lg["title"], why)
	}
	if ev, _ := lg["evidence"].(map[string]any); ev["label"] != "observed attacker interest" {
		t.Errorf("label %v", ev)
	}
	if strings.Contains(fmt.Sprint(lg), "AKIA-PATTERN") {
		t.Error("a search pattern reached the exposure")
	}
	// AS-441: the key was last confirmed when it was read, the log group when
	// it was last searched; a row an older release stamped is put right.
	arExec(t, db, `UPDATE exposure SET first_seen_at = now(), last_seen_at = now() WHERE workspace_id = ? AND kind = ?`, w.ws, services.ExposureLogSearched)
	if _, err := services.RefreshExposures(context.Background(), db, w.ws, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	byKind = expByKind(expList(t, api, ""))
	expSeen(t, "old key", byKind[services.ExposureOldAccessKey], read, read)
	expSeen(t, "log group", byKind[services.ExposureLogSearched], searched.Add(-time.Hour), searched)
	// The user's other key was rotated: that fix isn't this key's, and a link
	// an older release made to it is taken back. This key's own rotation is,
	// and finding a key whose rotation was verified again is no reversal.
	rotation := func(key string) uuid.UUID {
		id := uuid.New()
		arExec(t, db, `INSERT INTO agent_remediation (id, workspace_id, kind, target_provider, target_kind, target_ref, target_detail, mode, reason, requested_by, state, proven_at)
			VALUES (?, ?, 'rotate_iam_key', 'aws', 'iam_user', ?, jsonb_build_object('access_key_id', ?::text), 'write', 'x', ?, 'proven', now() - interval '9 days')`,
			id, w.ws, byKind[services.ExposureOldAccessKey]["fix"].(map[string]any)["target"].(map[string]any)["ref"], key, uuid.New())
		return id
	}
	linked := func() any {
		t.Helper()
		if _, err := services.RefreshExposures(context.Background(), db, w.ws, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		return expByKind(expList(t, api, ""))[services.ExposureOldAccessKey]["remediation_id"]
	}
	otherKey := rotation("AKIAEXPOSURENEW0001")
	arExec(t, db, `UPDATE exposure SET remediation_id = ? WHERE workspace_id = ? AND kind = ?`, otherKey, w.ws, services.ExposureOldAccessKey)
	if got := linked(); got != nil {
		t.Errorf("the other key's rotation answers for this one: %v", got)
	}
	own := rotation("AKIAEXPOSUREOLD0001")
	if linked() != own.String() {
		t.Errorf("its own rotation isn't linked: %v", linked())
	}
	// AS-507: a fix carries the finding of the key it replaced, never the other's.
	fixes, err := services.NewRemediationService(db).List(context.Background(), w.ws, services.RemediationFilter{})
	if err != nil || len(fixes) != 2 {
		t.Fatalf("fixes: %d %v", len(fixes), err)
	}
	for _, f := range fixes {
		if (f.Finding != nil) != (f.ID == own) {
			t.Errorf("the finding of fix %s: %+v", f.ID, f.Finding)
		}
	}
	if code, body := api.do("GET", "/exposures/"+byKind[services.ExposureOldAccessKey]["id"].(string), nil); code != 200 || remData(body)["after_fix"] != nil {
		t.Errorf("a rotated key found again reads as a reversal: %d %v", code, remData(body)["after_fix"])
	}
	// The source stops reporting: the exposure is fixed (no longer observed).
	t.Cleanup(services.SetLogSecretSearchSource(expLogSource{ws: w.ws}))
	if _, err := services.RefreshExposures(context.Background(), db, w.ws, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if e := expByKind(expList(t, api, "?status=all"))[services.ExposureLogSearched]; e["status"] != "fixed" {
		t.Errorf("log search %v", e)
	}
}

// expSeen checks an exposure's first and last sighting to the second.
func expSeen(t *testing.T, what string, e map[string]any, first, last time.Time) {
	t.Helper()
	for field, want := range map[string]time.Time{"first_seen_at": first, "last_seen_at": last} {
		raw, _ := e[field].(string)
		if got, err := time.Parse(time.RFC3339Nano, raw); err != nil || got.Sub(want).Abs() > time.Second {
			t.Errorf("%s %s = %q, want %s", what, field, raw, want.Format(time.RFC3339))
		}
	}
}

type expLogSource struct {
	ws uuid.UUID
	lg string
	at time.Time // the last search
}

func (expLogSource) Name() string                      { return "test" }
func (expLogSource) Available(*gorm.DB) (bool, string) { return true, "" }
func (s expLogSource) Observations(_ *gorm.DB, ws uuid.UUID, _ time.Time) ([]services.LogSecretSearchObservation, error) {
	if ws != s.ws || s.lg == "" {
		return nil, nil
	}
	return []services.LogSecretSearchObservation{{AlertID: uuid.New(), LogGroupARN: s.lg, AccountID: "x", Region: "us-east-1",
		Principal: "arn:aws:iam::x:user/intruder", Searches: 3, Outcome: "succeeded", QueryClasses: []string{"credential_like"},
		FirstSeen: s.at.Add(-time.Hour), LastSeen: s.at}}, nil
}

// expFakeAccess is the remediation access over the exposure fake.
type expFakeAccess struct{ x *remediatetest.Exposure }

func (f expFakeAccess) Open(_ context.Context, _, _, id uuid.UUID) (awsremediate.Account, error) {
	return f.x.Session(awsremediate.SessionName(id.String())), nil
}
func (f expFakeAccess) Reader(context.Context, uuid.UUID, uuid.UUID) (awsremediate.Reader, error) {
	return f.x, nil
}

func expInstall(t *testing.T, db *gorm.DB, x *remediatetest.Exposure) {
	t.Helper()
	t.Cleanup(services.SetRemediationAccess(expFakeAccess{x: x}))
	// Reassessments stay queued unless the test runs them.
	t.Cleanup(services.SetExposureReassessKick(func(uuid.UUID, uuid.UUID) {}))
	t.Cleanup(services.SetRemediationKick(func(ws, id uuid.UUID) {
		if err := services.NewRemediationService(db).Execute(context.Background(), ws, id); err != nil {
			t.Errorf("execute: %v", err)
		}
	}))
}

func expFeedTrail(t *testing.T, db *gorm.DB, w *remWorld, x *remediatetest.Exposure) {
	t.Helper()
	for i, c := range x.Succeeded() {
		src, name, _ := strings.Cut(c.Action, ":")
		arExec(t, db, `INSERT INTO agent_evidence_event (workspace_id, provider, source, event_id, connector_id, event_time, principal,
			    principal_detail, account_id, event_source, event_name, outcome, raw_hash)
			VALUES (?, 'aws', 'cloudtrail_poll', ?, ?, ?, ?, ?, ?, ?, ?, 'success', ?) ON CONFLICT DO NOTHING`,
			w.ws, uuid.NewString(), w.conn, c.At.Add(time.Second), "arn:aws:iam::"+w.account+":role/AuthSecRemediation-abcd1234",
			"arn:aws:sts::"+w.account+":assumed-role/AuthSecRemediation-abcd1234/"+c.Session, w.account, src+".amazonaws.com", name,
			fmt.Sprintf("%064x", i+1000*len(c.Action)))
	}
}

func expApply(t *testing.T, api *expAPI, db *gorm.DB, w *remWorld, id string) map[string]any {
	t.Helper()
	code, body := api.as(w.ws, w.requester, w.requesterM).do("POST", "/remediations/"+id+"/apply", nil)
	if code != 200 {
		t.Fatalf("apply: %d %v", code, body)
	}
	pcv, _ := remData(body)["pending_change"].(map[string]any)
	if pcv == nil {
		t.Fatalf("no pending change: %v", body)
	}
	if _, _, err := services.NewPendingChangeService(db).Approve(context.Background(), w.ws, uuid.MustParse(pcv["id"].(string)), w.approver); err != nil {
		t.Fatalf("approve: %v", err)
	}
	_, body = api.do("GET", "/remediations/"+id, nil)
	return remData(body)
}

func TestExposureFixesCognitoS3AndPreparedUserDeletion(t *testing.T) {
	db := igaDB(t)
	w := remSeed(t, db, "expf", true)
	b := remSeed(t, db, "expfb", true)
	expCleanup(t, db, w.ws)
	x, err := remediatetest.NewExposure(w.account)
	if err != nil {
		t.Fatal(err)
	}
	expInstall(t, db, x)
	pool := x.AddUserPool("us-east-1", "us-east-1_open", false)
	bucket := x.AddBucket("open-data-"+w.account, "us-east-1")
	bucketARN := "arn:aws:s3:::" + bucket.Block.Bucket
	arExec(t, db, `INSERT INTO cloud_s3_public_access (workspace_id, connector_id, account_id, region, bucket_name, bucket_arn, effective_public)
		VALUES (?, ?, ?, 'us-east-1', ?, ?, true)`, w.ws, w.conn, w.account, bucket.Block.Bucket, bucketARN)
	api := newExpAPI(t, db)

	// The binding's remediation stack predates the fixes: prepared.
	code, body := api.as(w.ws, w.bystander, w.bystanderM).do("POST", "/remediations", map[string]any{"kind": services.RemediationCognitoSignUp,
		"reason": "public sign-up", "target": map[string]any{"provider": "aws", "ref": pool.ARN}})
	if code != 200 || remData(body)["mode"] != "prepared" || remData(body)["mode_reason"] != services.RemReasonTemplateOutdated {
		t.Fatalf("old stack: %d %v", code, body)
	}
	_, _ = api.as(w.ws, w.requester, w.requesterM).do("POST", "/remediations/"+remData(body)["id"].(string)+"/cancel", map[string]any{"reason": "redo"})
	arExec(t, db, `UPDATE cloud_remediation_binding SET template_version = ? WHERE workspace_id = ?`, awsdiscovery.ExposureFixTemplateVersion, w.ws)

	// Cognito sign-up off: written, read back, and INCONCLUSIVE.
	code, body = api.as(w.ws, w.bystander, w.bystanderM).do("POST", "/remediations", map[string]any{"kind": services.RemediationCognitoSignUp,
		"reason": "public sign-up", "target": map[string]any{"provider": "aws", "ref": pool.ARN}})
	if code != 200 || remData(body)["mode"] != "write" {
		t.Fatalf("create: %d %v", code, body)
	}
	rem := remData(body)
	id := rem["id"].(string)
	prep, _ := rem["prepared"].(map[string]any)
	if !strings.Contains(fmt.Sprint(prep), "rollback") || !strings.Contains(fmt.Sprint(prep), "AllowAdminCreateUserOnly=false") {
		t.Errorf("prepared change without its rollback: %v", prep)
	}
	if code, _ := api.as(b.ws, b.requester, b.requesterM).do("GET", "/remediations/"+id, nil); code != 404 {
		t.Fatalf("B reads A's fix: %d", code)
	}
	if code, _ := api.as(b.ws, b.bystander, b.bystanderM).do("POST", "/remediations", map[string]any{"kind": services.RemediationCognitoSignUp,
		"reason": "x", "target": map[string]any{"provider": "aws", "ref": pool.ARN}}); code != 404 {
		t.Fatalf("B planned a fix of A's pool: %d", code)
	}
	got := expApply(t, api, db, w, id)
	if got["state"] != "applied" || !pool.AdminCreateUserOnly || pool.Settings["mfa"] != "OPTIONAL" {
		t.Fatalf("after apply: %v pool=%+v", got["state"], pool)
	}
	expFeedTrail(t, db, w, x)
	_, body = api.do("GET", "/remediations/"+id+"/proof", nil)
	p := remData(body)
	if p["proven"] == true || !strings.Contains(fmt.Sprint(p["cannot_verify"]), "inconclusive") {
		t.Fatalf("sign-up off without a refused SignUp must be inconclusive: %v", p)
	}
	// F2: only a SignUp dated after the change plus the measured skew, and
	// refused because sign-up is off, verifies it. A refusal dated BEFORE the
	// change (delivered now, the late-arriving case) and a SignUp refused for
	// another reason after the cutoff do not.
	var applied time.Time
	if err := db.Raw(`SELECT applied_at FROM agent_remediation_step WHERE workspace_id = ? AND remediation_id = ?`, w.ws, id).Row().Scan(&applied); err != nil {
		t.Fatal(err)
	}
	signUp := func(n int, at time.Time, outcome, code string) {
		arExec(t, db, `INSERT INTO agent_evidence_event (workspace_id, provider, source, event_id, connector_id, event_time, account_id, event_source,
			    event_name, outcome, error_code, raw_hash, body, record_version)
			VALUES (?, 'aws', 'cloudtrail_poll', ?, ?, ?, ?, 'cognito-idp.amazonaws.com', 'SignUp', ?, ?, ?, ?::jsonb, 2)`,
			w.ws, uuid.NewString(), w.conn, at, w.account, outcome, code, fmt.Sprintf("%064x", n), `{"facts":{"user_pool_id":"us-east-1_open"}}`)
	}
	signUp(7, applied.Add(-2*time.Minute), "error", "NotAuthorizedException")
	signUp(9, applied.Add(time.Minute), "error", "NotAuthorizedException") // inside the propagation allowance
	signUp(10, applied.Add(10*time.Minute), "error", "InvalidPasswordException")
	_, body = api.do("GET", "/remediations/"+id+"/proof", nil)
	if p := remData(body); p["proven"] == true {
		t.Fatalf("a SignUp refusal from before the change, inside the allowance, or for another reason verified it: %v", p)
	}
	// In scope and after the cutoff, but the latest SignUp before the change
	// was already refused (failing before): not proof.
	signUp(11, applied.Add(10*time.Minute), "error", "NotAuthorizedException")
	_, body = api.do("GET", "/remediations/"+id+"/proof", nil)
	if p := remData(body); p["proven"] == true || !strings.Contains(fmt.Sprint(p["cannot_verify"]), "failing before") {
		t.Fatalf("a refusal after a SignUp already refused before the change verified it: %v", p)
	}
	// A SignUp that succeeded before the change, delivered only now: it does
	// not fail the fix, and the refusal after the cutoff now proves it.
	signUp(12, applied.Add(-time.Minute), "success", "")
	_, body = api.do("GET", "/remediations/"+id+"/proof", nil)
	if p := remData(body); p["proven"] != true {
		t.Fatalf("a SignUp refused for sign-up being off after the cutoff must verify it: %v", p)
	}

	// S3 Block Public Access: written and proven by the event and the read.
	code, body = api.as(w.ws, w.bystander, w.bystanderM).do("POST", "/remediations", map[string]any{"kind": services.RemediationS3BlockPublic,
		"reason": "public bucket", "target": map[string]any{"provider": "aws", "ref": bucketARN}})
	if code != 200 {
		t.Fatalf("s3 create: %d %v", code, body)
	}
	sid := remData(body)["id"].(string)
	if got := expApply(t, api, db, w, sid); got["state"] != "applied" || !bucket.Block.RestrictPublicBuckets {
		t.Fatalf("s3 apply %v %+v", got["state"], bucket.Block)
	}
	expFeedTrail(t, db, w, x)
	_, body = api.do("GET", "/remediations/"+sid+"/proof", nil)
	if p := remData(body); p["proven"] != true {
		t.Fatalf("s3 proof %v", p)
	}

	// F3 (DECISION F3-3): changing an identity pool's roles is a prepared
	// change on every stack (it needs iam:PassRole); turning guests off is
	// a write.
	ipool := x.AddIdentityPool("us-east-1", "us-east-1:2222", true, map[string]string{
		"authenticated": x.RoleARN("Auth"), "unauthenticated": x.RoleARN("Guest")})
	arExec(t, db, `INSERT INTO cloud_cognito_identity_pool (workspace_id, connector_id, account_id, region, pool_id, arn, name, allow_unauthenticated)
		VALUES (?, ?, ?, 'us-east-1', 'us-east-1:2222', ?, 'pool', true)`, w.ws, w.conn, w.account, ipool.ARN)
	code, body = api.as(w.ws, w.bystander, w.bystanderM).do("POST", "/remediations", map[string]any{"kind": services.RemediationCognitoSetRoles,
		"reason": "guests get a wide role", "target": map[string]any{"provider": "aws", "ref": ipool.ARN,
			"detail": map[string]any{"roles": map[string]any{"authenticated": x.RoleARN("Auth")}}}})
	if code != 200 || remData(body)["mode"] != "prepared" || remData(body)["mode_reason"] != services.RemReasonGrantingWrite {
		t.Fatalf("set roles: %d %v", code, body)
	}
	if code, body := api.as(w.ws, w.requester, w.requesterM).do("POST", "/remediations/"+remData(body)["id"].(string)+"/apply", nil); code != 409 {
		t.Fatalf("apply a prepared role change: %d %v", code, body)
	}
	if x.Count("cognito-identity:SetIdentityPoolRoles") != 0 || x.Count("iam:PassRole") != 0 || len(ipool.Roles) != 2 {
		t.Fatal("AuthSec changed an identity pool's roles")
	}
	code, body = api.as(w.ws, w.bystander, w.bystanderM).do("POST", "/remediations", map[string]any{"kind": services.RemediationCognitoUnauth,
		"reason": "guests", "target": map[string]any{"provider": "aws", "ref": ipool.ARN}})
	if code != 200 || remData(body)["mode"] != "write" {
		t.Fatalf("guests off: %d %v", code, body)
	}
	if got := expApply(t, api, db, w, remData(body)["id"].(string)); got["state"] != "applied" || ipool.AllowUnauthenticated {
		t.Fatalf("guests off apply %v", got["state"])
	}

	// IAM user deletion: prepared only; a second person approves; AuthSec
	// never deletes.
	x.Users["bot-expf"] = &awsremediate.IAMUserState{Name: "bot-expf", Exists: true, Keys: []awsremediate.AccessKey{{ID: "AKIAINTRUDER0000001", Active: true}}}
	code, body = api.as(w.ws, w.bystander, w.bystanderM).do("POST", "/remediations", map[string]any{"kind": services.RemediationIAMDeleteUser,
		"reason": "created by the attacker", "target": map[string]any{"provider": "aws", "ref": w.userARN}})
	if code != 200 || remData(body)["mode"] != "prepared" || remData(body)["mode_reason"] != services.RemReasonDeleteUserPrepared {
		t.Fatalf("delete user: %d %v", code, body)
	}
	did := remData(body)["id"].(string)
	got = expApply(t, api, db, w, did)
	if got["state"] != "prepared" || got["approved_by"] != w.approver.String() {
		t.Fatalf("approved prepared deletion %v", got)
	}
	if x.Users["bot-expf"] == nil || x.Count("iam:DeleteUser") != 0 {
		t.Fatal("AuthSec deleted a user")
	}
	_, body = api.do("GET", "/remediations/"+did+"/proof", nil)
	if p := remData(body); p["proven"] == true {
		t.Fatalf("proven while the user exists: %v", p)
	}
	// A person runs the prepared change: the user is gone and DeleteUser is recorded.
	delete(x.Users, "bot-expf")
	arExec(t, db, `INSERT INTO agent_evidence_event (workspace_id, provider, source, event_id, connector_id, event_time, account_id, event_source,
		    event_name, outcome, raw_hash, body, record_version) VALUES (?, 'aws', 'cloudtrail_poll', ?, ?, now(), ?, 'iam.amazonaws.com', 'DeleteUser', 'success', ?,
		    '{"facts":{"user_name":"bot-expf"}}'::jsonb, 2)`,
		w.ws, uuid.NewString(), w.conn, w.account, fmt.Sprintf("%064x", 8))
	_, body = api.do("GET", "/remediations/"+did+"/proof", nil)
	if p := remData(body); p["proven"] != true {
		t.Fatalf("deletion proof %v", p)
	}
	// No credential value anywhere in the remediation rows.
	var dump string
	_ = db.Raw(`SELECT COALESCE(string_agg(prepared::text || proof::text || collateral::text, ''), '') FROM agent_remediation WHERE workspace_id = ?`, w.ws).Scan(&dump).Error
	for _, s := range remediatetest.GeneratedSecrets() {
		if strings.Contains(dump, s) {
			t.Fatal("a secret value is in a remediation row")
		}
	}
}

// P0-01: guests turned off, read back and verified, then found on again by a
// later scan. The exposure says what each read saw and when, keeps the
// verified record, and lists the recorded change; it never names a cause the
// evidence doesn't.
func TestExposureFoundAgainAfterItsVerifiedFix(t *testing.T) {
	db := igaDB(t)
	w, b := remSeed(t, db, "expr", true), remSeed(t, db, "exprb", true)
	expCleanup(t, db, w.ws)
	expConnectorTemplate(t, db, w, awsdiscovery.TemplateVersion)
	arExec(t, db, `UPDATE cloud_remediation_binding SET template_version = ? WHERE workspace_id = ?`, awsdiscovery.ExposureFixTemplateVersion, w.ws)
	x, err := remediatetest.NewExposure(w.account)
	if err != nil {
		t.Fatal(err)
	}
	expInstall(t, db, x)
	pool := x.AddIdentityPool("us-east-1", "us-east-1:guest", true, map[string]string{"unauthenticated": w.roleARN})
	seen := &expAWS{account: w.account, guests: true, authRole: w.roleARN, guestRole: w.roleARN}
	t.Cleanup(services.SetExposureScanClients(expClients{byConn: map[uuid.UUID]*expAWS{w.conn: seen}}))
	scan := func(guests bool, at time.Time) {
		t.Helper()
		seen.mu.Lock()
		seen.guests = guests
		seen.mu.Unlock()
		if _, err := services.ScanExposures(context.Background(), db, w.ws, w.conn, at); err != nil {
			t.Fatal(err)
		}
	}
	api := newExpAPI(t, db)
	api.as(w.ws, w.bystander, w.bystanderM)
	start := time.Now().UTC().Truncate(time.Second)
	scan(true, start)
	id := expByKind(expList(t, api, ""))[services.ExposureCognitoUnauth]["id"].(string)
	detail := func() map[string]any {
		t.Helper()
		code, body := api.do("GET", "/exposures/"+id, nil)
		if code != 200 {
			t.Fatalf("exposure: %d %v", code, body)
		}
		return remData(body)
	}

	code, body := api.do("POST", "/remediations", map[string]any{"kind": services.RemediationCognitoUnauth, "reason": "guests",
		"target": map[string]any{"provider": "aws", "ref": pool.ARN}})
	if code != 200 {
		t.Fatalf("plan: %d %v", code, body)
	}
	fix := remData(body)["id"].(string)
	if _, err := services.RefreshExposures(context.Background(), db, w.ws, start); err != nil { // links the fix
		t.Fatal(err)
	}
	if got := expApply(t, api, db, w, fix); got["state"] != "applied" || pool.AllowUnauthenticated {
		t.Fatalf("apply: %v", got["state"])
	}
	expFeedTrail(t, db, w, x)
	_, body = api.as(w.ws, w.bystander, w.bystanderM).do("GET", "/remediations/"+fix+"/proof", nil)
	if p := remData(body); p["proven"] != true {
		t.Fatalf("not verified: %v", p)
	}
	// Still listed from the earlier scan: nothing was read since, so nothing
	// says it came back.
	if e := detail(); e["after_fix"] != nil {
		t.Fatalf("a scan from before the verification counts as found again: %v", e["after_fix"])
	}
	// AS-507: the fix, in the list and on its own, carries the finding it
	// answers as it is now, so a list can't show only "verified".
	state := services.RemediationProven
	finding := func(what, status string, seen time.Time) {
		t.Helper()
		_, one := api.do("GET", "/remediations/"+fix, nil)
		_, all := api.do("GET", "/remediations?state="+state, nil)
		list, _ := all["data"].([]any)
		if len(list) != 1 {
			t.Fatalf("%s: %d fixes listed as %s", what, len(list), state)
		}
		for _, r := range []map[string]any{remData(one), list[0].(map[string]any)} {
			if f, _ := r["finding"].(map[string]any); f["id"] != id || f["status"] != status || f["last_seen_at"] != seen.Format(time.RFC3339) ||
				f["connector_id"] != w.conn.String() || r["state"] != state {
				t.Errorf("%s: %v %v", what, r["state"], f)
			}
		}
	}
	finding("not scanned since", "open", start)

	// A later scan finds guests on again.
	pool.AllowUnauthenticated = true
	again := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
	scan(true, again)
	after := func() map[string]any {
		t.Helper()
		a, _ := detail()["after_fix"].(map[string]any)
		if a == nil {
			t.Fatalf("found again after its verified fix, and nothing says so")
		}
		return a
	}
	finding("found again", "open", again)
	a := after()
	set, _ := a["settings"].([]any)
	if a["conclusion"] != services.ExposureAfterFixChanged || a["remediation_id"] != fix || a["observed_at"] != again.Format(time.RFC3339) || len(set) != 1 ||
		fmt.Sprint(set[0]) != "map[observed:true setting:allow_unauthenticated verified:false]" || a["closed_at"] != nil ||
		a["changes_state"] != services.ExposureChangesUnavailable {
		t.Fatalf("after the fix: %v", a)
	}
	// "None recorded" needs CloudTrail read for all of the time between the two reads.
	arExec(t, db, `INSERT INTO cloud_trail_cursor (workspace_id, connector_id, region, stream, window_from, covered_from, read_to)
		VALUES (?, ?, 'us-east-1', 'general', ?, ?, ?)`, w.ws, w.conn, start.Add(-time.Hour), start.Add(-time.Hour), again.Add(24*time.Hour))
	if a := after(); a["changes_state"] != services.ExposureChangesNone {
		t.Fatalf("with CloudTrail read throughout: %v", a["changes_state"])
	}
	// A later scan's reading isn't the one this finding rests on.
	arExec(t, db, `UPDATE cloud_cognito_identity_pool SET allow_unauthenticated = false, last_seen_at = ? WHERE workspace_id = ?`, again.Add(time.Hour), w.ws)
	if a := after(); a["conclusion"] != services.ExposureAfterFixNotComparable {
		t.Fatalf("compared with a reading of another time: %v", a)
	}
	arExec(t, db, `UPDATE cloud_cognito_identity_pool SET allow_unauthenticated = true, last_seen_at = ? WHERE workspace_id = ?`, again, w.ws)

	// Checked again, the fix no longer holds; what was verified stays recorded.
	_, body = api.do("GET", "/remediations/"+fix+"/proof", nil)
	if p := remData(body); p["proven"] == true || p["state"] != services.RemediationProofFailed {
		t.Fatalf("still proven with guests on: %v", p)
	}
	state = services.RemediationProofFailed
	finding("checked again", "open", again)
	var proven bool
	if err := db.Raw(`SELECT (proof->>'proven')::bool FROM agent_remediation WHERE workspace_id = ? AND id = ?`, w.ws, fix).Row().Scan(&proven); err != nil || !proven {
		t.Fatalf("the verified record was overwritten: %v %v", proven, err)
	}
	if a := after(); a["conclusion"] != services.ExposureAfterFixChanged {
		t.Fatalf("after checking again: %v", a)
	}

	// A recorded change to this pool is evidence; one to another pool, a
	// refused one and one from before the verification are not.
	change := func(n int, at time.Time, outcome, poolID string) {
		arExec(t, db, `INSERT INTO agent_evidence_event (workspace_id, provider, source, event_id, connector_id, event_time, principal, principal_detail,
			    account_id, event_source, event_name, outcome, raw_hash, body, record_version)
			VALUES (?, 'aws', 'cloudtrail_poll', ?, ?, ?, ?, ?, ?, 'cognito-identity.amazonaws.com', 'UpdateIdentityPool', ?, ?, ?::jsonb, 2)`,
			w.ws, uuid.NewString(), w.conn, at, "arn:aws:iam::"+w.account+":role/deploy", "arn:aws:sts::"+w.account+":assumed-role/deploy/run-7", w.account,
			outcome, fmt.Sprintf("%064x", n), fmt.Sprintf(`{"facts":{"identity_pool_id":%q}}`, poolID))
	}
	change(901, again.Add(-time.Hour), "success", "us-east-1:other")
	change(902, again.Add(-time.Hour), "denied", "us-east-1:guest")
	change(903, start.Add(-time.Hour), "success", "us-east-1:guest")
	change(905, again.Add(time.Minute), "success", "us-east-1:guest") // after the scan that found it
	for i := 0; i < 6; i++ {                                          // another pool's never hide this one's
		change(910+i, again.Add(-time.Minute), "success", "us-east-1:other")
	}
	if a := after(); a["changes_state"] != services.ExposureChangesNone {
		t.Fatalf("a change that isn't this pool's, or isn't since: %v", a["changes"])
	}
	change(904, again.Add(-30*time.Minute), "success", "us-east-1:guest")
	a = after()
	if ch, _ := a["changes"].([]any); a["changes_state"] != services.ExposureChangesRecorded || len(ch) != 1 || !strings.Contains(fmt.Sprint(ch[0]), "assumed-role/deploy") {
		t.Fatalf("the recorded change: %v", a)
	}

	// A scan in between that no longer found it is the closing record.
	scan(false, again.Add(6*time.Hour))
	finding("closed by a later scan", "fixed", again)
	if e := detail(); e["status"] != "fixed" || e["after_fix"] != nil {
		t.Fatalf("closed: %v %v", e["status"], e["after_fix"])
	}
	scan(true, again.Add(12*time.Hour))
	if a := after(); a["closed_at"] == nil || a["conclusion"] != services.ExposureAfterFixChanged {
		t.Fatalf("found again after a scan closed it: %v", a)
	}

	// A new fix planned for it takes the link; the verified one is still compared.
	code, body = api.do("POST", "/remediations", map[string]any{"kind": services.RemediationCognitoUnauth, "reason": "guests again",
		"target": map[string]any{"provider": "aws", "ref": pool.ARN}})
	if code != 200 {
		t.Fatalf("second plan: %d %v", code, body)
	}
	if _, err := services.RefreshExposures(context.Background(), db, w.ws, again.Add(13*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if e := detail(); e["remediation_id"] != remData(body)["id"] || after()["remediation_id"] != fix {
		t.Fatalf("with a second fix planned: linked %v, compared %v", e["remediation_id"], e["after_fix"])
	}

	if code, _ := api.as(b.ws, b.bystander, b.bystanderM).do("GET", "/exposures/"+id, nil); code != 404 {
		t.Fatalf("B reads A's exposure: %d", code)
	}
}
