package integration

// SecOps review fix F1 (SPEC-authsec-iga-backend §7.1 key row, §7.2, §7.3):
// the two access-key workflows, through the real paths.
//
//   - Planned rotation: a new key is handed over; the old key is NEVER
//     deactivated by time (a 72-hour sweep changes nothing, and a step a lab
//     database still holds scheduled is refused and held); its deactivation
//     is offered once CloudTrail shows the switch to the new key; its
//     deletion needs a second person.
//   - Compromise recovery (leaked key): started from an alert, the key is
//     flagged and stopped (C7 key stop) with the owner's sessions; the blast
//     radius cites the key's calls; the rotation is W8's; the deletion is
//     refused without a second person and while the old key still shows a
//     success after its deactivation.
//   - Every new route answers 404 to another workspace.
//
// Every CloudTrail record enters through the REAL event-stream endpoint
// (POST /authsec/ingest/aws/events, as c4_detect_test.go). AWS is the
// remediation fake (remediatetest), which the containment engine also reads
// and writes through a bridge, so a stop and a rotation see the same keys.
// Key ids and secrets are test values (AKIAF1...); the fake generates the
// new key's secret, which no row may contain. Needs IGA_TEST_DSN.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	platform "github.com/authsec-ai/authsec/controllers/platform"
	"github.com/authsec-ai/authsec/middlewares"
	"github.com/authsec-ai/authsec/internal/agentcontain"
	"github.com/authsec-ai/authsec/internal/awsremediate"
	"github.com/authsec-ai/authsec/internal/awsremediate/remediatetest"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/services"
)

const (
	f1OldKey = "AKIAF1LEAKEDKEY00001"
)

// f1KeyAWS is the containment engine's AWS over the remediation fake's keys.
type f1KeyAWS struct {
	*acAWS
	rem *remediatetest.Account
}

func (f *f1KeyAWS) ListAccessKeys(ctx context.Context, user string) ([]agentcontain.AccessKey, error) {
	ks, err := f.rem.ListAccessKeys(ctx, user)
	if err != nil {
		return nil, agentcontain.ErrNotFound
	}
	out := make([]agentcontain.AccessKey, 0, len(ks))
	for _, k := range ks {
		out = append(out, agentcontain.AccessKey{ID: k.ID, Active: k.Active})
	}
	return out, nil
}

func (f *f1KeyAWS) SetAccessKeyStatus(ctx context.Context, user, key string, active bool) error {
	return f.rem.Session("authsec-contain-f1").UpdateAccessKey(ctx, user, key, active)
}

// f1World is a lab tenant with an event stream, an IAM user with one key in
// the remediation fake, a verified remediation role and the people.
type f1World struct {
	*c7World
	fake              *remediatetest.Account
	user              uuid.UUID
	userName, userARN string
	handover          string
	rem, remM         uuid.UUID // governance:remediate + enforce + author + read
	keys              func() map[string]bool
	now               time.Time
}

func f1Setup(t *testing.T, name string, secondApprover bool) *f1World {
	t.Helper()
	w := &f1World{c7World: c7Setup(t, name)}
	db, g := w.l.db, w.a.g
	fake, err := remediatetest.New(c4Account)
	if err != nil {
		t.Fatal(err)
	}
	w.fake, w.now = fake, time.Now().UTC()
	w.userName = "f1-ci-" + g.ws.String()[:8]
	w.userARN = fake.UserARN(w.userName)
	w.user = uuid.New()
	p3exec(t, db, `INSERT INTO cloud_identity (id, workspace_id, connector_id, kind, native_id, name, attrs)
		VALUES (?, ?, ?, 'iam_user', ?, ?, jsonb_build_object('unique_id', 'AIDAF1USER0000000001'::text, 'path', '/',
		    'tags', jsonb_build_object('authsec:key-rotation', 'true')))`,
		w.user, g.ws, g.conn, w.userARN, w.userName)
	// Opted in (F3, DECISION F3-4): the remediation role creates and deletes
	// keys only of users tagged authsec:key-rotation=true.
	u := fake.AddUser(w.userName, map[string]string{"authsec:key-rotation": "true"}, awsremediate.AccessKey{ID: f1OldKey, Active: true})
	w.keys = func() map[string]bool {
		out := map[string]bool{}
		ks, _ := fake.ListAccessKeys(context.Background(), w.userName)
		for _, k := range ks {
			out[k.ID] = k.Active
		}
		_ = u
		return out
	}
	w.handover = fake.AddSecret("f1-handover", map[string]string{"authsec:key-handover": "true"}, false).ARN
	services.SetAgentContainAccess(&w2Access{aws: &f1KeyAWS{acAWS: w.l.fake, rem: fake}})
	remInstall(t, db, fake, nil)
	t.Cleanup(services.SetRemediationHeldRun(func(ws, id uuid.UUID, seq int, actor uuid.UUID) {
		if err := services.NewRemediationService(db).RunHeldStep(context.Background(), ws, id, seq, actor, "approved"); err != nil {
			t.Errorf("held step: %v", err)
		}
	}))
	t.Cleanup(func() {
		for _, tbl := range []string{"agent_leaked_key_stop", "agent_leaked_key", "agent_remediation_step", "agent_remediation",
			"cloud_remediation_binding", "pending_change"} {
			db.Exec(`DELETE FROM `+tbl+` WHERE workspace_id = ?`, g.ws)
		}
	})
	arExec(t, db, `INSERT INTO permissions (resource, action, description)
		SELECT 'governance', a, 'f1' FROM unnest(ARRAY['remediate','enforce','author','read','approve']) a
		 WHERE NOT EXISTS (SELECT 1 FROM permissions WHERE resource = 'governance' AND action = a AND workspace_id IS NULL)`)
	arExec(t, db, `INSERT INTO cloud_remediation_binding (workspace_id, connector_id, account_ref, role_arn, auth_ref, template_version,
		    state, consented_by, verified_at)
		VALUES (?, ?, ?, ?, 'kv/test', '2026-11-25', 'verified', ?, now())`, g.ws, g.conn, c4Account,
		"arn:aws:iam::"+c4Account+":role/AuthSecRemediation-f1", g.author)
	if secondApprover {
		// A responder who remediates; the author (governance:approve) is
		// the second person.
		w.rem, w.remM = g.member("rem-"+g.ws.String()[:8]+"@f1.test", "Rhea Responder", "active")
	} else {
		// The author alone: remediates and is the only approver.
		w.rem, w.remM = g.author, g.authorMember
	}
	for _, a := range []string{"remediate", "enforce", "author", "read"} {
		remGrant(t, db, w.remM, a)
	}
	return w
}

// stream sends CloudTrail records through the stream endpoint.
func (w *f1World) stream(t *testing.T, recs ...map[string]any) { w.post(t, recs...) }

func (w *f1World) userIdent(key string) map[string]any {
	return map[string]any{"type": "IAMUser", "arn": w.userARN, "principalId": "AIDAF1USER0000000001", "accountId": c4Account,
		"accessKeyId": key, "userName": w.userName}
}

// f1API is the leaked-key and remediation route tables with the token's
// workspace and a verified member's claims.
type f1API struct {
	t      *testing.T
	eng    *gin.Engine
	ws     uuid.UUID
	claims map[string]string
}

func newF1API(t *testing.T, w *f1World) *f1API {
	gin.SetMode(gin.TestMode)
	a := &f1API{t: t, claims: map[string]string{}}
	eng := gin.New()
	set := func(c *gin.Context) {
		if a.ws != uuid.Nil {
			tenancy.Set(c, tenancy.Context{WorkspaceID: a.ws, PrincipalKind: "user"})
		}
		for k, v := range a.claims {
			c.Set(k, v)
		}
		c.Next()
	}
	pass := func(string, string) gin.HandlerFunc { return func(c *gin.Context) { c.Next() } }
	g := eng.Group("/api/iga/v1", set)
	platform.RegisterRemediationRoutes(g, platform.NewRemediationControllerWith(w.l.db), pass)
	platform.RegisterLeakedKeyRoutes(eng.Group("/api/iga/v1/agent-runtime", set), platform.NewLeakedKeyControllerWith(w.l.db), pass)
	a.eng = eng
	return a
}

func (a *f1API) as(ws, user, membership uuid.UUID) *f1API {
	a.ws = ws
	a.claims = map[string]string{"user_id": user.String(), "workspace_membership_id": membership.String(), "client_id": "console"}
	return a
}

func (a *f1API) do(method, path string, body any) (int, map[string]any) {
	a.t.Helper()
	rd := bytes.NewReader(nil)
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, rd)
	// The new console (SecOps L1): today's console gets 409
	// second_person_required on the routes that wait for a second person.
	req.Header.Set(middlewares.AuthSecClientHeader, l1ConsoleClient)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	a.eng.ServeHTTP(rec, req)
	var out map[string]any
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			a.t.Fatalf("%s %s: %d, not JSON: %s", method, path, rec.Code, rec.Body.String())
		}
	}
	return rec.Code, out
}

func f1Dig(m map[string]any, path ...string) any {
	var cur any = m
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[p]
	}
	return cur
}

// f1Rotate plans and applies a rotation of the old key (a second person
// approves when there is one); it returns the remediation and the new key.
func f1Rotate(t *testing.T, w *f1World, api *f1API, path string, body map[string]any) (uuid.UUID, string) {
	t.Helper()
	g := w.a.g
	code, b := api.as(g.ws, w.rem, w.remM).do("POST", path, body)
	if code != 200 {
		t.Fatalf("plan rotation: %d %v", code, b)
	}
	rem := remData(b)
	id := uuid.MustParse(rem["id"].(string))
	if rem["mode"] != "write" {
		t.Fatalf("rotation mode %v (%v)", rem["mode"], rem["mode_reason"])
	}
	steps := rem["steps"].([]any)
	if len(steps) != 3 || steps[1].(map[string]any)["op"] != awsremediate.OpDeactivateAccessKey ||
		steps[2].(map[string]any)["op"] != awsremediate.OpDeleteAccessKey || steps[2].(map[string]any)["state"] != services.RemStepHeld {
		t.Fatalf("rotation steps: %v", steps)
	}
	for _, s := range steps {
		if s.(map[string]any)["due_at"] != nil {
			t.Fatalf("a step carries a due time: %v", s)
		}
	}
	res, err := services.NewRemediationService(w.l.db).Apply(context.Background(), g.ws, id, w.rem, "rotate")
	if err != nil {
		t.Fatal(err)
	}
	if res.PendingChange != nil && !res.BreakGlass {
		if _, _, err := services.NewPendingChangeService(w.l.db).Approve(context.Background(), g.ws, res.PendingChange.ID, g.author); err != nil {
			t.Fatalf("approve rotation: %v", err)
		}
	}
	v, err := services.NewRemediationService(w.l.db).Get(context.Background(), g.ws, id)
	if err != nil {
		t.Fatal(err)
	}
	newKey, _ := json.Marshal(v.Steps[0].After)
	var after map[string]any
	_ = json.Unmarshal(v.Steps[0].After, &after)
	nk, _ := after["new_key_id"].(string)
	if v.State != services.RemediationApplied || v.Steps[0].State != "applied" || nk == "" {
		t.Fatalf("rotation not applied: %s %s %s", v.State, v.Steps[0].State, newKey)
	}
	return id, nk
}

func f1Refusal(t *testing.T, err error, code string) {
	t.Helper()
	if govCode(err) != code {
		t.Fatalf("want %s, got %v", code, err)
	}
}

func f1Events(t *testing.T, w *f1World, kind string) []string {
	t.Helper()
	var rows []string
	w.l.db.Raw(`SELECT payload::text FROM iga_gov_event WHERE workspace_id = ? AND event = ?`, w.a.g.ws, kind).Scan(&rows)
	return rows
}

/* ------------------------------ planned rotation ---------------------------- */

func TestF1PlannedRotationNeverDeactivatesByTime(t *testing.T) {
	w := f1Setup(t, "f1-planned", true)
	g, ctx := w.a.g, context.Background()
	api := newF1API(t, w)
	id, newKey := f1Rotate(t, w, api, "/api/iga/v1/remediations", map[string]any{"kind": "rotate_iam_key", "reason": "yearly rotation",
		"target": map[string]any{"ref": w.userARN, "detail": map[string]any{"access_key_id": f1OldKey, "handover_secret_arn": w.handover,
			"grace_hours": 2}}})
	svc := services.NewRemediationService(w.l.db)
	if k := w.keys(); !k[f1OldKey] || !k[newKey] {
		t.Fatalf("after rotation both keys active: %v", k)
	}

	// Time alone deactivates nothing: three days of sweeps.
	later := time.Now().UTC().Add(72 * time.Hour)
	if err := services.NewRemediationService(w.l.db).WithClock(func() time.Time { return later }).RemediationSweep(ctx, g.ws); err != nil {
		t.Fatal(err)
	}
	if !w.keys()[f1OldKey] || w.fake.Count("iam:UpdateAccessKey") != 0 {
		t.Fatalf("the old key was deactivated by time: %v (%d updates)", w.keys(), w.fake.Count("iam:UpdateAccessKey"))
	}
	st, err := svc.OldKey(ctx, g.ws, id)
	if err != nil {
		t.Fatal(err)
	}
	if st.Deactivate.State != services.RemStepHeld || st.Deactivate.Offered || st.Deactivate.Refusals[0].Code != services.RemCodeNewKeyNotInUse ||
		st.Delete.Offered || st.Timers || st.Reactivation != "refused" {
		t.Fatalf("before the switch: %+v", st)
	}
	// The explicit action is refused until the switch shows.
	_, err = svc.DeactivateOldKey(ctx, g.ws, id, w.rem, "now")
	f1Refusal(t, err, services.RemCodeNewKeyNotInUse)

	// The new key is used, but the old key's success is the latest: not switched.
	base := time.Now().UTC().Add(time.Minute)
	w.stream(t,
		c4Rec("f1p-new-1", base, "s3.amazonaws.com", "ListBuckets", w.userIdent(newKey), nil),
		c4Rec("f1p-old-1", base.Add(time.Minute), "s3.amazonaws.com", "ListBuckets", w.userIdent(f1OldKey), nil))
	_, err = svc.DeactivateOldKey(ctx, g.ws, id, w.rem, "now")
	f1Refusal(t, err, services.RemCodeOldKeyStillUsed)

	// The consumer switched: the newest success is the new key's.
	w.stream(t, c4Rec("f1p-new-2", base.Add(2*time.Minute), "s3.amazonaws.com", "ListBuckets", w.userIdent(newKey), nil))
	st, err = svc.OldKey(ctx, g.ws, id)
	if err != nil || !st.SwitchConfirmed || !st.Deactivate.Offered || len(st.NewKeyEvidence) != 2 || st.NewKeyEvidence[0] != "f1p-new-1" {
		t.Fatalf("switch: %+v %v", st, err)
	}
	// HTTP: the explicit deactivation (tier 4) by the responder.
	code, b := api.as(g.ws, w.rem, w.remM).do("POST", "/api/iga/v1/remediations/"+id.String()+"/old-key/deactivate", map[string]any{"reason": "switched"})
	if code != 200 || f1Dig(remData(b), "old_key", "state") != "inactive" || f1Dig(remData(b), "deactivate", "state") != "applied" {
		t.Fatalf("deactivate: %d %v", code, b)
	}
	if k := w.keys(); k[f1OldKey] || !k[newKey] {
		t.Fatalf("after deactivation: %v", k)
	}
	if len(f1Events(t, w, services.GovEventRemediationStepApplied)) != 1 {
		t.Fatal("no step event")
	}

	// Delete: offered once CloudTrail is received past the cutoff with no
	// success of the old key; then a second person must approve.
	w.stream(t, c4Rec("f1p-cov", time.Now().UTC().Add(time.Hour), "s3.amazonaws.com", "ListBuckets", w.userIdent(newKey), nil))
	// F3 x F1: the remediation role deletes keys only of opted-in users, so
	// an untagged user's delete is not offered and the request is refused
	// with the reason (nothing asked of a second person, nothing written).
	p3exec(t, w.l.db, `UPDATE cloud_identity SET attrs = attrs - 'tags' WHERE workspace_id = ? AND id = ?`, g.ws, w.user)
	if st, err = svc.OldKey(ctx, g.ws, id); err != nil || st.Delete.Offered || len(st.Delete.Refusals) != 1 ||
		st.Delete.Refusals[0].Code != services.RemReasonKeyRotationNotEnabled {
		t.Fatalf("untagged user's delete: %+v %v", st.Delete, err)
	}
	code, b = api.do("POST", "/api/iga/v1/remediations/"+id.String()+"/old-key/delete", map[string]any{"reason": "retire the old key"})
	if code != 409 || remErrCode(b) != services.RemReasonKeyRotationNotEnabled {
		t.Fatalf("untagged user's delete request: %d %v", code, b)
	}
	if n := len(f1Events(t, w, services.GovEventRemediationOldKeyDeleteRequested)); n != 0 || w.fake.Count("iam:DeleteAccessKey") != 0 {
		t.Fatalf("untagged delete went ahead: %d requests, %d deletes", n, w.fake.Count("iam:DeleteAccessKey"))
	}
	p3exec(t, w.l.db, `UPDATE cloud_identity SET attrs = attrs || '{"tags":{"authsec:key-rotation":"true"}}'::jsonb WHERE workspace_id = ? AND id = ?`, g.ws, w.user)
	code, b = api.do("POST", "/api/iga/v1/remediations/"+id.String()+"/old-key/delete", map[string]any{"reason": "retire the old key"})
	pcid, _ := b["pending_change_id"].(string)
	if code != 200 || pcid == "" || b["pending_kind"] != services.ApprovalKindPendingChange {
		t.Fatalf("delete request: %d %v", code, b)
	}
	if _, ok := w.keys()[f1OldKey]; !ok {
		t.Fatal("deleted before the second person")
	}
	// The requester cannot approve their own deletion.
	if _, _, err := services.NewPendingChangeService(w.l.db).Approve(ctx, g.ws, uuid.MustParse(pcid), w.rem); err == nil {
		t.Fatal("the requester approved their own deletion")
	}
	if _, _, err := services.NewPendingChangeService(w.l.db).Approve(ctx, g.ws, uuid.MustParse(pcid), g.author); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if _, ok := w.keys()[f1OldKey]; ok {
		t.Fatalf("the old key was not deleted: %v", w.keys())
	}
	st, _ = svc.OldKey(ctx, g.ws, id)
	if st.Delete.State != "applied" || st.OldKey.State != "deleted" {
		t.Fatalf("after delete: %+v", st)
	}
	// No generated secret anywhere in the workspace's rows.
	f1NoSecret(t, w)
}

func f1NoSecret(t *testing.T, w *f1World) {
	t.Helper()
	var dump []string
	for _, q := range []string{
		`SELECT row_to_json(r)::text FROM agent_remediation r WHERE workspace_id = ?`,
		`SELECT row_to_json(s)::text FROM agent_remediation_step s WHERE workspace_id = ?`,
		`SELECT row_to_json(k)::text FROM agent_leaked_key k WHERE workspace_id = ?`,
		`SELECT payload::text FROM iga_gov_event WHERE workspace_id = ?`,
		`SELECT row_to_json(p)::text FROM pending_change p WHERE workspace_id = ?`,
	} {
		var rows []string
		w.l.db.Raw(q, w.a.g.ws).Scan(&rows)
		dump = append(dump, rows...)
	}
	all := strings.Join(dump, "\n")
	for _, s := range remediatetest.GeneratedSecrets() {
		if strings.Contains(all, s) {
			t.Fatal("a generated key secret is stored in a row")
		}
	}
}

// A lab database written before F1 holds the old key's deactivation
// scheduled ('waiting', due in the past): the worker refuses it, holds it
// and records why; the key stays as it is.
func TestF1ScheduledDeactivationIsRefusedNotRun(t *testing.T) {
	w := f1Setup(t, "f1-timer", true)
	g, ctx := w.a.g, context.Background()
	api := newF1API(t, w)
	id, _ := f1Rotate(t, w, api, "/api/iga/v1/remediations", map[string]any{"kind": "rotate_iam_key", "reason": "rotation",
		"target": map[string]any{"ref": w.userARN, "detail": map[string]any{"access_key_id": f1OldKey, "handover_secret_arn": w.handover}}})
	// As the pre-F1 executor left it.
	p3exec(t, w.l.db, `UPDATE agent_remediation_step SET state = 'waiting', due_at = now() - interval '1 hour'
		WHERE workspace_id = ? AND remediation_id = ? AND op = ?`, g.ws, id, awsremediate.OpDeactivateAccessKey)
	if err := services.NewRemediationService(w.l.db).RemediationSweep(ctx, g.ws); err != nil {
		t.Fatal(err)
	}
	if !w.keys()[f1OldKey] || w.fake.Count("iam:UpdateAccessKey") != 0 {
		t.Fatalf("a scheduled deactivation ran: %v", w.keys())
	}
	var st struct {
		State string
		Error string
	}
	w.l.db.Raw(`SELECT state, error FROM agent_remediation_step WHERE workspace_id = ? AND remediation_id = ? AND op = ?`,
		g.ws, id, awsremediate.OpDeactivateAccessKey).Scan(&st)
	if st.State != services.RemStepHeld || !strings.Contains(st.Error, "DECISION F1-2") {
		t.Fatalf("the step was not held with its reason: %+v", st)
	}
	if ev := f1Events(t, w, services.GovEventRemediationTimerRefused); len(ev) != 1 || !strings.Contains(ev[0], `"due_at"`) {
		t.Fatalf("timer refusal events: %v", ev)
	}
	// Proof does not wait for a held step; it lists it.
	p, err := services.NewRemediationService(w.l.db).Proof(ctx, g.ws, id)
	if err != nil || len(p.Offered) != 2 {
		t.Fatalf("proof offered: %+v %v", p, err)
	}
}

/* ------------------------------ leaked key ---------------------------------- */

func TestF1LeakedKeyFromAlertEndToEnd(t *testing.T) {
	w := f1Setup(t, "f1-leak", true)
	g, ctx := w.a.g, context.Background()
	api := newF1API(t, w).as(g.ws, w.rem, w.remM)
	// The key's calls arrive through the stream: used from a new place,
	// a session token and a role assumed with it.
	t0 := time.Now().UTC().Add(-30 * time.Minute)
	w.stream(t,
		c4Rec("f1l-list", t0, "s3.amazonaws.com", "ListBuckets", w.userIdent(f1OldKey), map[string]any{"sourceIPAddress": "203.0.113.9"}),
		c4Rec("f1l-gst", t0.Add(time.Minute), "sts.amazonaws.com", "GetSessionToken", w.userIdent(f1OldKey), nil),
		c4Rec("f1l-assume", t0.Add(2*time.Minute), "sts.amazonaws.com", "AssumeRole", w.userIdent(f1OldKey),
			map[string]any{"requestParameters": map[string]any{"roleArn": w.a.roleARN, "roleSessionName": "x"}}))
	alert := c7Alert(t, w.c7World, w.user, "identity", f1OldKey, []string{f1OldKey})

	code, b := api.do("POST", "/api/iga/v1/agent-runtime/leaked-keys", map[string]any{
		"from": map[string]any{"kind": "alert", "id": alert.String()}, "reason": "key posted publicly"})
	if code != 200 {
		t.Fatalf("start: %d %v", code, b)
	}
	res := remData(b)
	acts := res["actions"].([]any)
	if len(acts) != 2 || acts[0].(map[string]any)["ok"] != true || acts[1].(map[string]any)["ok"] != true {
		t.Fatalf("start actions: %v", acts)
	}
	lk := res["leaked_key"].(map[string]any)
	lid := lk["id"].(string)
	if lk["suspected_compromised"] != true || lk["access_key_id"] != f1OldKey || f1Dig(lk, "origin", "kind") != "alert" {
		t.Fatalf("flag: %v", lk)
	}
	// Starting again returns the open workflow.
	if code, b := api.do("POST", "/api/iga/v1/agent-runtime/leaked-keys", map[string]any{
		"from": map[string]any{"kind": "key", "id": f1OldKey}, "reason": "again"}); code != 200 || remData(b)["existing"] != true {
		t.Fatalf("restart: %d %v", code, b)
	}
	// The key stop runs (C7): the key is Inactive.
	keyStop := uuid.MustParse(acts[0].(map[string]any)["containment_id"].(string))
	got := w.l.run(g.ws, keyStop)
	if got.State != agentcontain.StateContained || w.keys()[f1OldKey] {
		t.Fatalf("key stop: %s %v", got.State, w.keys())
	}
	code, b = api.do("GET", "/api/iga/v1/agent-runtime/leaked-keys/"+lid, nil)
	v := remData(b)
	if code != 200 || f1Dig(v, "steps", "stop", "key", "containment_id") != keyStop.String() ||
		f1Dig(v, "steps", "stop", "state") == "not_started" {
		t.Fatalf("view stop: %d %v", code, f1Dig(v, "steps", "stop"))
	}
	offers := f1Dig(v, "steps", "stop", "sessions_issued_by_key").([]any)
	if len(offers) != 2 || !strings.Contains(fmt.Sprint(offers[0]), "f1l-gst") || !strings.Contains(fmt.Sprint(offers[1]), "f1l-assume") ||
		offers[1].(map[string]any)["offered"] != true {
		t.Fatalf("sessions issued by the key: %v", offers)
	}
	ev := fmt.Sprint(f1Dig(v, "steps", "blast_radius", "evidence_ids"))
	if !strings.Contains(ev, "f1l-list") || !strings.Contains(ev, "f1l-assume") || f1Dig(v, "steps", "blast_radius", "calls") == nil {
		t.Fatalf("blast radius: %v", f1Dig(v, "steps", "blast_radius"))
	}
	// sessions_before on the role the key assumed.
	if code, b := api.do("POST", "/api/iga/v1/agent-runtime/leaked-keys/"+lid+"/sessions-stop",
		map[string]any{"identity_id": w.a.identity.String()}); code != 200 || remData(b)["level"] != agentcontain.LevelSessionsBefore {
		t.Fatalf("role sessions stop: %d %v", code, b)
	}
	// Delete before any rotation: refused.
	if code, b := api.do("POST", "/api/iga/v1/agent-runtime/leaked-keys/"+lid+"/delete-old-key", nil); code != 409 ||
		remErrCode(b) != services.LeakedCodeNoRotation {
		t.Fatalf("delete before rotation: %d %v", code, b)
	}
	// Rotate (W8): the deactivation step is skipped (the stop got there first).
	rid, newKey := f1Rotate(t, w, api, "/api/iga/v1/agent-runtime/leaked-keys/"+lid+"/rotate", map[string]any{"handover_secret_arn": w.handover})
	rv, _ := services.NewRemediationService(w.l.db).Get(ctx, g.ws, rid)
	if rv.Steps[1].State != "skipped" {
		t.Fatalf("deactivation of an Inactive key: %s", rv.Steps[1].State)
	}
	// Delete is not offered until the new key is in use.
	code, b = api.do("POST", "/api/iga/v1/agent-runtime/leaked-keys/"+lid+"/delete-old-key", nil)
	if code != 409 || remErrCode(b) != services.RemCodeNewKeyNotInUse {
		t.Fatalf("delete before the new key is used: %d %v", code, b)
	}
	w.stream(t, c4Rec("f1l-new", time.Now().UTC().Add(time.Hour), "s3.amazonaws.com", "ListBuckets", w.userIdent(newKey), nil))
	code, b = api.do("GET", "/api/iga/v1/agent-runtime/leaked-keys/"+lid, nil)
	if f1Dig(remData(b), "steps", "close", "state") != "offered" || f1Dig(remData(b), "steps", "fix", "old_key", "new_key_in_use") != true {
		t.Fatalf("close offered: %v", f1Dig(remData(b), "steps", "close"))
	}
	code, b = api.do("POST", "/api/iga/v1/agent-runtime/leaked-keys/"+lid+"/delete-old-key", map[string]any{"reason": "close"})
	pcid, _ := b["pending_change_id"].(string)
	if code != 200 || pcid == "" {
		t.Fatalf("delete request: %d %v", code, b)
	}
	if _, _, err := services.NewPendingChangeService(w.l.db).Approve(ctx, g.ws, uuid.MustParse(pcid), g.author); err != nil {
		t.Fatalf("approve delete: %v", err)
	}
	if _, ok := w.keys()[f1OldKey]; ok {
		t.Fatalf("old key not deleted: %v", w.keys())
	}
	_, b = api.do("GET", "/api/iga/v1/agent-runtime/leaked-keys/"+lid, nil)
	if v := remData(b); v["state"] != "closed" || f1Dig(v, "steps", "close", "state") != "deleted" {
		t.Fatalf("closed: %v %v", v["state"], f1Dig(v, "steps", "close"))
	}
	if len(f1Events(t, w, services.GovEventLeakedKeyFlagged)) != 1 {
		t.Fatal("no flag event")
	}
	f1NoSecret(t, w)
}

// Deleting is refused without a second person, and while the old key still
// shows a success after its deactivation.
func TestF1LeakedKeyDeleteRefusals(t *testing.T) {
	w := f1Setup(t, "f1-refuse", false)
	g := w.a.g
	api := newF1API(t, w).as(g.ws, w.rem, w.remM)
	code, b := api.do("POST", "/api/iga/v1/agent-runtime/leaked-keys", map[string]any{
		"from": map[string]any{"kind": "key", "id": f1OldKey}, "reason": "found in a public repo", "revoke_sessions": false})
	if code != 409 || remErrCode(b) != services.LeakedCodeOwnerUnresolved {
		t.Fatalf("a key no evidence ties to an owner: %d %v", code, b)
	}
	w.stream(t, c4Rec("f1r-use", time.Now().UTC().Add(-time.Hour), "s3.amazonaws.com", "ListBuckets", w.userIdent(f1OldKey), nil))
	code, b = api.do("POST", "/api/iga/v1/agent-runtime/leaked-keys", map[string]any{
		"from": map[string]any{"kind": "key", "id": f1OldKey}, "reason": "found in a public repo", "revoke_sessions": false})
	if code != 200 {
		t.Fatalf("start from the key: %d %v", code, b)
	}
	res := remData(b)
	lid := f1Dig(res, "leaked_key", "id").(string)
	keyStop := uuid.MustParse(res["actions"].([]any)[0].(map[string]any)["containment_id"].(string))
	stop := w.l.run(g.ws, keyStop)
	_, newKey := f1Rotate(t, w, api, "/api/iga/v1/agent-runtime/leaked-keys/"+lid+"/rotate", map[string]any{"handover_secret_arn": w.handover})
	w.stream(t, c4Rec("f1r-new", stop.ProofCutoffAt.Add(time.Hour), "s3.amazonaws.com", "ListBuckets", w.userIdent(newKey), nil))
	// Everything holds, but nobody else can approve: refused, no break-glass.
	code, b = api.do("POST", "/api/iga/v1/agent-runtime/leaked-keys/"+lid+"/delete-old-key", nil)
	if code != 409 || remErrCode(b) != services.RemCodeSecondPersonRequired {
		t.Fatalf("no second person: %d %v", code, b)
	}
	// The old key succeeded after its deactivation (the stop did not hold):
	// refused whoever asks.
	w.stream(t, c4Rec("f1r-old-after", stop.ProofCutoffAt.Add(time.Minute), "s3.amazonaws.com", "GetObject", w.userIdent(f1OldKey), nil))
	code, b = api.do("POST", "/api/iga/v1/agent-runtime/leaked-keys/"+lid+"/delete-old-key", nil)
	if code != 409 || remErrCode(b) != services.RemCodeOldKeyUsedAfterStop {
		t.Fatalf("old key used after deactivation: %d %v", code, b)
	}
	if _, ok := w.keys()[f1OldKey]; !ok || w.fake.Count("iam:DeleteAccessKey") != 0 {
		t.Fatal("a key was deleted")
	}
	if n := len(f1Events(t, w, services.GovEventRemediationOldKeyDeleteRequested)); n != 0 {
		t.Fatalf("%d delete requests recorded", n)
	}
}

// Every new route answers 404 to another workspace, and nothing B tries
// changes A.
func TestF1KeyWorkflowRoutesAreWorkspaceScoped(t *testing.T) {
	w := f1Setup(t, "f1-iso-a", true)
	g := w.a.g
	api := newF1API(t, w)
	w.stream(t, c4Rec("f1i-use", time.Now().UTC().Add(-time.Hour), "s3.amazonaws.com", "ListBuckets", w.userIdent(f1OldKey), nil))
	alert := c7Alert(t, w.c7World, w.user, "identity", f1OldKey, []string{f1OldKey})
	code, b := api.as(g.ws, w.rem, w.remM).do("POST", "/api/iga/v1/agent-runtime/leaked-keys", map[string]any{
		"from": map[string]any{"kind": "alert", "id": alert.String()}, "reason": "leak", "stop": false, "revoke_sessions": false})
	if code != 200 {
		t.Fatalf("start: %d %v", code, b)
	}
	lid := f1Dig(remData(b), "leaked_key", "id").(string)
	code, b = api.do("POST", "/api/iga/v1/agent-runtime/leaked-keys/"+lid+"/rotate", map[string]any{"handover_secret_arn": w.handover})
	if code != 200 {
		t.Fatalf("rotate: %d %v", code, b)
	}
	rid := remData(b)["id"].(string)

	bw := w.l.tenant("f1-iso-b")
	bUser, bMember := bw.g.member("b-"+bw.g.ws.String()[:8]+"@f1.test", "Bo B", "active")
	for _, a := range []string{"remediate", "enforce", "author", "read"} {
		remGrant(t, w.l.db, bMember, a)
	}
	var beforeA int64
	w.l.db.Raw(`SELECT count(*) FROM agent_containment WHERE workspace_id = ?`, g.ws).Scan(&beforeA)
	bapi := newF1API(t, w).as(bw.g.ws, bUser, bMember)
	lk := "/api/iga/v1/agent-runtime/leaked-keys/" + lid
	for _, r := range [][2]string{
		{"GET", lk}, {"POST", lk + "/stop"}, {"POST", lk + "/sessions-stop"}, {"POST", lk + "/rotate"},
		{"POST", lk + "/rotate/apply"}, {"POST", lk + "/delete-old-key"},
		{"GET", "/api/iga/v1/remediations/" + rid + "/old-key"}, {"POST", "/api/iga/v1/remediations/" + rid + "/old-key/deactivate"},
		{"POST", "/api/iga/v1/remediations/" + rid + "/old-key/delete"},
	} {
		if code, b := bapi.do(r[0], r[1], nil); code != 404 {
			t.Errorf("B %s %s: %d %v, want 404", r[0], r[1], code, b)
		}
	}
	if code, b := bapi.do("POST", "/api/iga/v1/agent-runtime/leaked-keys", map[string]any{
		"from": map[string]any{"kind": "alert", "id": alert.String()}, "reason": "x"}); code != 404 {
		t.Errorf("B starting from A's alert: %d %v, want 404", code, b)
	}
	if code, b := bapi.do("POST", "/api/iga/v1/agent-runtime/leaked-keys", map[string]any{
		"from": map[string]any{"kind": "key", "id": f1OldKey}, "reason": "x"}); code != 409 || remErrCode(b) != services.LeakedCodeOwnerUnresolved {
		t.Errorf("B starting from A's key: %d %v (A's evidence must not resolve it)", code, b)
	}
	if code, b := bapi.do("GET", "/api/iga/v1/agent-runtime/leaked-keys", nil); code != 200 || len(b["data"].([]any)) != 0 {
		t.Errorf("B lists A's workflows: %d %v", code, b)
	}
	var afterA, inB, lkB int64
	w.l.db.Raw(`SELECT count(*) FROM agent_containment WHERE workspace_id = ?`, g.ws).Scan(&afterA)
	w.l.db.Raw(`SELECT count(*) FROM agent_containment WHERE workspace_id = ?`, bw.g.ws).Scan(&inB)
	w.l.db.Raw(`SELECT count(*) FROM agent_leaked_key WHERE workspace_id = ?`, bw.g.ws).Scan(&lkB)
	if afterA != beforeA || inB != 0 || lkB != 0 {
		t.Fatalf("B's attempts changed something: A %d -> %d, B stops %d, B workflows %d", beforeA, afterA, inB, lkB)
	}
}
