package integration

// PR #114 review fixes, L3 (review §1.5; SPEC-authsec-iga-backend.md §5.4.1,
// §7.2): the fix runner never repeats an AWS write whose outcome is unknown.
// The AWS fake's writes go through remediatetest.Faults: a crash after the
// call returned (the process dies before recording it), a lost answer, a call
// that never reached AWS. A crashed run keeps its lease until it lapses; the
// sweep then reconciles the in_flight step by reading AWS -- applied: the run
// goes on with no second write; not applied: written once; unknown or a key
// nobody received: needs_attention with an ask, and nothing is written until a
// person applies the fix again. Workspace B never sees or applies A's fix.
//
// Needs IGA_TEST_DSN (skipped otherwise).

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsremediate"
	"github.com/authsec-ai/authsec/internal/awsremediate/remediatetest"
	"github.com/authsec-ai/authsec/services"
)

type l3RemAccess struct {
	a *remediatetest.Account
	f *remediatetest.Faults
}

func (x l3RemAccess) Open(_ context.Context, _, _, id uuid.UUID) (awsremediate.Account, error) {
	return x.f.Wrap(x.a.Session(awsremediate.SessionName(id.String()))), nil
}
func (x l3RemAccess) Reader(context.Context, uuid.UUID, uuid.UUID) (awsremediate.Reader, error) {
	return x.a, nil
}

// l3RemInstall installs the faulty account and a synchronous run that
// survives an injected crash the way a dead process would: its lease stays
// held until it lapses.
func l3RemInstall(t *testing.T, db *gorm.DB, w *remWorld, f *remediatetest.Faults, now *time.Time) *services.RemediationService {
	t.Helper()
	svc := services.NewRemediationService(db).WithClock(func() time.Time { return *now })
	t.Cleanup(services.SetRemediationAccess(l3RemAccess{a: w.fake, f: f}))
	t.Cleanup(services.SetRemediationKick(func(ws, id uuid.UUID) { l3Execute(t, db, svc, ws, id, now) }))
	return svc
}

// l3Execute runs Execute; an injected crash leaves the lease held for the
// lease's length, as a dead process leaves it.
func l3Execute(t *testing.T, db *gorm.DB, svc *services.RemediationService, ws, id uuid.UUID, now *time.Time) (crashed bool) {
	t.Helper()
	defer func() {
		if p := recover(); p != nil {
			if _, ok := p.(remediatetest.Crash); !ok {
				panic(p)
			}
			crashed = true
			arExec(t, db, `UPDATE agent_remediation SET lease_until = ? WHERE workspace_id = ? AND id = ?`, now.Add(10*time.Minute), ws, id)
		}
	}()
	_ = svc.Execute(context.Background(), ws, id) // an unknown outcome is an error; the sweep goes on
	return false
}

func l3Sweep(t *testing.T, db *gorm.DB, svc *services.RemediationService, ws uuid.UUID, now *time.Time) {
	t.Helper()
	defer func() {
		if p := recover(); p != nil {
			if _, ok := p.(remediatetest.Crash); !ok {
				panic(p)
			}
		}
	}()
	if err := svc.RemediationSweep(context.Background(), ws); err != nil {
		t.Fatalf("sweep: %v", err)
	}
}

type l3RemStep struct {
	Seq       int
	Op        string
	State     string
	Attempts  int
	Error     string
	Reconcile string
	After     string
}

func l3RemState(t *testing.T, db *gorm.DB, ws uuid.UUID, id string) (string, string, string, []l3RemStep) {
	t.Helper()
	var r struct {
		State, StateReason, Asks string
	}
	db.Raw(`SELECT state, state_reason, asks::text AS asks FROM agent_remediation WHERE workspace_id = ? AND id = ?`, ws, id).Scan(&r)
	var steps []l3RemStep
	db.Raw(`SELECT seq, op, state, attempts, error, reconcile::text AS reconcile, after::text AS after FROM agent_remediation_step
	    WHERE workspace_id = ? AND remediation_id = ? ORDER BY seq`, ws, id).Scan(&steps)
	return r.State, r.StateReason, r.Asks, steps
}

func l3NoApprover(t *testing.T, db *gorm.DB, w *remWorld) {
	t.Helper()
	arExec(t, db, `DELETE FROM role_permissions WHERE role_id = (SELECT role_id FROM workspace_memberships WHERE id = ?)`, w.approverM)
}

// Reviewer example (review §1.5, verbatim): "The check for rotate_secret only
// tests that rotation is enabled (internal/awsremediate/engine.go:260-267). A
// crash after RotateSecret therefore rotates the secret twice."
func TestL3FixCrashAfterRotateSecretRotatesOnce(t *testing.T) {
	db := igaDB(t)
	w := remSeed(t, db, "l3rs", true)
	l3NoApprover(t, db, w)
	now := time.Now().UTC()
	f := remediatetest.NewFaults()
	svc := l3RemInstall(t, db, w, f, &now)
	sec := w.fake.AddSecret("db-pass", nil, true)
	api := newRemAPI(t, db).as(w.ws, w.requester, w.requesterM)
	_, body := api.do("POST", "/remediations", map[string]any{"kind": "rotate_secret", "reason": "exposed",
		"target": map[string]any{"ref": sec.ARN}})
	id := remData(body)["id"].(string)

	f.Set(f.Crash, "RotateSecret", 1)
	if code, body := api.do("POST", "/remediations/"+id+"/apply", nil); code != 200 {
		t.Fatalf("apply: %d %v", code, body)
	}
	state, _, _, steps := l3RemState(t, db, w.ws, id)
	if state != "applying" || steps[0].State != "in_flight" || w.fake.Writes("secretsmanager:RotateSecret") != 1 {
		t.Fatalf("after the crash: %s %+v writes=%d", state, steps, w.fake.Writes("secretsmanager:RotateSecret"))
	}
	// The crashed run's lease is still held: the sweep does nothing.
	l3Sweep(t, db, svc, w.ws, &now)
	if w.fake.Writes("secretsmanager:RotateSecret") != 1 {
		t.Fatal("a run wrote while the crashed run's lease was held")
	}
	// The lease lapses (11 minutes later): the sweep reconciles, reading AWS;
	// the version our request created is there, so nothing rotates again.
	now = now.Add(11 * time.Minute)
	l3Sweep(t, db, svc, w.ws, &now)
	state, _, _, steps = l3RemState(t, db, w.ws, id)
	if state != "applied" || steps[0].State != "applied" || !strings.Contains(steps[0].Reconcile, `"result": "applied"`) && !strings.Contains(steps[0].Reconcile, `"result":"applied"`) {
		t.Fatalf("after the reconcile: %s %+v", state, steps)
	}
	if n := w.fake.Writes("secretsmanager:RotateSecret"); n != 1 {
		t.Fatalf("the secret was rotated %d times", n)
	}
	l3Sweep(t, db, svc, w.ws, &now)
	if n := w.fake.Writes("secretsmanager:RotateSecret"); n != 1 {
		t.Fatalf("a later sweep rotated again: %d", n)
	}

	// Workspace B neither sees nor applies A's fix.
	wB := remSeed(t, db, "l3rsb", true)
	apiB := newRemAPI(t, db).as(wB.ws, wB.requester, wB.requesterM)
	if code, _ := apiB.do("GET", "/remediations/"+id, nil); code != 404 {
		t.Fatalf("B read A's fix: %d", code)
	}
	if code, _ := apiB.do("POST", "/remediations/"+id+"/apply", nil); code != 404 {
		t.Fatalf("B applied A's fix: %d", code)
	}
}

// Reviewer example (review §1.5, verbatim): "For rotate-key, a crash ends in
// key_limit. That leaves a new live key nobody received, and the old key is
// never deactivated."
func TestL3FixRotateKeyCrashNeverEndsInKeyLimit(t *testing.T) {
	db := igaDB(t)
	w := remSeed(t, db, "l3rk", true)
	l3NoApprover(t, db, w)
	now := time.Now().UTC()
	w.fake.Now = func() time.Time { return now }
	f := remediatetest.NewFaults()
	svc := l3RemInstall(t, db, w, f, &now)
	user := strings.TrimPrefix(w.userARN, "arn:aws:iam::"+w.account+":user/")
	// F3 (DECISION F3-4): the role creates keys only for opted-in users.
	arExec(t, db, `UPDATE cloud_identity SET attrs = attrs || '{"tags":{"authsec:key-rotation":"true"}}'::jsonb WHERE id = ?`, w.userIdentity)
	u := w.fake.AddUser(user, map[string]string{"authsec:key-rotation": "true"}, awsremediate.AccessKey{ID: "AKIAOLDKEY0000000001", Active: true})
	sec := w.fake.AddSecret("bot-key", map[string]string{"authsec:key-handover": "true"}, false)
	api := newRemAPI(t, db).as(w.ws, w.requester, w.requesterM)
	create := func() string {
		_, body := api.do("POST", "/remediations", map[string]any{"kind": "rotate_iam_key", "reason": "key leaked",
			"target": map[string]any{"ref": w.userARN, "detail": map[string]any{"access_key_id": "AKIAOLDKEY0000000001",
				"handover_secret_arn": sec.ARN, "grace_hours": 2}}})
		r := remData(body)
		if r["mode"] != "write" {
			t.Fatalf("mode %v %v", r["mode"], r["mode_reason"])
		}
		return r["id"].(string)
	}
	id := create()

	// The process dies right after CreateAccessKey returned.
	f.Set(f.Crash, "CreateAccessKey", 1)
	api.do("POST", "/remediations/"+id+"/apply", nil)
	if len(u.Keys) != 2 {
		t.Fatalf("keys after the crash: %v", u.Keys)
	}
	now = now.Add(11 * time.Minute)
	l3Sweep(t, db, svc, w.ws, &now)
	state, reason, asks, steps := l3RemState(t, db, w.ws, id)
	if state != "needs_attention" || reason != "undelivered_key" || steps[0].State != "needs_attention" ||
		!strings.Contains(steps[0].Reconcile, "remove_undelivered_key") || !strings.Contains(asks, "undelivered_key") {
		t.Fatalf("after the reconcile: %s %s %s %+v", state, reason, asks, steps)
	}
	if strings.Contains(steps[0].Error, awsremediate.CodeKeyLimit) {
		t.Fatalf("ended in key_limit: %s", steps[0].Error)
	}
	if n := w.fake.Writes("iam:CreateAccessKey"); n != 1 {
		t.Fatalf("%d keys created", n)
	}
	// The read shows it; the sweep writes nothing more while it waits.
	_, body := api.do("GET", "/remediations/"+id, nil)
	if p, _ := remData(body)["progress"].(map[string]any); p["outcome"] != "needs_attention" {
		t.Fatalf("progress %v", p)
	}
	now = now.Add(time.Hour)
	l3Sweep(t, db, svc, w.ws, &now)
	if w.fake.Writes("iam:CreateAccessKey") != 1 || w.fake.Writes("iam:DeleteAccessKey") != 0 || len(u.Keys) != 2 || !u.Keys[0].Active {
		t.Fatalf("the sweep acted on a fix that needs attention: keys %v", u.Keys)
	}
	var newKey string
	for _, k := range u.Keys {
		if k.ID != "AKIAOLDKEY0000000001" {
			newKey = k.ID
		}
	}
	// A person applies it again (break-glass here: nobody else approves):
	// the undelivered key is removed, never a third key; the old key stays.
	if code, body := api.do("POST", "/remediations/"+id+"/apply", nil); code != 200 {
		t.Fatalf("approve the removal: %d %v", code, body)
	}
	state, _, _, steps = l3RemState(t, db, w.ws, id)
	if state != "failed" || !strings.Contains(steps[0].After, `"undelivered_key_deleted": true`) && !strings.Contains(steps[0].After, `"undelivered_key_deleted":true`) {
		t.Fatalf("after the removal: %s %+v", state, steps)
	}
	if len(u.Keys) != 1 || u.Keys[0].ID != "AKIAOLDKEY0000000001" || !u.Keys[0].Active {
		t.Fatalf("keys after the removal: %v (removed %s)", u.Keys, newKey)
	}
	if w.fake.Writes("iam:CreateAccessKey") != 1 || w.fake.Writes("iam:DeleteAccessKey") != 1 {
		t.Fatalf("writes: create %d delete %d", w.fake.Writes("iam:CreateAccessKey"), w.fake.Writes("iam:DeleteAccessKey"))
	}
	// Applied afresh: rotated and delivered. The old key's deactivation is
	// held (SecOps F1: never by time); the explicit action deactivates it.
	if code, body := api.do("POST", "/remediations/"+id+"/apply", nil); code != 200 {
		t.Fatalf("apply again: %d %v", code, body)
	}
	state, _, _, steps = l3RemState(t, db, w.ws, id)
	if state != "applied" || steps[0].State != "applied" || steps[1].State != services.RemStepHeld {
		t.Fatalf("fresh rotation: %s %+v", state, steps)
	}
	now = now.Add(3 * time.Hour)
	l3Sweep(t, db, svc, w.ws, &now)
	for _, k := range u.Keys {
		if k.ID == "AKIAOLDKEY0000000001" && !k.Active {
			t.Fatal("the old key was deactivated by time")
		}
	}
	if err := svc.RunHeldStep(context.Background(), w.ws, uuid.MustParse(id), 2, w.requester, "switched"); err != nil {
		t.Fatalf("explicit deactivation: %v", err)
	}
	for _, k := range u.Keys {
		if k.ID == "AKIAOLDKEY0000000001" && k.Active {
			t.Fatal("the old key was never deactivated")
		}
	}
	if n := w.fake.Writes("iam:CreateAccessKey"); n != 2 {
		t.Fatalf("keys created over both intents: %d", n)
	}
}

// A crash after the handover landed: the reconcile finds the key delivered,
// the rotation goes on and the old key is deactivated on the explicit action
// (SecOps F1, never by time) -- one key created.
func TestL3FixRotateKeyCrashAfterHandoverGoesOn(t *testing.T) {
	db := igaDB(t)
	w := remSeed(t, db, "l3rh", true)
	l3NoApprover(t, db, w)
	now := time.Now().UTC()
	w.fake.Now = func() time.Time { return now }
	f := remediatetest.NewFaults()
	svc := l3RemInstall(t, db, w, f, &now)
	user := strings.TrimPrefix(w.userARN, "arn:aws:iam::"+w.account+":user/")
	// F3 (DECISION F3-4): the role creates keys only for opted-in users.
	arExec(t, db, `UPDATE cloud_identity SET attrs = attrs || '{"tags":{"authsec:key-rotation":"true"}}'::jsonb WHERE id = ?`, w.userIdentity)
	u := w.fake.AddUser(user, map[string]string{"authsec:key-rotation": "true"}, awsremediate.AccessKey{ID: "AKIAOLDKEY0000000001", Active: true})
	sec := w.fake.AddSecret("bot-key", map[string]string{"authsec:key-handover": "true"}, false)
	api := newRemAPI(t, db).as(w.ws, w.requester, w.requesterM)
	_, body := api.do("POST", "/remediations", map[string]any{"kind": "rotate_iam_key", "reason": "key leaked",
		"target": map[string]any{"ref": w.userARN, "detail": map[string]any{"access_key_id": "AKIAOLDKEY0000000001",
			"handover_secret_arn": sec.ARN, "grace_hours": 2}}})
	id := remData(body)["id"].(string)
	f.Set(f.Crash, "PutSecretValue", 1)
	api.do("POST", "/remediations/"+id+"/apply", nil)
	now = now.Add(11 * time.Minute)
	l3Sweep(t, db, svc, w.ws, &now)
	state, _, _, steps := l3RemState(t, db, w.ws, id)
	if state != "applied" || steps[0].State != "applied" || steps[1].State != services.RemStepHeld {
		t.Fatalf("after the reconcile: %s %+v", state, steps)
	}
	now = now.Add(3 * time.Hour)
	l3Sweep(t, db, svc, w.ws, &now)
	if !u.Keys[0].Active {
		t.Fatalf("the old key was deactivated by time: %v", u.Keys)
	}
	// SecOps F1: the old key's deactivation is an explicit action.
	if err := svc.RunHeldStep(context.Background(), w.ws, uuid.MustParse(id), 2, w.requester, "switched"); err != nil {
		t.Fatalf("explicit deactivation: %v", err)
	}
	if u.Keys[0].Active || w.fake.Writes("iam:CreateAccessKey") != 1 {
		t.Fatalf("keys %v created %d", u.Keys, w.fake.Writes("iam:CreateAccessKey"))
	}
}

// A lost answer reconciles to applied (no second write); a call that never
// reached AWS reconciles to not_applied and is written once; a target changed
// outside AuthSec meanwhile is needs_attention, and applying again (a person;
// a second person when one exists) reconciles without writing.
func TestL3FixLostDroppedAndUnknown(t *testing.T) {
	db := igaDB(t)
	for _, fault := range []string{"lose", "drop"} {
		w := remSeed(t, db, "l3ld"+fault, true)
		l3NoApprover(t, db, w)
		now := time.Now().UTC()
		f := remediatetest.NewFaults()
		svc := l3RemInstall(t, db, w, f, &now)
		api := newRemAPI(t, db).as(w.ws, w.requester, w.requesterM)
		name := strings.TrimPrefix(w.roleARN, "arn:aws:iam::"+w.account+":role/")
		pol := w.fake.PolicyARN("/", "S3Wide")
		w.fake.AddPolicy(pol, remS3Doc, nil)
		r := w.fake.AddRole(name, nil)
		r.Attached = []string{pol}
		_, body := api.do("POST", "/remediations", map[string]any{"kind": "remove_grant", "reason": "x",
			"target": map[string]any{"ref": w.roleARN, "detail": map[string]any{"policy_arn": pol}}})
		id := remData(body)["id"].(string)
		if fault == "lose" {
			f.Set(f.Lose, "DetachPolicy", 1)
		} else {
			f.Set(f.Drop, "DetachPolicy", 1)
		}
		api.do("POST", "/remediations/"+id+"/apply", nil)
		state, _, _, steps := l3RemState(t, db, w.ws, id)
		if state != "applying" || steps[0].State != "in_flight" {
			t.Fatalf("%s: after the call: %s %+v", fault, state, steps)
		}
		l3Sweep(t, db, svc, w.ws, &now)
		state, _, _, steps = l3RemState(t, db, w.ws, id)
		if state != "applied" || steps[0].State != "applied" || len(r.Attached) != 0 {
			t.Fatalf("%s: after the sweep: %s %+v attached %v", fault, state, steps, r.Attached)
		}
		want := `"result": "applied"`
		if fault == "drop" {
			want = `"result": "not_applied"`
		}
		if !strings.Contains(strings.ReplaceAll(steps[0].Reconcile, `":"`, `": "`), want) {
			t.Fatalf("%s: reconcile %s", fault, steps[0].Reconcile)
		}
		if n := w.fake.Writes("iam:DetachRolePolicy"); n != 1 {
			t.Fatalf("%s: %d detaches", fault, n)
		}
	}

	// Unknown: the call never got an answer and the secret was rotated by
	// someone else meanwhile.
	w := remSeed(t, db, "l3unk", true)
	now := time.Now().UTC()
	f := remediatetest.NewFaults()
	svc := l3RemInstall(t, db, w, f, &now)
	sec := w.fake.AddSecret("db-pass", nil, true)
	api := newRemAPI(t, db).as(w.ws, w.requester, w.requesterM)
	_, body := api.do("POST", "/remediations", map[string]any{"kind": "rotate_secret", "reason": "exposed", "target": map[string]any{"ref": sec.ARN}})
	id := remData(body)["id"].(string)
	// A second person exists: apply waits for them; approve it directly.
	code, body := api.do("POST", "/remediations/"+id+"/apply", nil)
	if code != 202 && code != 200 {
		t.Fatalf("apply: %d %v", code, body)
	}
	l3NoApprover(t, db, w)
	arExec(t, db, `UPDATE pending_change SET state = 'rejected' WHERE workspace_id = ? AND target_ref = ?`, w.ws, "agent_remediation:"+id)
	arExec(t, db, `UPDATE agent_remediation SET state = 'draft', pending_change_id = NULL WHERE workspace_id = ? AND id = ?`, w.ws, id)
	f.Set(f.Drop, "RotateSecret", 1)
	api.do("POST", "/remediations/"+id+"/apply", nil)
	if _, err := w.fake.Session("schedule").RotateSecret(context.Background(), sec.ARN, ""); err != nil {
		t.Fatal(err)
	}
	l3Sweep(t, db, svc, w.ws, &now)
	state, reason, asks, steps := l3RemState(t, db, w.ws, id)
	if state != "needs_attention" || reason != "outcome_unknown" || steps[0].State != "needs_attention" || !strings.Contains(asks, "outcome_unknown") {
		t.Fatalf("unknown: %s %s %s %+v", state, reason, asks, steps)
	}
	before := w.fake.Writes("secretsmanager:RotateSecret") // the schedule's one
	for i := 0; i < 2; i++ {
		now = now.Add(time.Hour)
		l3Sweep(t, db, svc, w.ws, &now)
	}
	if n := w.fake.Writes("secretsmanager:RotateSecret"); n != before {
		t.Fatalf("the sweep wrote a fix that needs attention: %d -> %d", before, n)
	}
	var events int
	db.Raw(`SELECT count(*) FROM iga_gov_event WHERE workspace_id = ? AND event = 'remediation.needs_attention'`, w.ws).Scan(&events)
	if events != 1 {
		t.Fatalf("needs_attention events: %d", events)
	}
	// A person applies it again: the reconcile still reads unknown, so it
	// stays needs_attention and nothing is written.
	if code, body := api.do("POST", "/remediations/"+id+"/apply", nil); code != 200 {
		t.Fatalf("apply again: %d %v", code, body)
	}
	state, _, _, _ = l3RemState(t, db, w.ws, id)
	if state != "needs_attention" || w.fake.Writes("secretsmanager:RotateSecret") != before {
		t.Fatalf("after applying again: %s writes %d", state, w.fake.Writes("secretsmanager:RotateSecret"))
	}
	// Cancel is refused: the change may have been written.
	if code, _ := api.do("POST", "/remediations/"+id+"/cancel", map[string]any{"reason": "x"}); code != 409 {
		t.Fatalf("cancel a fix that needs attention: %d", code)
	}
}
