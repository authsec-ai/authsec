package integration

// SecOps review fix F3 (docs/remediation-role.md): the remediation role only
// removes access. Against a real database and the fake account (whose
// writes are simulated against the template's own policy): a change that
// writes a policy document is prepared on a least-privilege stack, a
// removal is written; a write planned before the rule is refused at apply
// and by the engine; another workspace sees none of it.
//
// Needs IGA_TEST_DSN (skipped otherwise).

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/services"
)

const f3OnlyDoc = `{"Version":"2012-10-17","Statement":[{"Sid":"Wipe","Effect":"Allow","Action":"s3:DeleteBucket","Resource":"*"}]}`

func TestF3RemediationRoleOnlyRemoves(t *testing.T) {
	db := igaDB(t)
	w := remSeed(t, db, "f3lp", true)
	b := remSeed(t, db, "f3lpb", true)
	arExec(t, db, `UPDATE cloud_remediation_binding SET template_version = ? WHERE workspace_id = ?`, awsdiscovery.LeastPrivilegeTemplateVersion, w.ws)
	// No second approver: an apply runs at once (break-glass).
	arExec(t, db, `DELETE FROM role_permissions WHERE role_id = (SELECT role_id FROM workspace_memberships WHERE id = ?)`, w.approverM)
	remInstall(t, db, w.fake, nil)
	role := w.fake.AddRole(strings.TrimPrefix(w.roleARN, "arn:aws:iam::"+w.account+":role/"), nil)
	role.Inline["inline-s3"] = remS3Doc
	role.Inline["only"] = f3OnlyDoc
	pol := w.fake.PolicyARN("/", "S3Wide")
	w.fake.AddPolicy(pol, remS3Doc, nil)
	role.Attached = []string{pol}
	api := newRemAPI(t, db).as(w.ws, w.requester, w.requesterM)
	create := func(ref string, detail map[string]any) map[string]any {
		t.Helper()
		code, body := api.as(w.ws, w.requester, w.requesterM).do("POST", "/remediations", map[string]any{"kind": "remove_grant", "reason": "f3",
			"target": map[string]any{"provider": "aws", "ref": ref, "detail": detail}})
		if code != 200 {
			t.Fatalf("create %s %v: %d %v", ref, detail, code, body)
		}
		return remData(body)
	}

	// Removing one statement of several needs PutRolePolicy: prepared.
	inl := create(w.roleARN, map[string]any{"inline_policy": "inline-s3", "statement_sid": "Wipe"})
	if inl["mode"] != "prepared" || inl["mode_reason"] != services.RemReasonGrantingWrite {
		t.Fatalf("inline rewrite: %v %v", inl["mode"], inl["mode_reason"])
	}
	if code, body := api.do("POST", "/remediations/"+inl["id"].(string)+"/apply", nil); code != 409 || remErrCode(body) != services.RemCodePrepared {
		t.Fatalf("apply an inline rewrite: %d %v", code, body)
	}
	api.do("POST", "/remediations/"+inl["id"].(string)+"/cancel", nil) // one open remediation per kind and target
	// Rewriting a customer-managed policy needs CreatePolicyVersion: prepared.
	mp := create(pol, map[string]any{"statement_sid": "Wipe"})
	if mp["mode"] != "prepared" || mp["mode_reason"] != services.RemReasonGrantingWrite {
		t.Fatalf("managed rewrite: %v %v", mp["mode"], mp["mode_reason"])
	}
	api.do("POST", "/remediations/"+mp["id"].(string)+"/cancel", nil)
	if w.fake.Count("iam:PutRolePolicy") != 0 || w.fake.Count("iam:CreatePolicyVersion") != 0 {
		t.Fatalf("a document was written: %v", w.fake.Calls)
	}

	// Removals are written: delete an inline policy whose only statement is
	// the grant, and detach a managed policy.
	only := create(w.roleARN, map[string]any{"inline_policy": "only", "statement_sid": "Wipe"})
	if only["mode"] != "write" {
		t.Fatalf("inline delete: %v %v", only["mode"], only["mode_reason"])
	}
	if code, body := api.do("POST", "/remediations/"+only["id"].(string)+"/apply", nil); code != 200 {
		t.Fatalf("apply delete: %d %v", code, body)
	}
	if _, there := role.Inline["only"]; there || w.fake.Count("iam:DeleteRolePolicy") != 1 {
		t.Fatalf("inline policy not deleted: %v", w.fake.Calls)
	}
	det := create(w.roleARN, map[string]any{"policy_arn": pol})
	if det["mode"] != "write" {
		t.Fatalf("detach: %v %v", det["mode"], det["mode_reason"])
	}
	if code, body := api.do("POST", "/remediations/"+det["id"].(string)+"/apply", nil); code != 200 || len(role.Attached) != 0 {
		t.Fatalf("apply detach: %d %v attached=%v", code, body, role.Attached)
	}

	// Another workspace sees none of it.
	for _, id := range []string{inl["id"].(string), only["id"].(string)} {
		if code, _ := api.as(b.ws, b.requester, b.requesterM).do("GET", "/remediations/"+id, nil); code != 404 {
			t.Fatalf("B reads A's remediation: %d", code)
		}
		if code, _ := api.as(b.ws, b.requester, b.requesterM).do("POST", "/remediations/"+id+"/apply", nil); code != 404 {
			t.Fatalf("B applies A's remediation: %d", code)
		}
	}

	// DECISION F3-5: a write planned before the rule (simulated: the
	// prepared inline rewrite as the old code stored it) is refused at
	// apply, and the engine refuses its step even if it runs.
	id := inl["id"].(string)
	arExec(t, db, `UPDATE agent_remediation SET mode = 'write', state = 'draft', mode_reason = '', cancelled_at = NULL WHERE workspace_id = ? AND id = ?`, w.ws, id)
	if code, body := api.as(w.ws, w.requester, w.requesterM).do("POST", "/remediations/"+id+"/apply", nil); code != 409 || remErrCode(body) != services.RemCodeReplan {
		t.Fatalf("apply a pre-F3 write: %d %v", code, body)
	}
	arExec(t, db, `UPDATE agent_remediation SET state = 'applying' WHERE workspace_id = ? AND id = ?`, w.ws, id)
	if err := services.NewRemediationService(db).Execute(context.Background(), w.ws, uuid.MustParse(id)); err != nil {
		t.Fatalf("execute: %v", err)
	}
	_, body := api.do("GET", "/remediations/"+id, nil)
	if got := remData(body); got["state"] != "failed" || !strings.Contains(got["error"].(string), "prepared_only") {
		t.Fatalf("pre-F3 write executed: %v %v", got["state"], got["error"])
	}
	if w.fake.Count("iam:PutRolePolicy") != 0 || !strings.Contains(role.Inline["inline-s3"], "DeleteBucket") {
		t.Fatalf("the engine wrote an inline policy: %v", w.fake.Calls)
	}
}
