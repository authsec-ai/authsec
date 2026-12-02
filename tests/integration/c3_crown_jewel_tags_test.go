package integration

// Crown jewels from AWS tags (C3, SPEC-authsec-iga-backend.md §6.3; migration
// 260), through the real scan worker with a fake Tagging API:
//
//   - a resource carrying the workspace's tag (default authsec:crown-jewel=
//     true) becomes crown_jewel, sensitivity high, source aws_tag -- an
//     existing grant target, and a resource no statement names (created);
//   - a person's classification wins over the tag, before and after;
//   - a tag removed is followed only after a complete read: a failed region
//     clears nothing and keeps the row through reconciliation;
//   - the tag is configurable per workspace; a change waits for a second
//     person (tier 3) and the next scan follows it;
//   - workspace B never sees or changes A's tag, rows or pending change.
//
// Needs IGA_TEST_DSN (skipped otherwise).

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/models"
	"github.com/authsec-ai/authsec/services"
)

type c3Res struct {
	ID                 uuid.UUID
	CrownJewel         bool
	Sensitivity        string
	SensitivitySource  string
	LastSeenGeneration int
}

func c3Resource(t *testing.T, db *gorm.DB, ws uuid.UUID, native string) *c3Res {
	t.Helper()
	var rows []c3Res
	if err := db.Raw(`SELECT id, crown_jewel, sensitivity, sensitivity_source, last_seen_generation
	        FROM cloud_resource WHERE workspace_id = ? AND native_id = ?`, ws, native).Scan(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		return nil
	}
	return &rows[0]
}

func TestC3CrownJewelsFromAWSTags(t *testing.T) {
	l, a, f := c3AgentLab(t, "c3-tags-a")
	db := l.db
	ledger := "arn:aws:dynamodb:us-east-1:" + accountA + ":table/c3-ledger"
	vault := "arn:aws:secretsmanager:us-east-1:" + accountA + ":secret:c3-vault-AbCdEf"
	a.tagging = newFakeTagging()
	a.tagging.tag("us-east-1", services.DefaultCrownJewelTagKey, services.DefaultCrownJewelTagValue, c3PayrollBucket, ledger)

	run := s3bScanAndProject(l, a, f)
	cov := s3bSurface(t, s3bRunCoverage(t, l, run.ID), models.SurfaceResourceTags)
	if cov.State != models.CloudCoverageReached || cov.Count != 2 {
		t.Fatalf("resource_tags coverage: %+v", cov)
	}
	bucket, table := c3Resource(t, db, l.ws, c3PayrollBucket), c3Resource(t, db, l.ws, ledger)
	if bucket == nil || !bucket.CrownJewel || bucket.SensitivitySource != models.SensitivityFromAWSTag || bucket.Sensitivity != "high" {
		t.Fatalf("tagged grant target: %+v", bucket)
	}
	if table == nil || !table.CrownJewel || table.SensitivitySource != models.SensitivityFromAWSTag {
		t.Fatalf("tagged resource no statement names (created by the tag pass): %+v", table)
	}
	// The tag reaches the posture metric through the agent's grant.
	svc := histSvc(db, &histClock{t: time.Now().UTC()})
	if m := c3CrownJewelReach(t, l.ws, svc); m.Value == nil || *m.Value != 1 {
		t.Fatalf("crown_jewel_reach from a tag: %+v", m)
	}

	// A person classifies the table: their classification wins from now on.
	name, nameApprover := "Tara c3", "Uma c3"
	user, membership := classMember(t, db, l.ws, &name, "tara-c3@test.local", "active")
	approver, approverM := classMember(t, db, l.ws, &nameApprover, "uma-c3@test.local", "active")
	arExec(t, db, `INSERT INTO role_permissions (role_id, permission_id)
		SELECT m.role_id, p.id FROM workspace_memberships m, permissions p
		 WHERE m.id = ? AND p.resource = 'governance' AND p.action = 'approve' AND p.workspace_id IS NULL
		ON CONFLICT DO NOTHING`, approverM)
	api := newAIAPI(t, db).as(l.ws, user, membership)
	if code, body := api.do("PUT", "/resources/"+table.ID.String()+"/classification",
		map[string]any{"data_category": "finance", "reason": "general ledger"}); code != 200 {
		t.Fatalf("classify the table: %d %v", code, body)
	}

	// Both tags removed; a complete read follows the bucket's, never the person's.
	a.tagging.tag("us-east-1", services.DefaultCrownJewelTagKey, services.DefaultCrownJewelTagValue)
	s3bScanAndProject(l, a, f)
	bucket, table = c3Resource(t, db, l.ws, c3PayrollBucket), c3Resource(t, db, l.ws, ledger)
	if bucket == nil || bucket.CrownJewel || bucket.SensitivitySource != models.SensitivityFromHeuristic {
		t.Fatalf("an untagged bucket after a complete read: %+v", bucket)
	}
	if table == nil || !table.CrownJewel || table.SensitivitySource != models.SensitivityFromCustomer {
		t.Fatalf("the person's classification must win over a removed tag: %+v", table)
	}

	// A partial read clears nothing: the vault is tagged and marked, then the
	// region fails and the tag is gone -- the row stays crown jewel and stays.
	a.tagging.tag("us-east-1", services.DefaultCrownJewelTagKey, services.DefaultCrownJewelTagValue, vault)
	s3bScanAndProject(l, a, f)
	if v := c3Resource(t, db, l.ws, vault); v == nil || !v.CrownJewel {
		t.Fatalf("tagged vault: %+v", v)
	}
	a.tagging.tag("us-east-1", services.DefaultCrownJewelTagKey, services.DefaultCrownJewelTagValue)
	a.tagging.fail["us-east-1"] = errors.New("AccessDeniedException: not authorized to perform tag:GetResources")
	run = s3bScanAndProject(l, a, f)
	if cov := s3bSurface(t, s3bRunCoverage(t, l, run.ID), models.SurfaceResourceTags); cov.State == models.CloudCoverageReached {
		t.Fatalf("a failed tag read reported reached: %+v", cov)
	}
	if v := c3Resource(t, db, l.ws, vault); v == nil || !v.CrownJewel || v.SensitivitySource != models.SensitivityFromAWSTag {
		t.Fatalf("a partial read must not clear (or drop) a tag classification: %+v", v)
	}
	delete(a.tagging.fail, "us-east-1")

	// The tag is per workspace and its change is tier 3.
	wsB := newWorkspace(t, db, "c3-tags-b")
	nameB := "Vik c3"
	userB, memB := classMember(t, db, wsB, &nameB, "vik-c3@test.local", "active")
	apiB := newAIAPI(t, db).as(wsB, userB, memB)
	code, body := api.do("PUT", "/classification/crown-jewel-tag", map[string]any{"key": "data-tier", "value": "crown", "reason": "our own scheme"})
	pc, _ := aiData(body)["pending_change"].(map[string]any)
	if code != 200 || pc == nil || pc["state"] != "pending" {
		t.Fatalf("a tag change must wait for a second person: %d %v", code, body)
	}
	if code, body := api.do("GET", "/classification/crown-jewel-tag", nil); code != 200 || aiData(body)["key"] != services.DefaultCrownJewelTagKey {
		t.Fatalf("the tag in force before approval: %d %v", code, body)
	}
	if code, _ := apiB.do("POST", "/agent-changes/"+pc["id"].(string)+"/approve", nil); code != 404 {
		t.Fatalf("B deciding A's pending change: %d, want 404", code)
	}
	if code, _ := api.do("POST", "/agent-changes/"+pc["id"].(string)+"/approve", nil); code != 403 {
		t.Fatalf("the requester approving their own change: %d, want 403", code)
	}
	approverAPI := newAIAPI(t, db).as(l.ws, approver, approverM)
	if code, body := approverAPI.do("POST", "/agent-changes/"+pc["id"].(string)+"/approve", nil); code != 200 {
		t.Fatalf("approve the tag change: %d %v", code, body)
	}
	if code, body := api.do("GET", "/classification/crown-jewel-tag", nil); code != 200 ||
		aiData(body)["key"] != "data-tier" || aiData(body)["value"] != "crown" || aiData(body)["default"] != false {
		t.Fatalf("the tag in force after approval: %d %v", code, body)
	}
	if code, body := apiB.do("GET", "/classification/crown-jewel-tag", nil); code != 200 || aiData(body)["default"] != true {
		t.Fatalf("B's tag must stay the default: %d %v", code, body)
	}

	// The next scan reads the new tag: the vault (old tag only) is cleared,
	// the ledger's person classification untouched, the new tag's bucket marked.
	a.tagging.tag("us-east-1", "data-tier", "crown", c3PayrollBucket)
	s3bScanAndProject(l, a, f)
	if v := c3Resource(t, db, l.ws, vault); v != nil && v.CrownJewel {
		t.Fatalf("the vault carries only the old tag: %+v", v)
	}
	if b := c3Resource(t, db, l.ws, c3PayrollBucket); b == nil || !b.CrownJewel || b.SensitivitySource != models.SensitivityFromAWSTag {
		t.Fatalf("the bucket carries the new tag: %+v", b)
	}
	if tb := c3Resource(t, db, l.ws, ledger); tb == nil || tb.SensitivitySource != models.SensitivityFromCustomer {
		t.Fatalf("the person's classification: %+v", tb)
	}
	// B has none of A's rows.
	if r := c3Resource(t, db, wsB, c3PayrollBucket); r != nil {
		t.Fatalf("B sees A's resource: %+v", r)
	}
	// An invalid tag is refused before anything waits.
	if code, _ := api.do("PUT", "/classification/crown-jewel-tag", map[string]any{"key": "aws:reserved", "value": "x", "reason": "r"}); code != 400 {
		t.Fatalf("a reserved key: %d, want 400", code)
	}
}
