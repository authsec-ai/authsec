package integration

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/services"
)

// PR #114 review §2 (N3-5, N3-4): an old key is old by its own create date,
// without the identity sweep's overdue_key finding; a bucket whose Block
// Public Access read was refused is "could not read", never public.
func TestN3OldKeyWithoutTheSweepAndUnreadBucket(t *testing.T) {
	db := igaDB(t)
	w := remSeed(t, db, "n3-oldkey", false)
	expCleanup(t, db, w.ws)
	other := remSeed(t, db, "n3-oldkey-b", false)
	expCleanup(t, db, other.ws)
	pid := uuid.New()
	arExec(t, db, `INSERT INTO cloud_policy (id, workspace_id, connector_id, policy_kind, native_id, name, document, last_seen_generation)
		VALUES (?, ?, ?, 'managed', ?, 'Payments', ?::jsonb, 1)`, pid, w.ws, w.conn, "arn:aws:iam::"+w.account+":policy/Payments",
		`{"Statement":[{"Effect":"Allow","Action":"dynamodb:*","Resource":"*"}]}`)
	arExec(t, db, `INSERT INTO cloud_policy_attachment (workspace_id, connector_id, policy_row_id, principal_identity_id, attachment_kind, last_seen_generation)
		VALUES (?, ?, ?, ?, 'attached', 1)`, w.ws, w.conn, pid, w.userIdentity)
	arExec(t, db, `INSERT INTO cloud_resource (id, workspace_id, connector_id, kind, native_id, name, crown_jewel)
		VALUES (?, ?, ?, 'dynamodb_table', ?, 'payments', true)`, uuid.New(), w.ws, w.conn, "arn:aws:dynamodb:us-east-1:"+w.account+":table/payments")
	// Created 200 days ago, used yesterday, and no overdue_key finding: old
	// by its own create date.
	created := time.Now().UTC().Add(-200 * 24 * time.Hour)
	arExec(t, db, `INSERT INTO cloud_secret (workspace_id, connector_id, identity_id, kind, native_id, created_at, last_used_at, status)
		VALUES (?, ?, ?, 'access_key', 'AKIAN3OLDBUTUSED0001', ?, now() - interval '1 day', 'active')`, w.ws, w.conn, w.userIdentity, created)
	var findings int
	db.Raw(`SELECT count(*) FROM agent_hygiene_finding WHERE workspace_id = ? AND kind = 'overdue_key'`, w.ws).Scan(&findings)
	if findings != 0 {
		t.Fatalf("the test needs no sweep finding: %d", findings)
	}
	// A bucket stored before N3 as public on a refused account-level read
	// (every flag "off"), and one stored after N3 with the read error.
	for _, b := range []struct{ name, account string }{
		{"n3-legacy-refused", `{"known":false}`},
		{"n3-refused", `{"known":false,"read_error":"s3:GetAccountPublicAccessBlock AccessDenied"}`},
	} {
		arExec(t, db, `INSERT INTO cloud_s3_public_access (workspace_id, connector_id, account_id, region, bucket_name, bucket_arn,
		        account_block, bucket_block, policy_public, acl_public_read, acl_public_write, public_policy_actions, effective_public,
		        public_via, access, read_errors)
		    VALUES (?, ?, ?, 'us-east-1', ?, ?, ?::jsonb, '{"known":true}'::jsonb, true, false, false, '["s3:GetObject"]'::jsonb, ?,
		        '["policy"]'::jsonb, 'read', '[]'::jsonb)`, w.ws, w.conn, w.account, b.name, "arn:aws:s3:::"+b.name, b.account,
			b.name == "n3-legacy-refused")
	}

	res, err := services.RefreshExposures(context.Background(), db, w.ws, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if res.ByKind[services.ExposureOldAccessKey] != 1 || res.ByKind[services.ExposurePublicS3] != 0 {
		t.Fatalf("refresh %+v", res)
	}
	notes := strings.Join(res.Notes, "\n")
	if !strings.Contains(notes, "could not read whether 2 bucket(s) are public") ||
		!strings.Contains(notes, "s3:GetAccountPublicAccessBlock AccessDenied") {
		t.Fatalf("notes must say could not read, with the reason: %v", res.Notes)
	}
	api := newExpAPI(t, db)
	byKind := expByKind(expList(t, api.as(w.ws, w.bystander, w.bystanderM), ""))
	key := byKind[services.ExposureOldAccessKey]
	why, _ := key["why"].(string)
	ev, _ := key["evidence"].(map[string]any)
	if key["resource_ref"] != "AKIAN3OLDBUTUSED0001" || !strings.Contains(why, "not rotated for 200 days") ||
		ev["age_source"] != "key_created_at" || ev["overdue_key_finding_id"] != nil {
		t.Fatalf("old key without the sweep: %v", key)
	}
	if _, ok := byKind[services.ExposurePublicS3]; ok {
		t.Fatalf("a bucket whose Block Public Access could not be read was reported public: %v", byKind[services.ExposurePublicS3])
	}
	// Another workspace sees none of it.
	if l := expList(t, api.as(other.ws, other.bystander, other.bystanderM), ""); len(l) != 0 {
		t.Fatalf("workspace B sees %d exposures", len(l))
	}
}
