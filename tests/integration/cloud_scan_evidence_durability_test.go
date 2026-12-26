package integration

import (
	"testing"
	"time"

	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
	"github.com/authsec-ai/authsec/services"
	"github.com/google/uuid"
)

// D3 -- evidence must outlive the inventory row it was about.
//
// Reconciliation hard-deletes a stale cloud_permission by generation. Before
// this fix, cloud_observation's subject FK was ON DELETE CASCADE, so that
// delete took the observation down with it -- the evidence for why AuthSec
// ever believed the grant existed vanished at the exact moment a reviewer
// would want to ask about it.
func TestObservationSurvivesItsSubjectBeingReconciledAway(t *testing.T) {
	db := igaDB(t)
	ws := newWorkspace(t, db, "ws-evidence-outlives-subject")
	conn := connectorFor(t, db, ws)
	runs := scanRuns(t, db)

	if _, err := runs.Enqueue(ws, conn, "manual"); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	run, err := runs.Claim("worker-a", time.Minute, time.Now())
	if err != nil || run == nil {
		t.Fatalf("claim: %v %v", run, err)
	}

	identityID := uuid.New()
	if err := db.Exec(`
		INSERT INTO cloud_identity (id, workspace_id, connector_id, kind, native_id, name, last_seen_generation)
		VALUES (?, ?, ?, 'iam_role', ?, 'SharedToolRole', ?)`,
		identityID, ws, conn, "arn:aws:iam::491056652413:role/SharedToolRole-"+identityID.String()[:8], run.Generation,
	).Error; err != nil {
		t.Fatalf("seed identity: %v", err)
	}

	permissionID := uuid.New()
	permARN := "arn:aws:iam::491056652413:policy/P02-" + permissionID.String()[:8]
	if err := db.Exec(`
		INSERT INTO cloud_permission
			(id, workspace_id, connector_id, identity_id, effect, actions, scope_kind, native_id, last_seen_generation)
		VALUES (?, ?, ?, ?, 'allow', ARRAY['sts:AssumeRole'], 'account_wide', ?, ?)`,
		permissionID, ws, conn, identityID, permARN, run.Generation,
	).Error; err != nil {
		t.Fatalf("seed permission: %v", err)
	}

	w := services.NewObservationWriter(db, ws, conn, run.ID, run.Generation)
	if err := w.Record(services.PermissionSubject(permissionID), "iam:GetRolePolicy",
		models.SurfaceIAMPolicies, models.CloudCoverageReached, time.Now(), permARN,
		map[string]any{"effect": "allow", "action": "sts:AssumeRole"}); err != nil {
		t.Fatalf("record evidence: %v", err)
	}

	var obsIDStr string
	if err := db.Raw(`SELECT id FROM cloud_observation WHERE permission_id = ?`, permissionID).
		Row().Scan(&obsIDStr); err != nil {
		t.Fatalf("evidence was not written: %v", err)
	}
	obsID, err := uuid.Parse(obsIDStr)
	if err != nil {
		t.Fatalf("observation id %q did not parse: %v", obsIDStr, err)
	}

	// Reconciliation deletes the permission as stale (a generation this
	// connector no longer sees) -- exactly what
	// cloud_permission_repository.ReconcileGeneration does for real.
	grants := repositories.NewCloudPermissionRepository(db)
	edgesRemoved, permsRemoved, _, err := grants.ReconcileGeneration(ws, conn, run.Generation+1)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if permsRemoved != 1 {
		t.Fatalf("reconciliation removed %d permissions, want 1 (test setup problem, not the fix)", permsRemoved)
	}
	_ = edgesRemoved

	// The evidence row must still exist -- CASCADE would have deleted it along
	// with the permission.
	var (
		stillPermissionID *string
		nativeID          string
	)
	err = db.Raw(`SELECT permission_id, subject_native_id FROM cloud_observation WHERE id = ?`, obsID).
		Row().Scan(&stillPermissionID, &nativeID)
	if err != nil {
		t.Fatalf("evidence disappeared when its subject was reconciled away: %v", err)
	}
	if stillPermissionID != nil {
		t.Fatalf("permission_id = %v, want nil (SET NULL should have fired since the row is gone)",
			*stillPermissionID)
	}
	if nativeID != permARN {
		t.Fatalf("subject_native_id = %q, want %q -- evidence must still say what it was about "+
			"after the live FK is nulled", nativeID, permARN)
	}
}
