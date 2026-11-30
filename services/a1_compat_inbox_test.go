package services

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// A1 (SPEC-authsec-iga-backend.md §5.0): the inbox kind for containment
// release requests, its links, the second-person list, and the outcome mix
// leaving not_recorded out.

func TestA1ApprovalKindsIncludeContainmentReleaseNotGatewayHolds(t *testing.T) {
	kinds := ApprovalKinds()
	if len(kinds) != 8 || kinds[len(kinds)-1] != ApprovalKindContainmentRelease {
		t.Fatalf("kinds: %v", kinds)
	}
	for _, k := range kinds {
		if strings.Contains(k, "gateway") || k == "case_hold" {
			t.Fatalf("%s must not be an inbox kind (gateway out of scope; a case hold is no second-person decision)", k)
		}
	}
	spec := approvalKinds[ApprovalKindContainmentRelease]
	if spec.table != "agent_containment_release_request" || spec.requester != "requested_by" {
		t.Fatalf("spec: %+v", spec)
	}
	for _, q := range []string{spec.pending, spec.breakGlass} {
		if !strings.Contains(q, "WHERE workspace_id = ?") {
			t.Fatalf("query not scoped to the workspace: %s", q)
		}
	}
	if !ReviewKindHasOwnRoute(ApprovalKindContainmentRelease) || !IsApprovalKind(ApprovalKindContainmentRelease) {
		t.Fatal("containment releases are reviewed by W2's own service")
	}
	if _, err := approvalKindFilter("gateway_hold"); err == nil {
		t.Fatal("gateway_hold accepted as a kind")
	}
}

func TestA1ApprovalLinkNamesTheContainment(t *testing.T) {
	id, parent := uuid.New(), uuid.New()
	spec := approvalKinds[ApprovalKindContainmentRelease]
	want := "/api/iga/v1/agent-runtime/containments/" + parent.String() + "/release-requests/" + id.String() + "/approve"
	if got := approvalLink(spec.approve, id, &parent); got != want {
		t.Fatalf("approve link %s, want %s", got, want)
	}
	if got := approvalLink(spec.reject, id, &parent); !strings.HasSuffix(got, parent.String()+"/release-requests/"+id.String()+"/reject") {
		t.Fatalf("reject link %s", got)
	}
	// The other kinds have no parent and are unchanged.
	if got := approvalLink(approvalKinds[ApprovalKindPendingChange].approve, id, nil); got != "/api/iga/v1/pending-changes/"+id.String()+"/approve" {
		t.Fatalf("pending change link %s", got)
	}
}

// socOutcomeMix's alert path (used where agent_case is absent) never counts
// not_recorded: it runs against a temporary agent_alert that shadows the
// real one inside a rolled-back transaction (no workspace rows needed).
// Needs IGA_TEST_DSN.
func TestA1OutcomeMixExcludesNotRecorded(t *testing.T) {
	dsn := os.Getenv("IGA_TEST_DSN")
	if dsn == "" {
		t.Skip("IGA_TEST_DSN not set")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	ws, other := uuid.New(), uuid.New()
	now := time.Now().UTC()
	errDone := context.Canceled
	err = db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec(`CREATE TEMP TABLE agent_alert (workspace_id uuid, resolved_at timestamptz, outcome text) ON COMMIT DROP`).Error; err != nil {
			return err
		}
		if err := tx.Exec(`INSERT INTO agent_alert VALUES (?, ?, 'true_positive'), (?, ?, 'not_recorded'), (?, ?, 'not_recorded'),
		                    (?, ?, NULL), (?, ?, 'benign')`, ws, now, ws, now, ws, now, ws, now, other, now).Error; err != nil {
			return err
		}
		var m MetricResult
		if err := socOutcomeMix(tx, ws, socVariants{alertOutcome: true}, MetricWindow{From: now.Add(-time.Hour), To: now.Add(time.Hour)}, &m); err != nil {
			return err
		}
		if m.N == nil || *m.N != 1 || m.Breakdown["true_positive"] != 1 || m.Breakdown["benign"] != 0 {
			t.Errorf("outcome mix: n=%v %v", m.N, m.Breakdown)
		}
		if _, ok := m.Breakdown[AgentAlertOutcomeNotRecorded]; ok {
			t.Errorf("not_recorded reached the breakdown: %v", m.Breakdown)
		}
		return errDone // roll back
	})
	if err != errDone {
		t.Fatal(err)
	}
}
