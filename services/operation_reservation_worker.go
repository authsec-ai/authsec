package services

import (
	"context"
	"log"
	"os"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// The write recovery reservation worker (N4, DECISION N4-5;
// iga_operations_reserve.go holds the rules). It lists workspace ids only
// and sweeps each in that workspace's own transaction.

// RunOperationReservationWorker sweeps every workspace each
// OperationSweepEvery (DECISION N4-5).
func RunOperationReservationWorker(ctx context.Context, db *gorm.DB) {
	if os.Getenv("AUTHSEC_DISABLE_OPERATION_WORKER") == "true" {
		log.Printf("[operations] reservation worker not started: AUTHSEC_DISABLE_OPERATION_WORKER=true")
		return
	}
	store := NewIGAOperations(db)
	for {
		if ok, _ := store.Status(); ok {
			var wss []uuid.UUID
			// TENANT-EXEMPT: the worker runs across workspaces and lists workspace ids only; each is swept in its own workspace-bound transaction (tenancy.InWorkspace).
			if err := db.WithContext(ctx).Raw(`SELECT id FROM workspaces ORDER BY id`).Scan(&wss).Error; err != nil && ctx.Err() == nil {
				log.Printf("[operations] list workspaces: %v", err)
			}
			for _, ws := range wss {
				if ctx.Err() != nil {
					return
				}
				if r, err := store.SweepOperations(ctx, ws); err != nil {
					log.Printf("[operations] sweep workspace %s: %v", ws, err)
				} else if r != (OperationSweepResult{}) {
					log.Printf("[operations] workspace %s: %d abandoned, %d need reconciliation, %d reconciled, %d reconcile failed",
						ws, r.Abandoned, r.NeedsReconciliation, r.Reconciled, r.ReconcileFailed)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(OperationSweepEvery):
		}
	}
}
