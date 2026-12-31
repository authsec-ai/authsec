package services

import (
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/igaread"
)

/* agent_identity_deleted.go: when an identity a scan no longer finds was
   deleted. The scan knows only that it is gone; AWS's own record of the
   deletion says when and by whom. As for a resource
   (cloud_resource_deleted.go) only a successful call proves it: no record
   says nothing, and the caller then keeps the scan's words. */

// identityDeleteCalls are the calls that delete an identity, by its ARN's
// resource type, and the request fact that names it.
var identityDeleteCalls = map[string]struct{ event, fact string }{
	"role": {"DeleteRole", agentruntime.FactRoleName},
	"user": {"DeleteUser", agentruntime.FactUserName},
}

// IdentityDeletion is the deletion of a role or user, in AWS's own record
// (nil: none is held). seen is when a scan last found it and gone when one no
// longer did. The first deletion of its name between the two is its own: a
// later one deleted whatever took the name after it.
func (AgentRuntimeGraphSource) IdentityDeletion(tx *gorm.DB, ws uuid.UUID, identity string, seen, gone time.Time) (*igaread.IdentityDeletion, error) {
	a, err := arn.Parse(identity)
	if err != nil || a.Service != "iam" || !gone.After(seen) {
		return nil, nil
	}
	kind, _, _ := strings.Cut(a.Resource, "/")
	call, ok := identityDeleteCalls[kind]
	if !ok || !agentEvidenceHeld(tx) {
		return nil, nil
	}
	var rows []struct {
		ID      uuid.UUID `gorm:"column:id"`
		At      time.Time `gorm:"column:event_time"`
		EventID string    `gorm:"column:event_id"`
		By      string    `gorm:"column:principal"`
	}
	if err := tx.Raw(`SELECT id, event_time, event_id, principal FROM agent_evidence_event
	                   WHERE workspace_id = ? AND event_time > ? AND event_time <= ? AND provider = 'aws'
	                     AND event_source = 'iam.amazonaws.com' AND event_name = ? AND outcome = 'success' AND account_id = ?
	                     AND lower(body->'facts'->>'`+call.fact+`') = lower(?)
	                   ORDER BY event_time, id LIMIT 1`,
		ws, seen, gone, call.event, a.AccountID, arnName(identity)).Scan(&rows).Error; err != nil || len(rows) == 0 {
		return nil, err
	}
	return &igaread.IdentityDeletion{At: rows[0].At.UTC(), By: rows[0].By, EventID: rows[0].EventID, EvidenceID: rows[0].ID}, nil
}

// agentEvidenceHeld reports whether the evidence store exists.
func agentEvidenceHeld(tx *gorm.DB) bool { return tx.Migrator().HasTable("agent_evidence_event") }

// setAgentCaseDeletions puts AWS's record of the deletion on each identity
// of a case that a scan recorded as gone.
func setAgentCaseDeletions(tx *gorm.DB, ws uuid.UUID, idents []AgentCaseIdentity) error {
	for i := range idents {
		id := &idents[i]
		if !agentCaseNodeGone(id.Lifecycle) || id.RetiredAt == nil {
			continue
		}
		d, err := AgentRuntimeGraphSource{}.IdentityDeletion(tx, ws, id.PrincipalARN, id.lastSeen, *id.RetiredAt)
		if err != nil {
			return err
		}
		id.Deletion = d
	}
	return nil
}
