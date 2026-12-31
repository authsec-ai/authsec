package services

import (
	"time"

	"github.com/authsec-ai/authsec/models"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// The parts of the audit report read from tables that are not the IGA's own:
// the workspace's name and the access reviews.

func auditWorkspaceName(tx *gorm.DB, ws uuid.UUID) (name string, err error) {
	err = tx.Raw(`SELECT name FROM workspaces WHERE id = ?`, ws).Scan(&name).Error
	return name, err
}

// auditReviews reads the campaigns open at some time in w; drafts never ran.
func auditReviews(tx *gorm.DB, ws uuid.UUID, p SchemaProbe, w MetricWindow, now time.Time, out *AuditAccessReviews) error {
	out.Campaigns = []AuditReviewCampaign{}
	if !p.Has("certification_campaigns", "generated_at", "closed_at") || !p.Has("certification_items", "revocation_executed_at") {
		out.Status = AuditEvidenceNotAvailable
		return nil
	}
	// generated_at is the last time items were added, so the first item tells
	// when a campaign that was generated again did open. LEAST skips a NULL.
	const opened = `LEAST((SELECT min(i.created_at) FROM certification_items i WHERE i.workspace_id = c.workspace_id AND i.campaign_id = c.id),
		COALESCE(c.generated_at, c.created_at))`
	const in = ` FROM certification_campaigns c
		WHERE c.workspace_id = ? AND c.status <> 'draft' AND ` + opened + ` < ?
		  AND (c.closed_at IS NULL OR c.closed_at >= ?)`
	if err := tx.Raw(`SELECT count(*)`+in, ws, w.To, w.From).Scan(&out.Total).Error; err != nil {
		return err
	}
	err := tx.Raw(`SELECT c.id, c.name, c.status, `+opened+` AS opened_at, c.due_at, c.closed_at,
		       c.items_total AS items, c.items_decided AS decided, c.items_kept AS kept, c.items_revoked AS revoked,
		       (SELECT count(*) FROM certification_items i WHERE i.workspace_id = c.workspace_id AND i.campaign_id = c.id
		           AND i.decision = ? AND i.revocation_executed_at IS NULL) AS revocations_open`+in+
		` ORDER BY opened_at DESC, c.id LIMIT ?`, models.DecisionRevoke, ws, w.To, w.From, auditReportCampaigns).Scan(&out.Campaigns).Error
	for i, c := range out.Campaigns {
		out.Campaigns[i].Overdue = c.Status == models.CampaignStatusActive && c.DueAt != nil && c.DueAt.Before(now) && c.Decided < c.Items
	}
	out.Status = auditEvidence(true, out.Total)
	return err
}
