package services

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// What an audit record is about, named from the reference the record itself
// holds: its own resource id, or the target_ref of the request it decided.
// Never by time or by title: two approvals a second apart name their own fix.
// Like case_number, it is read with the page, says how the thing stands today,
// and is no part of the record or its hash. A reference that names nothing in
// this workspace (deleted with its integration, or never its own) stays absent.

// AuditFix is the fix a record is about, with the steps after a decision.
type AuditFix struct {
	ID         uuid.UUID  `json:"id" gorm:"column:id"`
	Kind       string     `json:"kind" gorm:"column:kind"`
	TargetRef  string     `json:"target_ref" gorm:"column:target_ref"`
	TargetName string     `json:"target_name" gorm:"column:target_name"`
	State      string     `json:"state" gorm:"column:state"`
	AppliedAt  *time.Time `json:"applied_at" gorm:"column:applied_at"`
	VerifiedAt *time.Time `json:"verified_at" gorm:"column:proven_at"`
	ExposureID *uuid.UUID `json:"exposure_id" gorm:"column:exposure_id"`
}

// AuditExposure is the finding a record is about.
type AuditExposure struct {
	ID           uuid.UUID `json:"id" gorm:"column:id"`
	Kind         string    `json:"kind" gorm:"column:kind"`
	ResourceName string    `json:"resource_name" gorm:"column:resource_name"`
	Status       string    `json:"status" gorm:"column:status"`
}

// auditSubjectOf is the kind and id of what r is about, as r records it.
func auditSubjectOf(r AuditEventView) (kind string, id uuid.UUID) {
	switch r.Resource {
	case "agent_remediation", "exposure":
		id, _ = uuid.Parse(r.ResourceID)
		return r.Resource, id
	case "pending_change":
		var v struct {
			TargetRef     string `json:"target_ref"`
			PendingChange struct {
				TargetRef string `json:"target_ref"`
			} `json:"pending_change"`
		}
		if json.Unmarshal([]byte(r.NewValues), &v) != nil {
			return "", uuid.Nil
		}
		ref := v.TargetRef
		if ref == "" {
			ref = v.PendingChange.TargetRef
		}
		// "agent_remediation:<id>", or "agent_remediation:<id>:old_key".
		p := strings.Split(ref, ":")
		if len(p) < 2 || (p[0] != "agent_remediation" && p[0] != "exposure") {
			return "", uuid.Nil
		}
		id, _ = uuid.Parse(p[1])
		return p[0], id
	}
	return "", uuid.Nil
}

// setAuditSubjects names what one page of records is about, one read per kind.
func setAuditSubjects(tx *gorm.DB, ws uuid.UUID, rows []AuditEventView) error {
	type subject struct {
		kind string
		id   uuid.UUID
	}
	of := make([]subject, len(rows))
	ids := map[string][]uuid.UUID{}
	for i, r := range rows {
		k, id := auditSubjectOf(r)
		if of[i] = (subject{k, id}); id != uuid.Nil {
			ids[k] = append(ids[k], id)
		}
	}
	fixes := map[uuid.UUID]*AuditFix{}
	// TENANT-EXEMPT: the schema gates read the Postgres catalog only.
	if want := ids["agent_remediation"]; len(want) > 0 && RequireRemediation(tx) == nil {
		var got []AuditFix
		if err := tx.Raw(`SELECT id, kind, target_ref, state, applied_at, proven_at, COALESCE(`+remediationTargetName+`, '') AS target_name,
		        (SELECT e.id FROM exposure e WHERE e.workspace_id = agent_remediation.workspace_id
		            AND (e.remediation_id = agent_remediation.id OR (`+exposureFixAnswers("e", "agent_remediation")+`))
		          ORDER BY (e.remediation_id = agent_remediation.id) DESC NULLS LAST, e.last_seen_at DESC LIMIT 1) AS exposure_id
		      FROM agent_remediation WHERE workspace_id = ? AND id IN ?`, ws, want).Scan(&got).Error; err != nil {
			return err
		}
		for i := range got {
			fixes[got[i].ID] = &got[i]
		}
	}
	exposures := map[uuid.UUID]*AuditExposure{}
	// TENANT-EXEMPT: the schema gates read the Postgres catalog only.
	if want := ids["exposure"]; len(want) > 0 && RequireExposures(tx) == nil {
		var got []AuditExposure
		if err := tx.Raw(`SELECT id, kind, resource_name, status FROM exposure WHERE workspace_id = ? AND id IN ?`, ws, want).Scan(&got).Error; err != nil {
			return err
		}
		for i := range got {
			exposures[got[i].ID] = &got[i]
		}
	}
	for i := range rows {
		switch of[i].kind {
		case "agent_remediation":
			rows[i].Fix = fixes[of[i].id]
		case "exposure":
			rows[i].Exposure = exposures[of[i].id]
		}
	}
	return nil
}
