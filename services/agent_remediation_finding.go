package services

import (
	"fmt"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// RemediationFinding is the finding a fix answers, as it stands now. A fix's
// proof is about the time it was verified; whether a later scan found the
// exposure again is the finding's own state, so a list that shows only the fix
// hides an exposure that came back (AS-507). It changes nothing: a returning
// exposure neither reopens the approval nor runs the fix again.
type RemediationFinding struct {
	ID          uuid.UUID  `json:"id"`
	Title       string     `json:"title"`
	Status      string     `json:"status"`
	LastSeenAt  time.Time  `json:"last_seen_at"`
	ConnectorID *uuid.UUID `json:"connector_id"`
	// Stage and Queue are where the finding stands with its current fix, which
	// may be a later one than this (exposure_resolution.go).
	Stage string `json:"stage"`
	Queue string `json:"queue"`
}

// exposureOffersSQL is each fix exposure e offers, its own and the alternatives, as o.fix.
const exposureOffersSQL = `CROSS JOIN LATERAL jsonb_array_elements(jsonb_build_array(e.fix) ||
	     CASE WHEN jsonb_typeof(e.fix->'alternatives') = 'array' THEN e.fix->'alternatives' ELSE '[]'::jsonb END) AS o(fix)`

type fixFindingRow struct {
	RemediationID uuid.UUID
	RemediationFinding
}

// findingStages is each finding's stage by the one rule every page shows.
func findingStages(tx *gorm.DB, ws uuid.UUID, rows []fixFindingRow) (map[uuid.UUID]*ExposureResolution, error) {
	ids := make([]uuid.UUID, 0, len(rows))
	for _, r := range rows {
		ids = append(ids, r.ID)
	}
	out := map[uuid.UUID]*ExposureResolution{}
	if len(ids) == 0 {
		return out, nil
	}
	list, err := scanExposures(tx, `SELECT `+exposureCols+` FROM exposure WHERE workspace_id = ? AND id = ANY(?::uuid[])`, ws, uuidStrings(ids))
	if err != nil {
		return nil, err
	}
	if err := setExposureResolutions(tx, ws, list); err != nil {
		return nil, err
	}
	for i := range list {
		out[list[i].ID] = list[i].Resolution
	}
	return out, nil
}

// setRemediationFindings sets each fix's finding in one read, whatever their
// number: the one its kind on its target answers (exposureFixAnswers), another
// fix offered for it included; an open one first, then the last seen.
func setRemediationFindings(tx *gorm.DB, ws uuid.UUID, fixes []RemediationView) error {
	if len(fixes) == 0 {
		return nil
	}
	ids := make([]uuid.UUID, 0, len(fixes))
	for _, f := range fixes {
		ids = append(ids, f.ID)
	}
	var rows []fixFindingRow
	if err := tx.Raw(`SELECT DISTINCT ON (r.id) r.id AS remediation_id, e.id, e.title, e.status, e.last_seen_at, e.connector_id
	                    FROM exposure e `+exposureOffersSQL+`
	                    JOIN agent_remediation r ON r.workspace_id = e.workspace_id AND `+exposureFixAnswers("o", "r")+`
	                   WHERE e.workspace_id = ? AND r.id = ANY(?::uuid[])
	                   ORDER BY r.id, (e.status = ?) DESC, e.last_seen_at DESC, e.id`,
		ws, uuidStrings(ids), ExposureOpen).Scan(&rows).Error; err != nil {
		return fmt.Errorf("read the findings of fixes: %w", err)
	}
	stages, err := findingStages(tx, ws, rows)
	if err != nil {
		return err
	}
	of := make(map[uuid.UUID]*RemediationFinding, len(rows))
	for i := range rows {
		f := rows[i].RemediationFinding
		if r := stages[f.ID]; r != nil {
			f.Stage, f.Queue = r.Stage, r.Queue
		}
		f.LastSeenAt = f.LastSeenAt.UTC()
		of[rows[i].RemediationID] = &f
	}
	for i := range fixes {
		fixes[i].Finding = of[fixes[i].ID]
	}
	return nil
}
