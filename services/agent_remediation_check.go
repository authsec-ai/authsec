package services

import (
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// What a check of a fix found about its settings (migration 571, AS-509).
// "Verified" also needs the provider's record of the change; the settings alone
// say whether the fix is in place now.
const (
	CheckHolds      = "holds"
	CheckDiffers    = "differs"
	CheckUnreadable = "unreadable"
	CheckNotApplied = "not_applied"
)

// checkSettings is the worst of the steps': one setting that differs undoes the
// fix, whatever couldn't be read beside it.
func checkSettings(steps []RemediationStepProof) string {
	for _, worst := range []string{CheckNotApplied, CheckDiffers, CheckUnreadable, CheckHolds} {
		if slices.ContainsFunc(steps, func(s RemediationStepProof) bool { return s.Settings == worst }) {
			return worst
		}
	}
	return CheckNotApplied
}

// RemediationCheck is what one check of a fix found, or several equal
// automatic ones in a row.
type RemediationCheck struct {
	CheckedBy      *uuid.UUID          `json:"checked_by"` // null: AuthSec checked by itself
	Proven         bool                `json:"proven"`
	Settings       string              `json:"settings"`
	Missing        []string            `json:"missing"`
	CannotVerify   []string            `json:"cannot_verify"`
	Observed       []RemediationReadAt `json:"observed"`
	FirstCheckedAt time.Time           `json:"first_checked_at"`
	CheckedAt      time.Time           `json:"checked_at"`
	Count          int                 `json:"count"`
}

// RemediationReadAt is what one step's read showed.
type RemediationReadAt struct {
	Seq      int            `json:"seq"`
	Op       string         `json:"op"`
	Observed map[string]any `json:"observed"`
}

const remediationChecksShown = 50

const remediationCheckCols = `remediation_id, checked_by, proven, settings, missing::text AS missing, cannot_verify::text AS cannot_verify,
	observed::text AS observed, first_checked_at, checked_at, count`

type remediationCheckRow struct {
	RemediationID  uuid.UUID
	CheckedBy      *uuid.UUID
	Proven         bool
	Settings       string
	Missing        string
	CannotVerify   string
	Observed       string
	FirstCheckedAt time.Time
	CheckedAt      time.Time
	Count          int
}

func (r remediationCheckRow) view() RemediationCheck {
	v := RemediationCheck{CheckedBy: r.CheckedBy, Proven: r.Proven, Settings: r.Settings, Missing: []string{}, CannotVerify: []string{},
		Observed: []RemediationReadAt{}, FirstCheckedAt: r.FirstCheckedAt.UTC(), CheckedAt: r.CheckedAt.UTC(), Count: r.Count}
	_ = json.Unmarshal([]byte(r.Missing), &v.Missing)
	_ = json.Unmarshal([]byte(r.CannotVerify), &v.CannotVerify)
	_ = json.Unmarshal([]byte(r.Observed), &v.Observed)
	return v
}

// recordRemediationCheck keeps what a check found. An automatic check that says
// what the last one said, itself automatic, or a person's that repeats their own
// last one, moves that row's time instead of adding one: the worker checks every
// minute. fresh: the answer is new.
func recordRemediationCheck(tx *gorm.DB, ws uuid.UUID, p *RemediationProof, by *uuid.UUID) (fresh bool, err error) {
	observed := []RemediationReadAt{}
	for _, st := range p.Steps {
		if o, ok := st.Read["observed"].(map[string]any); ok {
			observed = append(observed, RemediationReadAt{Seq: st.Seq, Op: st.Op, Observed: o})
		}
	}
	missing, cannot := remJSON(p.Missing), remJSON(p.Unverifiable)
	// One check of a fix is recorded at a time, or two that ran together would
	// both add the same answer.
	if err := tx.Exec(`SELECT 1 FROM agent_remediation WHERE workspace_id = ? AND id = ? FOR UPDATE`, ws, p.RemediationID).Error; err != nil {
		return false, err
	}
	res := tx.Exec(`UPDATE agent_remediation_check c SET checked_at = GREATEST(c.checked_at, ?), count = c.count + 1, observed = ?::jsonb
	    WHERE c.workspace_id = ? AND c.id = (SELECT l.id FROM agent_remediation_check l WHERE l.workspace_id = ? AND l.remediation_id = ?
	                                          ORDER BY l.checked_at DESC, l.first_checked_at DESC, l.id DESC LIMIT 1)
	      AND c.checked_by IS NOT DISTINCT FROM ? AND c.proven = ? AND c.settings = ? AND c.missing = ?::jsonb AND c.cannot_verify = ?::jsonb`,
		p.CheckedAt, remJSON(observed), ws, ws, p.RemediationID, by, p.Proven, p.Settings, missing, cannot)
	if res.Error != nil || res.RowsAffected > 0 {
		return false, res.Error
	}
	return true, tx.Exec(`INSERT INTO agent_remediation_check (workspace_id, remediation_id, checked_by, proven, settings, missing, cannot_verify,
	        observed, first_checked_at, checked_at)
	    VALUES (?, ?, ?, ?, ?, ?::jsonb, ?::jsonb, ?::jsonb, ?, ?)`,
		ws, p.RemediationID, by, p.Proven, p.Settings, missing, cannot, remJSON(observed), p.CheckedAt, p.CheckedAt).Error
}

// lastRemediationChecks is each fix's latest check, in one read.
func lastRemediationChecks(tx *gorm.DB, ws uuid.UUID, fixes []uuid.UUID) (map[uuid.UUID]RemediationCheck, error) {
	out := map[uuid.UUID]RemediationCheck{}
	if len(fixes) == 0 {
		return out, nil
	}
	var rows []remediationCheckRow
	if err := tx.Raw(`SELECT DISTINCT ON (remediation_id) `+remediationCheckCols+` FROM agent_remediation_check
	    WHERE workspace_id = ? AND remediation_id = ANY(?::uuid[]) ORDER BY remediation_id, checked_at DESC, first_checked_at DESC, id DESC`,
		ws, uuidStrings(fixes)).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("read the last checks of fixes: %w", err)
	}
	for _, r := range rows {
		out[r.RemediationID] = r.view()
	}
	return out, nil
}

// readRemediationChecks lists a fix's checks, newest first.
func readRemediationChecks(tx *gorm.DB, ws, id uuid.UUID) ([]RemediationCheck, error) {
	var rows []remediationCheckRow
	if err := tx.Raw(`SELECT `+remediationCheckCols+` FROM agent_remediation_check WHERE workspace_id = ? AND remediation_id = ?
	    ORDER BY checked_at DESC, first_checked_at DESC, id DESC LIMIT ?`, ws, id, remediationChecksShown).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("read the checks of a fix: %w", err)
	}
	out := make([]RemediationCheck, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.view())
	}
	return out, nil
}
