package services

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/awsremediate"
	"github.com/authsec-ai/authsec/models"
)

// An exposure found again after its fix was verified (GET /exposures/:id,
// after_fix). The fix's verification and the exposure scan read the same
// setting of the same resource through the same AWS call, at two times:
//
//	verified  the end state the fix's proof read (agent_remediation.proof);
//	observed  the inventory row the finding rests on, stamped with the start
//	          of the scan that read it (ScanExposures), so a time after
//	          proven_at is a read made after the verification.
//
// Two reads that differ mean the setting changed in between: something set it
// back, and neither the verification nor the scan is wrong. Two that agree
// mean the finding rests on something this fix doesn't change. A setting
// either read lacks is "unknown" and supports neither. Who changed it is only
// what CloudTrail recorded: a recorded change to that resource between the two
// reads is listed as evidence. None recorded is said only when CloudTrail was
// read for all of that time, and even then proves nothing.
//
// A fix that sets no such setting has no comparison: a key rotation is verified
// while the old key still works, so finding that key again is no reversal.

// What the two reads say together.
const (
	ExposureAfterFixChanged       = "setting_changed"
	ExposureAfterFixSame          = "setting_unchanged"
	ExposureAfterFixNotComparable = "not_comparable"
)

// What the evidence store says about changes between the two reads.
// Unavailable: CloudTrail wasn't read, or not for all of that time.
const (
	ExposureChangesRecorded    = "recorded"
	ExposureChangesNone        = "none_recorded"
	ExposureChangesUnavailable = "unavailable"
)

const exposureAfterFixChanges = 5

// ExposureSettingRead is one setting as each read reported it (nil: not read).
type ExposureSettingRead struct {
	Setting  string `json:"setting"`
	Verified *bool  `json:"verified"`
	Observed *bool  `json:"observed"`
}

// ExposureSettingChange is a recorded successful change to the resource
// between the two reads. It names the resource, not the value it set.
type ExposureSettingChange struct {
	EvidenceID uuid.UUID `json:"evidence_id"`
	EventID    string    `json:"event_id"`
	EventName  string    `json:"event_name"`
	EventTime  time.Time `json:"event_time"`
	Caller     string    `json:"caller"`
}

// ExposureAfterFix compares a verified fix with the later detection.
type ExposureAfterFix struct {
	RemediationID uuid.UUID             `json:"remediation_id"`
	VerifiedAt    time.Time             `json:"verified_at"`
	ObservedAt    time.Time             `json:"observed_at"`
	Conclusion    string                `json:"conclusion"`
	Settings      []ExposureSettingRead `json:"settings"`
	// ClosedAt: a scan after the verification no longer found the exposure,
	// and it was found again later. Nil: no scan in between recorded it gone.
	ClosedAt     *time.Time              `json:"closed_at"`
	ChangesState string                  `json:"changes_state"`
	Changes      []ExposureSettingChange `json:"changes"`
}

// exposureFixChange is what sets a fix's setting back: the calls that write
// it, and the typed request fact that names the resource.
type exposureFixChange struct {
	source string
	names  []string
	fact   string
}

var exposureFixChanges = map[string]exposureFixChange{
	RemediationCognitoUnauth:   {awsremediate.SourceCognitoIdentity, []string{"UpdateIdentityPool"}, agentruntime.FactIdentityPoolID},
	RemediationCognitoSetRoles: {awsremediate.SourceCognitoIdentity, []string{"SetIdentityPoolRoles"}, agentruntime.FactIdentityPoolID},
	RemediationCognitoSignUp:   {awsremediate.SourceCognitoIDP, []string{"UpdateUserPool"}, agentruntime.FactUserPoolID},
	RemediationS3BlockPublic: {awsremediate.SourceS3, []string{"PutBucketPublicAccessBlock", "DeleteBucketPublicAccessBlock"},
		agentruntime.FactBucket},
}

// readExposureAfterFix is nil unless v is open, a fix of it was verified and a
// scan that started later found it again.
func readExposureAfterFix(tx *gorm.DB, ws uuid.UUID, v *ExposureView) (*ExposureAfterFix, error) {
	if v.Status != ExposureOpen || v.RemediationID == nil {
		return nil, nil
	}
	var fixes []struct {
		ID       uuid.UUID
		Kind     string
		ProvenAt *time.Time
		Proof    string
	}
	// The exposure links the latest fix of its kind on its target, which may be
	// a new one planned because it came back: the last VERIFIED one is compared.
	if err := tx.Raw(`SELECT p.id, p.kind, p.proven_at, p.proof::text AS proof FROM agent_remediation l
	        JOIN agent_remediation p ON p.workspace_id = l.workspace_id AND p.kind = l.kind AND p.target_ref = l.target_ref AND p.state = ?
	       WHERE l.workspace_id = ? AND l.id = ? AND p.proven_at IS NOT NULL ORDER BY p.proven_at DESC, p.id LIMIT 1`,
		RemediationProven, ws, *v.RemediationID).Scan(&fixes).Error; err != nil {
		return nil, err
	}
	if len(fixes) == 0 || fixes[0].ProvenAt == nil || !v.LastSeenAt.After(*fixes[0].ProvenAt) {
		return nil, nil
	}
	fix := fixes[0]
	if _, ok := exposureFixChanges[fix.Kind]; !ok {
		return nil, nil
	}
	out := &ExposureAfterFix{RemediationID: fix.ID, VerifiedAt: fix.ProvenAt.UTC(), ObservedAt: v.LastSeenAt.UTC(),
		Conclusion: ExposureAfterFixNotComparable, Settings: []ExposureSettingRead{}, ChangesState: ExposureChangesUnavailable,
		Changes: []ExposureSettingChange{}}
	observed, err := exposureObservedSettings(tx, ws, fix.Kind, v)
	if err != nil {
		return nil, err
	}
	out.compare(exposureVerifiedSettings(fix.Kind, fix.Proof), observed)
	// IGA's change log through its own model: exposures are SecOps code and
	// name no IGA table in SQL (ci-iga-isolation-check.sh).
	var closed []time.Time
	if err := tx.Model(&models.IGAGovEvent{}).
		Where("workspace_id = ? AND policy_id IS NULL AND occurred_at > ? AND event = ? AND payload->>'exposure_id' = ?",
			ws, *fix.ProvenAt, GovEventExposureFixed, v.ID.String()).
		Order("occurred_at DESC").Limit(1).Pluck("occurred_at", &closed).Error; err != nil {
		return nil, err
	}
	if len(closed) > 0 {
		t := closed[0].UTC()
		out.ClosedAt = &t
	}
	return out, out.readChanges(tx, ws, fix.Kind, v)
}

// exposureSettingNames are the settings each fix changes, as both reads name them.
var exposureSettingNames = map[string][]string{
	RemediationCognitoUnauth: {"allow_unauthenticated"},
	RemediationCognitoSignUp: {"allow_admin_create_user_only"},
	RemediationS3BlockPublic: {"block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"},
}

// exposureVerifiedSettings are the settings the fix's proof read in AWS.
func exposureVerifiedSettings(kind, proof string) map[string]bool {
	var p struct {
		Steps []struct {
			Read struct {
				OK       bool           `json:"ok"`
				Observed map[string]any `json:"observed"`
			} `json:"read"`
		} `json:"steps"`
	}
	out := map[string]bool{}
	if json.Unmarshal([]byte(proof), &p) != nil {
		return out
	}
	for _, st := range p.Steps {
		for _, name := range exposureSettingNames[kind] {
			if b, ok := st.Read.Observed[name].(bool); ok && st.Read.OK {
				out[name] = b
			}
		}
	}
	return out
}

// exposureObservedSettings are the same settings as the scan that found the
// exposure stored them. A row of another time is a later scan's, whose
// findings aren't in v yet: comparing it would explain v by a setting v
// doesn't rest on.
func exposureObservedSettings(tx *gorm.DB, ws uuid.UUID, kind string, v *ExposureView) (map[string]bool, error) {
	out := map[string]bool{}
	one := func(name, q string) error {
		var got []bool
		if err := tx.Raw(q+` AND last_seen_at = ?`, ws, v.ResourceRef, v.LastSeenAt).Scan(&got).Error; err != nil {
			return err
		}
		if len(got) > 0 {
			out[name] = got[0]
		}
		return nil
	}
	switch kind {
	case RemediationCognitoUnauth:
		return out, one("allow_unauthenticated", `SELECT allow_unauthenticated FROM cloud_cognito_identity_pool WHERE workspace_id = ? AND arn = ?`)
	case RemediationCognitoSignUp:
		return out, one("allow_admin_create_user_only", `SELECT NOT self_sign_up FROM cloud_cognito_user_pool WHERE workspace_id = ? AND arn = ?`)
	case RemediationS3BlockPublic:
		var got []string
		if err := tx.Raw(`SELECT bucket_block::text FROM cloud_s3_public_access WHERE workspace_id = ? AND bucket_arn = ? AND last_seen_at = ?`,
			ws, v.ResourceRef, v.LastSeenAt).Scan(&got).Error; err != nil {
			return nil, err
		}
		var b awsdiscovery.PublicAccessBlock
		if len(got) == 0 || json.Unmarshal([]byte(got[0]), &b) != nil || !b.Known {
			return out, nil
		}
		out["block_public_acls"], out["ignore_public_acls"] = b.BlockPublicAcls, b.IgnorePublicAcls
		out["block_public_policy"], out["restrict_public_buckets"] = b.BlockPublicPolicy, b.RestrictPublicBuckets
	}
	return out, nil
}

// compare sets the settings and what the two reads say together: a difference
// in any setting is a change; "unchanged" needs every setting from both.
func (a *ExposureAfterFix) compare(verified, observed map[string]bool) {
	var names []string
	for n := range verified {
		names = append(names, n)
	}
	for n := range observed {
		if _, ok := verified[n]; !ok {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	both, differ := 0, false
	for _, n := range names {
		s := ExposureSettingRead{Setting: n}
		if b, ok := verified[n]; ok {
			s.Verified = &b
		}
		if b, ok := observed[n]; ok {
			s.Observed = &b
		}
		if s.Verified != nil && s.Observed != nil {
			both++
			differ = differ || *s.Verified != *s.Observed
		}
		a.Settings = append(a.Settings, s)
	}
	switch {
	case differ:
		a.Conclusion = ExposureAfterFixChanged
	case both > 0 && both == len(names):
		a.Conclusion = ExposureAfterFixSame
	}
}

// readChanges lists the recorded changes to the resource between the two
// reads, newest first.
func (a *ExposureAfterFix) readChanges(tx *gorm.DB, ws uuid.UUID, kind string, v *ExposureView) error {
	ch, ok := exposureFixChanges[kind]
	// TENANT-EXEMPT: the evidence schema check reads the Postgres catalog only.
	if stored, _ := AgentEvidenceStatus(tx); !ok || !stored {
		return nil
	}
	want := v.ResourceName
	if ch.fact != agentruntime.FactBucket {
		_, want = awsremediate.CognitoPoolID(v.ResourceRef)
	}
	if want == "" {
		return nil
	}
	var rows []struct {
		ID        uuid.UUID
		EventID   string
		EventName string
		EventTime time.Time
		Caller    string
	}
	// The resource as remFactsMatch reads it: another one's changes, however
	// many, never push this one's out.
	if err := tx.Raw(`SELECT id, event_id, event_name, event_time, principal_detail AS caller
	       FROM agent_evidence_event WHERE workspace_id = ? AND provider = 'aws' AND event_source = ? AND event_name IN ? AND outcome = 'success'
	         AND account_id = ? AND event_time > ? AND event_time <= ? AND lower(body->'facts'->>?) IN ?
	       ORDER BY event_time DESC, id DESC LIMIT ?`,
		ws, ch.source, ch.names, v.AccountID, a.VerifiedAt, a.ObservedAt, ch.fact,
		[]string{strings.ToLower(want), strings.ToLower(agentruntime.RedactFree(want))}, exposureAfterFixChanges).Scan(&rows).Error; err != nil {
		return err
	}
	if len(rows) == 0 {
		read, err := exposureTrailRead(tx, ws, v, a.VerifiedAt, a.ObservedAt)
		if err == nil && read {
			a.ChangesState = ExposureChangesNone
		}
		return err
	}
	a.ChangesState = ExposureChangesRecorded
	for _, r := range rows {
		a.Changes = append(a.Changes, ExposureSettingChange{EvidenceID: r.ID, EventID: r.EventID, EventName: r.EventName,
			EventTime: r.EventTime.UTC(), Caller: agentruntime.RedactPrincipalARN(r.Caller)})
	}
	return nil
}

// exposureTrailRead reports whether CloudTrail was read for all of from..to
// where v's resource is (every region, when v names none).
func exposureTrailRead(tx *gorm.DB, ws uuid.UUID, v *ExposureView, from, to time.Time) (bool, error) {
	if v.ConnectorID == nil {
		return false, nil
	}
	cov, err := trackingCoverageOf(tx, ws, []uuid.UUID{*v.ConnectorID}, from, to)
	if err != nil {
		return false, err
	}
	if v.Region == "" {
		return cov.State == "complete", nil
	}
	return slices.ContainsFunc(cov.Regions, func(r TrackingCoverageRegion) bool { return r.Region == v.Region && r.State != "gap" }), nil
}
