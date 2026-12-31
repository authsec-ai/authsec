package services

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/awsevent"
	"github.com/authsec-ai/authsec/internal/tenancy"
)

// Tracking policy tracking/2 (Aditya's decisions of 2026-12-21,
// wt/DECISIONS-tracking-aditya-2026-12-21.md; Agent D). SHADOW only, like
// tracking/1: nothing here opens, changes or sends an alert, a case, a
// severity, a suppression or a notification.
//
//	Q1 S07 judges the effective privilege change an IAM write makes, never one
//	   API operation or a name: an administrator policy attached (user, role,
//	   group), an inline administrator policy (also over existing permissions),
//	   a new policy version made default, a version made default later. A new
//	   version that is not default is a potential exposure; an administrator
//	   grant AWS refused is a prevented attempt; an approved deployment is
//	   judged against its intent and never quieted. Critical only for an
//	   unexpected SUCCESSFUL grant whose administrator effect is established;
//	   otherwise the uncertainty is kept (effective_access).
//	Q2 History stays "timeline" with what it would have been (retrospective:
//	   disposition, severity, why) and is never notified; a historical
//	   administrator grant still in force per today's inventory is marked
//	   ongoing_exposure_candidate (read only: no exposure finding is made).
//	Q3 Scoring is metadata ({engine, ml_status, ml_score}); reasons never say
//	   a model is missing.
//	Q4 A decision lives as long as its event's evidence (the workspace's
//	   evidence retention by record class; pinned evidence keeps it).
//	Q5 mapping_status (mapped, partially_mapped, unmapped) over the event's
//	   findings: an explanation of one never quiets another.
//	Q7 Correlation windows 10 minutes, 24 hours, 7 days (event time), versioned.
//	S04 only when the run link is "strong" (Q6, agent_tracking_link.go) and the
//	   scope says out_of_scope; otherwise S03 stays and the link is a suggestion.
//
// The policy document an IAM write carries is never kept: the parser keeps
// only its class (agentruntime.PolicyAdminClass), and an inventory document
// is classified in memory and dropped.

// Scoring (Q3).
const (
	TrackingEngine           = "rules-1"
	TrackingMLNotConfigured  = "not_configured"
	TrackingMLAvailable      = "available"
	TrackingMLUnavailable    = "unavailable"
	TrackingMLIncompatible   = "incompatible"
	TrackingMLFailed         = "failed"
	TrackingMLRefused        = "refused"
	trackingNotificationNone = "none"
)

// Mapping states (Q5).
const (
	TrackingMapped          = "mapped"
	TrackingPartiallyMapped = "partially_mapped"
	TrackingNotMapped       = "unmapped"
)

// Privilege change classes (Q1).
const (
	TrackingPrivS07               = "s07_candidate"
	TrackingPrivApprovedIntent    = "approved_intent"
	TrackingPrivPreventedAttempt  = "prevented_attempt"
	TrackingPrivPotentialExposure = "potential_exposure"
	TrackingPrivUnverified        = "unverified"
	TrackingPrivNone              = "none"
)

// Correlation windows (Q7), by event time, versioned with the policy. A
// window never establishes identity or execution linkage by itself.
const (
	TrackingWindowsVersion = "windows/1"
	TrackingWindowShort    = 10 * time.Minute   // short behavioural sequence
	TrackingWindowRecent   = 24 * time.Hour     // recent identity-level activity
	TrackingWindowContext  = 7 * 24 * time.Hour // longer-term behavioural context
)

// TrackingWindows describes the windows (list meta).
func TrackingWindows() map[string]string {
	return map[string]string{"version": TrackingWindowsVersion, "short": TrackingWindowShort.String(),
		"recent": TrackingWindowRecent.String(), "context": TrackingWindowContext.String(), "basis": "event_time"}
}

// TrackingScoring is a decision's scoring metadata (Q3). The model fields
// (agent_tracking_scorer.go) are set only when a triage model is embedded;
// without one the block is exactly {engine, ml_status not_configured,
// ml_score null}.
type TrackingScoring struct {
	Engine   string   `json:"engine"`    // rules-1
	MLStatus string   `json:"ml_status"` // not_configured, available, unavailable, refused, incompatible, failed
	MLScore  *float64 `json:"ml_score"`  // P(suspicious), only when available
	// MLLevel: investigate, review or record from the model's thresholds.
	MLLevel string `json:"ml_level,omitempty"`
	// ModelID: the embedded model's id (also when refused).
	ModelID string `json:"model_id,omitempty"`
	// MLReason: why the model gave no score (refused, unavailable, failed).
	MLReason string `json:"ml_reason,omitempty"`
}

// TrackingFinding is one finding of an event and its interpretation ("" when
// none is defined).
type TrackingFinding struct {
	Finding        string `json:"finding"`
	Kind           string `json:"kind"` // live (a detection), policy (a tracking signal)
	Interpretation string `json:"interpretation,omitempty"`
}

// TrackingMapping is the mapping state of an event's findings (Q5).
type TrackingMapping struct {
	Status      string            `json:"mapping_status"`
	Total       int               `json:"total_findings"`
	Explained   int               `json:"explained_findings"`
	Unexplained int               `json:"unexplained_findings"`
	Findings    []TrackingFinding `json:"findings"`
}

// TrackingRetrospective is what a historical event would have been (Q2).
type TrackingRetrospective struct {
	Disposition      string   `json:"disposition"`
	Severity         *string  `json:"retrospective_severity"`
	WouldHaveAlerted bool     `json:"would_have_alerted"`
	Reasons          []string `json:"reasons"`
	Notifications    string   `json:"notifications"` // none
}

// TrackingPrivilege is the privilege change an IAM write made or attempted
// (Q1). Never a policy document: only its class.
type TrackingPrivilege struct {
	// Change: attach_policy, inline_policy, policy_version_created,
	// policy_version_default.
	Change     string `json:"change"`
	TargetKind string `json:"target_kind"` // role, user, group, policy
	Target     string `json:"target,omitempty"`
	PolicyARN  string `json:"policy_arn,omitempty"`
	VersionID  string `json:"version_id,omitempty"`
	SetDefault *bool  `json:"set_as_default,omitempty"`
	// Admin: admin, admin_conditional, broad, not_admin, unknown;
	// AdminBasis: aws_managed_policy, request_document, inventory_version,
	// earlier_decision, none.
	Admin      string `json:"admin"`
	AdminBasis string `json:"admin_basis"`
	// Attached (policy versions): yes, no, unknown -- by today's inventory.
	Attached string `json:"attached,omitempty"`
	// Replaced (inline): restrictive_replaced, admin_replaced, new, unknown --
	// from an inventory reading taken before the event.
	Replaced string `json:"replaced,omitempty"`
	// EffectiveAccess: granted, conditional, inactive, not_attached, unknown,
	// not_granted.
	EffectiveAccess string `json:"effective_access"`
	Outcome         string `json:"outcome"`
	Class           string `json:"class"`
	// OngoingExposure (historical successful grants): still_admin,
	// no_longer, unknown -- by today's inventory.
	OngoingExposure string `json:"ongoing_exposure,omitempty"`
	// tracking/3 (agent_tracking_policy3.go, Q4/Q5): the effect
	// (configured, potentially_effective, confirmed_effective,
	// not_effective; tracking/4 adds restricted_by_known_controls and
	// unknown), the severity and the table row it came from, and what
	// an approved deployment established for the event.
	Effect        string            `json:"effect,omitempty"`
	Severity      string            `json:"severity,omitempty"`
	SeverityBasis string            `json:"severity_basis,omitempty"`
	Approval      *TrackingApproval `json:"approval,omitempty"`
	// tracking/4 (agent_tracking_privilege.go): the restrictions checked on
	// a successful administrator-class grant (boundary, SCP, explicit deny,
	// conditions), which decide confirmed_effective vs
	// potentially_effective vs restricted_by_known_controls.
	Controls *TrackingPrivilegeControls `json:"controls,omitempty"`
	// tracking/4 (Aditya 2026-12-22), independent of severity and effect:
	// the administrative capability of the document and why; a conditional
	// grant's condition class and "Operator:key" names (never a value); the
	// holder status; the missing evidence; why confirmation is unavailable;
	// and the evidence confidence (high, medium, low).
	AdminCapability       string `json:"admin_capability,omitempty"`
	AdminCapabilityReason string `json:"admin_capability_reason,omitempty"`
	ConditionClass        string `json:"condition_class,omitempty"`
	// ConditionResult: effective, ineffective or unknown (as a restriction
	// of the grant), with a sanitised sentence why; ConditionEvidence: per
	// key, its name, operator, classification, evaluation and a sentence
	// (never a value). not_evaluable and proven_impossible stay distinct.
	ConditionResult       string                      `json:"condition_result,omitempty"`
	ConditionResultReason string                      `json:"condition_result_reason,omitempty"`
	ConditionEvidence     []agentruntime.ConditionKey `json:"condition_evidence,omitempty"`
	// EscalationReachable: the IAM escalation actions an administrative
	// NotAction leaves reachable after the document's own denies.
	EscalationReachable     []string `json:"escalation_reachable,omitempty"`
	HolderStatus            string   `json:"holder_status,omitempty"`
	MissingEvidence         []string `json:"missing_evidence,omitempty"`
	ConfirmationUnavailable []string `json:"confirmation_unavailable,omitempty"`
	EvidenceConfidence      string   `json:"evidence_confidence,omitempty"`
	// conds: the parsed conditions, in memory only (pinned principal ARNs
	// never leave the process).
	conds *agentruntime.AdminConditions
}

// trackingLinkFacts is the run link a decision read (Q6, F's grading).
type trackingLinkFacts struct {
	Strength string  `json:"strength"`
	Scope    string  `json:"scope"`
	RunRef   *string `json:"run_ref"`
}

// trackingPossibleLink: a link worth reporting as a suggestion.
func (l trackingLinkFacts) possible() bool {
	switch l.Strength {
	case "", "unknown", TrackingLinkInsufficient:
		return false
	}
	return true
}

// trackingS04 is S04: a denied or successful access to a verified sensitive
// target, by a run linked STRONGLY (a verified exclusive broker session
// dedicated to one execution, Q6/Q8), outside the run's declared scope. A
// decision id, a shared session, a role or a time window never suffices.
func trackingS04(outcome string, sens TrackingSensitivity, strength, scope string) bool {
	return (outcome == "denied" || outcome == "success") && sens.Verified && strength == TrackingLinkStrong && scope == "out_of_scope"
}

// trackingScoringOf is the scoring metadata of an event's captured
// aws_event/1 vector v and its bucket (nil v: none was captured, or a
// read-time candidate, which is never scored). The model, when one is
// embedded, never changes the rules' decision (agent_tracking_scorer.go).
func trackingScoringOf(v awsevent.Vector, bucket string) TrackingScoring {
	if trackingScorer == nil {
		return TrackingScoring{Engine: TrackingEngine, MLStatus: TrackingMLNotConfigured}
	}
	return trackingScorer(v, bucket)
}

// trackingMappingOf counts fs (Q5). No finding at all: mapped (nothing is
// left unexplained).
func trackingMappingOf(fs []TrackingFinding) *TrackingMapping {
	m := &TrackingMapping{Findings: fs, Total: len(fs)}
	if m.Findings == nil {
		m.Findings = []TrackingFinding{}
	}
	for _, f := range fs {
		if f.Interpretation != "" {
			m.Explained++
		}
	}
	m.Unexplained = m.Total - m.Explained
	switch {
	case m.Unexplained == 0:
		m.Status = TrackingMapped
	case m.Explained == 0:
		m.Status = TrackingNotMapped
	default:
		m.Status = TrackingPartiallyMapped
	}
	return m
}

// trackingReadTimeMapping is a read-time candidate's mapping: each citing
// alert is a live finding no policy interprets; a sensitive denial is S03
// (S04), a success on a sensitive target is uninterpreted.
func trackingReadTimeMapping(it TrackingItem, c TrackingCandidate) *TrackingMapping {
	var fs []TrackingFinding
	for _, o := range it.Observed {
		fs = append(fs, TrackingFinding{Finding: o.Detection, Kind: "live"})
	}
	switch {
	case it.Sensitivity.Verified && it.Target.Ref != nil && c.Disposition == TrackingUrgent:
		fs = append(fs, TrackingFinding{Finding: "sensitive_" + it.Outcome, Kind: "policy", Interpretation: "S04"})
	case it.Outcome == "denied" && it.Sensitivity.Verified && it.Target.Ref != nil:
		fs = append(fs, TrackingFinding{Finding: "sensitive_denial", Kind: "policy", Interpretation: "S03"})
	case it.Outcome == "success" && it.Sensitivity.Verified:
		fs = append(fs, TrackingFinding{Finding: "sensitive_success", Kind: "policy"})
	}
	return trackingMappingOf(fs)
}

// applyReadTimeLink applies S04 (or the suggestion) to a read-time
// candidate once the run link is read.
func (it *TrackingItem) applyReadTimeLink() {
	c := &it.Candidate
	if c.Evaluation != "read_time" {
		return
	}
	if trackingS04(it.Outcome, it.Sensitivity, it.LinkStrength, it.Scope.Value) {
		high := "high"
		c.Disposition, c.Severity = TrackingUrgent, &high
		c.Reasons = append(c.Reasons, "linked_run", "out_of_scope")
	} else if (trackingLinkFacts{Strength: it.LinkStrength}).possible() && it.Sensitivity.Verified {
		c.Reasons = append(c.Reasons, "possible_run_link")
	}
	c.Mapping = trackingReadTimeMapping(*it, *c)
}

/* ------------------------------------------------------------------------- */
/*                         Q1: the privilege change                           */
/* ------------------------------------------------------------------------- */

// trackingPrivilegeOf is the privilege change e makes or attempts, from the
// record alone (pure); nil when e is not one. The inventory and earlier
// decisions are read by trackingPrivilegeEnrich.
func trackingPrivilegeOf(e agentruntime.Event) *TrackingPrivilege {
	if e.EventSource != "iam.amazonaws.com" {
		return nil
	}
	// The tracking-only facts (Event.Shadow) beside the request facts.
	f := make(map[string]string, len(e.RequestFacts)+len(e.Shadow.Facts))
	for k, v := range e.RequestFacts {
		f[k] = v
	}
	for k, v := range e.Shadow.Facts {
		f[k] = v
	}
	p := &TrackingPrivilege{Outcome: agentruntime.EventOutcome(e), Admin: "unknown", AdminBasis: "none"}
	target := func(kind string) {
		p.TargetKind = kind
		switch kind {
		case "role":
			p.Target = f[agentruntime.FactRoleName]
		case "user":
			p.Target = f[agentruntime.FactUserName]
		case "group":
			p.Target = agentruntime.RedactFree(f[agentruntime.FactGroupName])
		}
	}
	fromDoc := func() {
		if c := f[agentruntime.FactPolicyAdmin]; c != "" {
			p.Admin, p.AdminBasis = c, "request_document"
		}
		// tracking/4: the parsed conditions (memory only) and the escalation
		// actions a NotAction leaves reachable.
		p.conds, p.EscalationReachable = e.Shadow.AdminConditions, e.Shadow.EscalationReachable
	}
	switch e.EventName {
	case "AttachRolePolicy", "AttachUserPolicy", "AttachGroupPolicy":
		p.Change = "attach_policy"
		target(strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(e.EventName, "Attach"), "Policy")))
		p.PolicyARN = f[agentruntime.FactPolicyARN]
		if trackingAWSAdministratorAccess(p.PolicyARN) {
			p.Admin, p.AdminBasis = agentruntime.PolicyAdminFull, "aws_managed_policy"
		}
	case "PutRolePolicy", "PutUserPolicy", "PutGroupPolicy":
		p.Change = "inline_policy"
		target(strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(e.EventName, "Put"), "Policy")))
		fromDoc()
		p.Replaced = "unknown"
	case "CreatePolicyVersion":
		p.Change, p.TargetKind = "policy_version_created", "policy"
		p.PolicyARN, p.VersionID = f[agentruntime.FactPolicyARN], f[agentruntime.FactPolicyVersionID]
		p.Target = p.PolicyARN
		switch f[agentruntime.FactSetAsDefault] {
		case "true":
			t := true
			p.SetDefault = &t
		case "false":
			v := false
			p.SetDefault = &v
		}
		fromDoc()
		p.Attached = "unknown"
	case "SetDefaultPolicyVersion":
		p.Change, p.TargetKind = "policy_version_default", "policy"
		p.PolicyARN, p.VersionID = f[agentruntime.FactPolicyARN], f[agentruntime.FactPolicyVersionID]
		p.Target = p.PolicyARN
		p.Attached = "unknown"
	default:
		return nil
	}
	return p
}

// trackingAWSAdministratorAccess: the AWS managed AdministratorAccess policy
// in any partition.
func trackingAWSAdministratorAccess(arn string) bool {
	p := strings.SplitN(arn, ":", 6)
	return len(p) == 6 && p[0] == "arn" && p[2] == "iam" && p[4] == "aws" && p[5] == "policy/AdministratorAccess"
}

// trackingAdminish: a class that grants (or may grant) administrator access.
func trackingAdminish(c string) bool {
	return c == agentruntime.PolicyAdminFull || c == agentruntime.PolicyAdminConditional || c == agentruntime.PolicyAdminBroad
}

// judge (tracking/3) is in agent_tracking_policy3.go.

// trackingPolicyRow is one inventoried policy, its document classified and
// dropped.
type trackingPolicyRow struct {
	ID          uuid.UUID       `gorm:"column:id"`
	VersionID   string          `gorm:"column:version_id"`
	Document    json.RawMessage `gorm:"column:document"`
	Attachments int             `gorm:"column:attachments"`
	LastSeenAt  time.Time       `gorm:"column:last_seen_at"`
}

func (r trackingPolicyRow) class() string {
	if len(r.Document) == 0 {
		return ""
	}
	return agentruntime.PolicyAdminClass(r.Document)
}

// trackingManagedPolicy reads the inventoried managed policy arn (current
// inventory only); nil when not inventoried.
func trackingManagedPolicy(tx *gorm.DB, ws uuid.UUID, arn string) (*trackingPolicyRow, error) {
	if arn == "" {
		return nil, nil
	}
	var rows []trackingPolicyRow
	if err := tx.Raw(`SELECT p.id, p.version_id, p.document, p.last_seen_at,
	                         (SELECT count(*) FROM cloud_policy_attachment a
	                           WHERE a.workspace_id = p.workspace_id AND a.policy_row_id = p.id) AS attachments
	                    FROM cloud_policy p
	                   WHERE p.workspace_id = ? AND p.policy_kind = 'managed' AND p.native_id = ? AND `+
		notRemovedConnectorSQL("p", "connector_id")+`
	                   ORDER BY p.last_seen_at DESC LIMIT 1`, ws, arn).Scan(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return &rows[0], nil
}

// trackingIdentityID is the inventoried role or user of e's account named
// name (current inventory); nil when not inventoried.
func trackingIdentityID(tx *gorm.DB, ws uuid.UUID, kind, name, account string) (*uuid.UUID, error) {
	if name == "" || account == "" || (kind != "role" && kind != "user") {
		return nil, nil
	}
	var ids []uuid.UUID
	if err := tx.Raw(`SELECT i.id FROM cloud_identity i
	                   WHERE i.workspace_id = ? AND i.kind = ? AND i.name = ? AND i.native_id LIKE ? AND `+
		notRemovedConnectorSQL("i", "connector_id")+` LIMIT 2`,
		ws, "iam_"+kind, name, "arn:%:iam::"+account+":"+kind+"/%").Scan(&ids).Error; err != nil {
		return nil, err
	}
	if len(ids) != 1 {
		return nil, nil
	}
	return &ids[0], nil
}

// trackingPrivilegeEnrich completes p from the current inventory and earlier
// decisions, in the decision's workspace transaction: the administrator
// class of a version made default, whether a policy is attached, what an
// inline policy replaced, and (historical) whether the grant still holds.
// Documents are classified in memory and dropped.
func trackingPrivilegeEnrich(tx *gorm.DB, ws uuid.UUID, e agentruntime.Event, p *TrackingPrivilege, historical bool) error {
	switch p.Change {
	case "policy_version_created", "policy_version_default":
		pol, err := trackingManagedPolicy(tx, ws, p.PolicyARN)
		if err != nil {
			return err
		}
		if pol != nil {
			p.Attached = "no"
			if pol.Attachments > 0 {
				p.Attached = "yes"
			}
		}
		if p.Change == "policy_version_default" && p.Admin == "unknown" && p.VersionID != "" {
			// A policy version's document never changes: the inventory's
			// copy of that version, or an earlier CreatePolicyVersion
			// decision's class, is evidence of what it grants.
			if pol != nil && pol.VersionID == p.VersionID {
				if c := pol.class(); c != "" {
					p.Admin, p.AdminBasis = c, "inventory_version"
				}
			}
			if p.Admin == "unknown" {
				var cs []string
				if err := tx.Raw(`SELECT context->'privilege'->>'admin' FROM agent_tracking_decision
				                   WHERE workspace_id = ? AND provider = ?
				                     AND context->'privilege'->>'change' = 'policy_version_created'
				                     AND context->'privilege'->>'policy_arn' = ? AND context->'privilege'->>'version_id' = ?
				                     AND context->'privilege'->>'admin_basis' = 'request_document'
				                     AND context->'privilege'->>'outcome' = 'success'
				                   ORDER BY decided_at DESC LIMIT 1`,
					ws, agentruntime.ProviderAWS, p.PolicyARN, p.VersionID).Scan(&cs).Error; err != nil {
					return err
				}
				if len(cs) == 1 && cs[0] != "" && cs[0] != "unknown" {
					p.Admin, p.AdminBasis = cs[0], "earlier_decision"
				}
			}
		}
		if historical && p.Outcome == "success" && pol != nil {
			p.OngoingExposure = "no_longer"
			if pol.VersionID == p.VersionID && pol.Attachments > 0 && trackingAdminish(pol.class()) {
				p.OngoingExposure = "still_admin"
			}
		}
	case "attach_policy":
		if p.Admin == "unknown" {
			pol, err := trackingManagedPolicy(tx, ws, p.PolicyARN)
			if err != nil {
				return err
			}
			if pol != nil && !pol.LastSeenAt.After(e.EventTime) {
				// Read before the event: the policy's default version then.
				if c := pol.class(); c != "" {
					p.Admin, p.AdminBasis = c, "inventory_version"
				}
			}
		}
		if historical && p.Outcome == "success" && trackingAdminish(p.Admin) {
			id, err := trackingIdentityID(tx, ws, p.TargetKind, p.Target, e.AccountID)
			if err != nil || id == nil {
				p.OngoingExposure = "unknown"
				return err
			}
			var n int64
			if err := tx.Raw(`SELECT count(*) FROM cloud_policy_attachment a JOIN cloud_policy p
			                      ON p.workspace_id = a.workspace_id AND p.id = a.policy_row_id
			                   WHERE a.workspace_id = ? AND a.principal_identity_id = ? AND p.native_id = ?`,
				ws, *id, p.PolicyARN).Scan(&n).Error; err != nil {
				return err
			}
			p.OngoingExposure = "no_longer"
			if n > 0 {
				p.OngoingExposure = "still_admin"
			}
		}
	case "inline_policy":
		name := e.RequestFacts[agentruntime.FactPolicyName]
		id, err := trackingIdentityID(tx, ws, p.TargetKind, p.Target, e.AccountID)
		if err != nil || id == nil || name == "" {
			if historical && p.Outcome == "success" && trackingAdminish(p.Admin) {
				p.OngoingExposure = "unknown"
			}
			return err
		}
		var rows []trackingPolicyRow
		if err := tx.Raw(`SELECT p.id, p.version_id, p.document, p.last_seen_at, 0 AS attachments FROM cloud_policy p
		                   WHERE p.workspace_id = ? AND p.policy_kind = 'inline' AND p.holder_identity_id = ? AND p.name = ?
		                   LIMIT 1`, ws, *id, name).Scan(&rows).Error; err != nil {
			return err
		}
		switch {
		case len(rows) == 0:
			p.Replaced = "new"
		case !rows[0].LastSeenAt.Before(e.EventTime):
			p.Replaced = "unknown" // read after the event: it may be the new document
		case trackingAdminish(rows[0].class()):
			p.Replaced = "admin_replaced"
		case rows[0].class() == agentruntime.PolicyAdminNone:
			p.Replaced = "restrictive_replaced"
		}
		if historical && p.Outcome == "success" && trackingAdminish(p.Admin) {
			p.OngoingExposure = "no_longer"
			if len(rows) == 1 && trackingAdminish(rows[0].class()) {
				p.OngoingExposure = "still_admin"
			}
		}
	}
	return nil
}

/* ------------------------------------------------------------------------- */
/*                        Q2: history; reads; Q4 retention                    */
/* ------------------------------------------------------------------------- */

// trackingWouldHaveAlertedSQL selects evidence rows (alias ev) whose
// persisted decision is historical and would have alerted (queue, urgent or
// immediate) had it been live. Any policy version (tracking/1 kept would_be
// too).
func trackingWouldHaveAlertedSQL(ev string) string {
	return `EXISTS (SELECT 1 FROM agent_tracking_decision d
	                 WHERE d.workspace_id = ` + ev + `.workspace_id AND d.provider = ` + ev + `.provider
	                   AND d.event_id = ` + ev + `.event_id AND d.historical
	                   AND d.context->>'would_be' IN ('queue', 'urgent', 'immediate'))`
}

// trackingPersistedMeta fills c's tracking/2 metadata from a persisted
// decision's context; an earlier version's row reads as rules-1 without a
// model, and never shows scorer_unavailable as a reason (Q3).
func (c *TrackingCandidate) trackingPersistedMeta(context []byte) {
	var m struct {
		Scoring       *TrackingScoring       `json:"scoring"`
		Mapping       *TrackingMapping       `json:"mapping"`
		Retrospective *TrackingRetrospective `json:"retrospective"`
		Privilege     *TrackingPrivilege     `json:"privilege"`
	}
	_ = json.Unmarshal(context, &m)
	// An earlier version's row: rules decided it and no model was wired.
	c.Scoring = TrackingScoring{Engine: TrackingEngine, MLStatus: TrackingMLNotConfigured}
	if m.Scoring != nil {
		c.Scoring = *m.Scoring
	}
	c.Mapping, c.Retrospective, c.Privilege = m.Mapping, m.Retrospective, m.Privilege
	kept := c.Reasons[:0:0]
	for _, r := range c.Reasons {
		if r != "scorer_unavailable" {
			kept = append(kept, r)
		}
	}
	if kept == nil {
		kept = []string{}
	}
	c.Reasons = kept
}

// trackingInterpOf is the part of a decision's context that is
// interpretation (a change writes a new revision).
func trackingInterpOf(context []byte) string {
	var m struct {
		WouldBe       string                 `json:"would_be"`
		Mapping       *TrackingMapping       `json:"mapping"`
		Retrospective *TrackingRetrospective `json:"retrospective"`
		Privilege     *TrackingPrivilege     `json:"privilege"`
	}
	_ = json.Unmarshal(context, &m)
	parts := []string{m.WouldBe}
	if m.Mapping != nil {
		parts = append(parts, m.Mapping.Status)
	}
	if m.Retrospective != nil && m.Retrospective.Severity != nil {
		parts = append(parts, *m.Retrospective.Severity)
	}
	if m.Privilege != nil {
		parts = append(parts, m.Privilege.Class, m.Privilege.EffectiveAccess, m.Privilege.OngoingExposure,
			m.Privilege.Effect, m.Privilege.SeverityBasis, m.Privilege.ConditionClass, m.Privilege.AdminCapability)
		if m.Privilege.Approval != nil {
			parts = append(parts, m.Privilege.Approval.Status, m.Privilege.Approval.Deviation)
		}
	}
	return strings.Join(parts, "|")
}

// PurgeTrackingDecisions deletes one workspace's decisions whose evidence is
// gone (Q4): a decision lives exactly as long as its event's evidence, by
// the workspace's evidence retention and record class. A decision whose
// evidence row was purged goes with it; one whose event still has evidence
// (pinned by a case, or within retention) stays; one written without an
// evidence row (a GuardDuty finding, an event the evidence sink did not
// store) is kept for its record class's retention from when it was decided.
// Cases, notes and audit history keep their own retention. An event still
// waiting for its decision (agent_tracking_work) goes with its evidence too.
func PurgeTrackingDecisions(ctx context.Context, db *gorm.DB, ws uuid.UUID, now time.Time) (int64, error) {
	var total int64
	err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		ret, err := readEvidenceRetention(tx, ws)
		if err != nil {
			return err
		}
		cut := func(class string) time.Time {
			return now.Add(-time.Duration(ret.Days[class]) * 24 * time.Hour)
		}
		for {
			res := tx.Exec(`DELETE FROM agent_tracking_decision WHERE workspace_id = ? AND id IN (
			                   SELECT d.id FROM agent_tracking_decision d
			                    WHERE d.workspace_id = ?
			                      AND NOT EXISTS (SELECT 1 FROM agent_evidence_event ev
			                                       WHERE ev.workspace_id = d.workspace_id AND ev.provider = d.provider
			                                         AND ev.event_id = d.event_id)
			                      AND (d.evidence_id IS NOT NULL
			                           OR d.decided_at < CASE coalesce(d.context->>'record_class', ?)
			                                               WHEN ? THEN ?::timestamptz WHEN ? THEN ?::timestamptz
			                                               ELSE ?::timestamptz END)
			                    LIMIT ?)`,
				ws, ws, EvidenceClassElevated,
				EvidenceClassDefault, cut(EvidenceClassDefault), EvidenceClassElevated, cut(EvidenceClassElevated),
				cut(EvidenceClassRegulated), agentEvidencePurgeBatch)
			if res.Error != nil {
				return res.Error
			}
			total += res.RowsAffected
			if res.RowsAffected < agentEvidencePurgeBatch {
				break
			}
		}
		var waiting bool
		if err := tx.Raw(`SELECT to_regclass('public.agent_tracking_work') IS NOT NULL`).Scan(&waiting).Error; err != nil || !waiting {
			return err
		}
		return tx.Exec(`DELETE FROM agent_tracking_work w WHERE w.workspace_id = ? AND w.captured_at < ?
		                   AND NOT EXISTS (SELECT 1 FROM agent_evidence_event ev WHERE ev.workspace_id = w.workspace_id
		                                      AND ev.provider = w.provider AND ev.event_id = w.event_id)`,
			ws, cut(EvidenceClassDefault)).Error
	})
	return total, err
}
