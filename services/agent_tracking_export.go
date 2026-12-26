package services

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/tenancy"
)

/* agent_tracking_export.go: the training export (tracking_features/1;
   wt/BRIEF-tracking-round3.md, Agent G; AS-331..333). Read only.

   GET /agent-runtime/tracking/export?from=&to= streams one workspace's
   tracked events as NDJSON: a meta line, then one row per event (the newest
   decision of the event, of the current policy version when there is one).
   Each row carries the features x (manifest TrackingFeatureNames, documented
   in docs/tracking-features-v1.md with the checksum of the ordered names),
   the stored disposition as "baseline" OUTSIDE x (for comparison only), and
   a label derived at export time from the analysts' alert outcomes (never
   stored).

   No leakage: the features are a pure function of a NARROW input
   (trackingFeatureInput) built from what was known at the event: the event's
   evidence record, and the decision's context facts that describe the event
   (action, outcome, target, sensitivity as valid at the event's time, actor,
   privilege as the request stated it, run link, live findings). The input
   type has no field for the decision's disposition, severity, reasons,
   impact, suspicion, evidence quality, retrospective or would-be, the
   privilege class or anything read from today's inventory (attachments,
   effective access, ongoing exposure), the mapping, the scoring or any
   alert outcome; agent_tracking_export_test.go pins that.

   No identifiers: the workspace, identity and event ids leave only as keyed
   references (HMAC-SHA256 under a platform secret from Vault, derived per
   workspace; agent_tracking_refs.go, Q10); no principal name, ARN, account,
   access key, prompt, resource path, error text or token is written. The
   evidence body is read in memory, reduced to features and dropped.

   Every statement runs in tenancy.InWorkspaceRead for the token's
   workspace; another workspace's rows are never read. */

// TrackingFeaturesVersion is the feature manifest's version.
const TrackingFeaturesVersion = "tracking_features/1"

// TrackingFeatureNames is the ordered feature manifest (tracking_features/1).
// Changing it (a name, the order, a meaning) is a new version.
var TrackingFeatureNames = []string{
	// who
	"pk_assumed_role", "pk_iam_user", "pk_root", "pk_aws_service", "pk_federated", "pk_other",
	"invoked_by_aws_service", "from_console", "actor_unresolved", "ai_label_level", "automation_declared",
	"actor_action_familiar",
	// action
	"svc_iam", "svc_ssm", "svc_secretsmanager", "svc_s3", "svc_sts", "svc_bedrock", "svc_other",
	"read_only", "model_call", "secret_read", "iam_change", "logging_change",
	// outcome
	"outcome_denied", "outcome_error",
	// target and sensitivity at the event's time
	"target_known", "target_basis_level",
	"sens_verified_at_event", "sens_crown_jewel_at_event", "sens_unknown_at_event",
	// privilege change as the request stated it
	"priv_change", "priv_admin_level", "priv_potential_exposure", "priv_set_as_default",
	// the live pipeline's outcome (context only)
	"live_finding_count", "live_max_severity_rank", "live_suppressed", "live_quiet",
	"live_explained_count", "live_unexplained_count",
	// run link, history, test
	"link_strength_level", "historical", "test",
}

// TrackingExportClasses are the label classes, lowest first.
var TrackingExportClasses = []string{"routine", "notable", "suspicious"}

// TrackingFeaturesChecksum is the hex SHA-256 of the ordered names joined
// with "\n" (no trailing newline).
func TrackingFeaturesChecksum() string {
	h := sha256.Sum256([]byte(strings.Join(TrackingFeatureNames, "\n")))
	return hex.EncodeToString(h[:])
}

const (
	// trackingExportMaxRange bounds one export.
	trackingExportMaxRange = 31 * 24 * time.Hour
	// trackingExportPage is how many events one page (one transaction) reads.
	trackingExportPage = 500
)

// agentTrackingLabelGate: the alert outcome (280). Without it the export
// has no labels (meta.labels_available false).
var agentTrackingLabelGate = &agentSchemaGate{head: "280", relations: []string{"agent_alert"},
	columns: [][2]string{{"agent_alert", "outcome"}, {"agent_alert", "evidence"}}}

// ValidateTrackingExportRange checks from and to: both given, UTC, from
// before to, at most 31 days apart.
func ValidateTrackingExportRange(from, to *time.Time) error {
	if from == nil {
		return GovBadParam("from", "from is required (RFC 3339, UTC).")
	}
	if to == nil {
		return GovBadParam("to", "to is required (RFC 3339, UTC).")
	}
	for _, p := range []struct {
		name string
		t    *time.Time
	}{{"from", from}, {"to", to}} {
		if _, off := p.t.Zone(); off != 0 {
			return GovBadParam(p.name, p.name+" must be in UTC (Z).")
		}
	}
	if !to.After(*from) {
		return GovBadParam("to", "to must be after from.")
	}
	if to.Sub(*from) > trackingExportMaxRange {
		return GovBadParam("to", "An export covers at most 31 days.")
	}
	return nil
}

// TrackingExportReady reports whether the decisions table is there (475).
func (s *AgentEvidenceService) TrackingExportReady() error {
	// TENANT-EXEMPT: the 475 schema check reads the Postgres catalog only.
	if ok, _ := agentTrackingDecisionGate.status(s.db); !ok {
		return govErr(http.StatusServiceUnavailable, "decisions_unavailable",
			"Tracking decisions are not available yet (migration 475).", nil)
	}
	return nil
}

// TrackingExportMeta is the first line's object.
type TrackingExportMeta struct {
	V               int      `json:"v"`
	FeaturesVersion string   `json:"features_version"`
	Names           []string `json:"names"`
	Checksum        string   `json:"checksum"`
	Classes         []string `json:"classes"`
	From            string   `json:"from"`
	To              string   `json:"to"`
	LabelsAvailable bool     `json:"labels_available"`
	// RefScheme and RefKeyVersion name how ws, ident and event_ref were
	// made (Q10): refs are stable across exports of the same version.
	RefScheme     string `json:"ref_scheme"`
	RefKeyVersion int    `json:"ref_key_version"`
}

// TrackingExportRow is one event's line.
type TrackingExportRow struct {
	WS            string     `json:"ws"`
	Ident         string     `json:"ident"`
	EventRef      string     `json:"event_ref"`
	EventTime     string     `json:"event_time"`
	Source        string     `json:"source"`
	PolicyVersion string     `json:"policy_version"`
	Baseline      string     `json:"baseline"`
	Sampling      string     `json:"sampling"`
	Historical    bool       `json:"historical"`
	Test          bool       `json:"test"`
	X             []*float64 `json:"x"`
	Label         string     `json:"label"`
	LabelSource   string     `json:"label_source"`
}

// TrackingErrClass is a log-safe class of err: never its text.
func TrackingErrClass(err error) string { return trackingErrClass(err) }

// TrackingExportRef is a plain truncated SHA-256 of id. The export does NOT
// use it any more (Q10: references are keyed, agent_tracking_refs.go); it is
// kept only as an opaque placeholder string for callers that need one.
func TrackingExportRef(id string) string {
	h := sha256.Sum256([]byte(id))
	return hex.EncodeToString(h[:])[:12]
}

/* ------------------------------------------------------------------------- */
/*                                 Features                                   */
/* ------------------------------------------------------------------------- */

// trackingFeatureInput is everything the features may read. It must never
// gain a field for a decision output (disposition, severity, reasons,
// impact, suspicion, evidence quality, retrospective, would-be, privilege
// class, mapping, scoring), anything from today's inventory, or an alert
// outcome (agent_tracking_export_test.go).
type trackingFeatureInput struct {
	Action           string // "svc:EventName"
	EventOutcome     string // success, denied, error, reported
	TargetKnown      bool
	TargetBasis      string
	SensVerified     bool
	SensCrownJewel   bool
	SensValidAtEvent string // "true" or anything else (unknown)
	ActorClass       string // resolved, unresolved
	ActorLabel       string
	Familiarity      string // familiar, new, learning, unknown
	ExplainedCount   int
	PrivEvaluated    bool // the decision's policy parses privilege changes (tracking/2+)
	Privilege        *trackingFeaturePrivilege
	LinkStrength     string
	Live             []trackingFeatureLive
	Historical       bool
	Test             bool
	Record           *trackingFeatureRecord // nil: the evidence record is not available
}

// trackingFeaturePrivilege is the privilege change as the request stated it.
type trackingFeaturePrivilege struct {
	Change       string
	Admin        string
	SetAsDefault *bool
}

// trackingFeatureLive is one live finding: its severity after the
// workspace's settings, and what the pipeline did with it at the time.
type trackingFeatureLive struct {
	LiveSeverity string
	Quiet        bool
	Suppressed   bool
	Declared     bool
}

// trackingFeatureRecord is what the evidence record says about the event.
type trackingFeatureRecord struct {
	PrincipalKind string
	InvokedBy     bool
	FromConsole   bool
	ReadOnly      *bool
	EventType     string
	SecretRead    bool
}

// trackingFeatureContext is the subset of a decision's context the input
// reads: facts about the event, never the decision.
type trackingFeatureContext struct {
	Target struct {
		Ref   *string `json:"ref"`
		Basis string  `json:"basis"`
	} `json:"target"`
	Sensitivity struct {
		CrownJewel   bool   `json:"crown_jewel"`
		ValidAtEvent string `json:"valid_at_event"`
		Verified     bool   `json:"verified"`
	} `json:"sensitivity"`
	Actor struct {
		Class       string `json:"class"`
		Label       string `json:"label"`
		Familiarity string `json:"familiarity"`
	} `json:"actor"`
	Action      string `json:"action"`
	Outcome     string `json:"outcome"`
	ExplainedBy *struct {
		Detections []string `json:"detections"`
	} `json:"explained_by"`
	Privilege *struct {
		Change     string `json:"change"`
		Admin      string `json:"admin"`
		SetDefault *bool  `json:"set_as_default"`
	} `json:"privilege"`
	LinkStrength string `json:"link_strength"`
}

// trackingFeatureObserved is the subset of observed the input reads.
type trackingFeatureObserved struct {
	Detections []struct {
		Severity     string     `json:"severity"`
		Quiet        bool       `json:"quiet"`
		DeclaredBy   string     `json:"declared_by"`
		SuppressedBy *uuid.UUID `json:"suppressed_by"`
	} `json:"detections"`
}

// trackingExportEvidence is an event's stored evidence row, read in memory.
type trackingExportEvidence struct {
	EventID       string          `gorm:"column:event_id"`
	Source        string          `gorm:"column:source"`
	PrincipalKind string          `gorm:"column:principal_kind"`
	Body          json.RawMessage `gorm:"column:body"`
}

// trackingFeatureInputOf builds the input from a stored decision and its
// evidence (nil when gone or never stored).
func trackingFeatureInputOf(r trackingDecisionRow, ev *trackingExportEvidence) trackingFeatureInput {
	var c trackingFeatureContext
	_ = json.Unmarshal(r.Context, &c)
	var o trackingFeatureObserved
	_ = json.Unmarshal(r.Observed, &o)
	in := trackingFeatureInput{Action: c.Action, EventOutcome: c.Outcome, TargetKnown: c.Target.Ref != nil,
		TargetBasis: c.Target.Basis, SensVerified: c.Sensitivity.Verified, SensCrownJewel: c.Sensitivity.CrownJewel,
		SensValidAtEvent: c.Sensitivity.ValidAtEvent, ActorClass: c.Actor.Class, ActorLabel: c.Actor.Label,
		Familiarity: c.Actor.Familiarity, PrivEvaluated: r.PolicyVersion != "" && r.PolicyVersion != "tracking/1",
		LinkStrength: c.LinkStrength, Historical: r.Historical, Test: r.Test}
	if c.ExplainedBy != nil {
		in.ExplainedCount = len(c.ExplainedBy.Detections)
	}
	if c.Privilege != nil {
		in.Privilege = &trackingFeaturePrivilege{Change: c.Privilege.Change, Admin: c.Privilege.Admin, SetAsDefault: c.Privilege.SetDefault}
	}
	for _, d := range o.Detections {
		in.Live = append(in.Live, trackingFeatureLive{LiveSeverity: d.Severity, Quiet: d.Quiet,
			Suppressed: d.SuppressedBy != nil, Declared: d.DeclaredBy != ""})
	}
	if ev != nil {
		if e, ok := agentEventFromRecord(ev.Body); ok {
			rec := &trackingFeatureRecord{PrincipalKind: ev.PrincipalKind, InvokedBy: strings.TrimSpace(e.InvokedBy) != "",
				FromConsole: e.FromConsole, ReadOnly: e.ReadOnly, EventType: e.EventType}
			if rec.PrincipalKind == "" {
				rec.PrincipalKind = e.PrincipalType
			}
			_, rec.SecretRead = detect.SecretRead(e)
			in.Record = rec
		}
	}
	return in
}

func trackingBit(b bool) *float64 {
	v := 0.0
	if b {
		v = 1
	}
	return &v
}

func trackingNum(n float64) *float64 { return &n }

// trackingWriteName: an operation name that changes something (used only
// when the record does not state readOnly).
func trackingWriteName(name string) bool {
	for _, p := range []string{"Get", "List", "Describe", "Lookup", "Generate", "Simulate"} {
		if strings.HasPrefix(name, p) {
			return false
		}
	}
	return name != ""
}

// trackingFeatureMap computes every feature of in by name (nil: not
// established). Pure.
func trackingFeatureMap(in trackingFeatureInput) map[string]*float64 {
	m := make(map[string]*float64, len(TrackingFeatureNames))
	for _, n := range TrackingFeatureNames {
		m[n] = nil
	}
	rec := in.Record

	// Who.
	if rec != nil && rec.PrincipalKind != "" {
		k := rec.PrincipalKind
		fed := k == "FederatedUser" || k == "SAMLUser" || k == "WebIdentityUser" || k == "IdentityCenterUser"
		m["pk_assumed_role"], m["pk_iam_user"] = trackingBit(k == "AssumedRole"), trackingBit(k == "IAMUser")
		m["pk_root"], m["pk_aws_service"] = trackingBit(k == "Root"), trackingBit(k == "AWSService")
		m["pk_federated"] = trackingBit(fed)
		m["pk_other"] = trackingBit(!fed && k != "AssumedRole" && k != "IAMUser" && k != "Root" && k != "AWSService")
	}
	if rec != nil {
		m["invoked_by_aws_service"], m["from_console"] = trackingBit(rec.InvokedBy), trackingBit(rec.FromConsole)
	}
	switch in.ActorClass {
	case "resolved":
		m["actor_unresolved"] = trackingBit(false)
	case "unresolved":
		m["actor_unresolved"] = trackingBit(true)
	}
	// The label decided when the event was processed; for imported history
	// that is later than the event, so it is not established.
	if !in.Historical {
		if lv, ok := map[string]float64{AgentAlertLabelIdentity: 0, agentruntime.LabelSuggestedAgent: 1,
			agentruntime.LabelAIWorkload: 2, agentruntime.LabelAgent: 3}[in.ActorLabel]; ok {
			m["ai_label_level"] = trackingNum(lv)
		}
	}
	switch in.Familiarity {
	case "familiar":
		m["actor_action_familiar"] = trackingBit(true)
	case "new":
		m["actor_action_familiar"] = trackingBit(false)
	}

	// Action.
	svc, name, _ := strings.Cut(in.Action, ":")
	if svc != "" {
		bedrock := svc == "bedrock" || strings.HasPrefix(svc, "bedrock-")
		known := map[string]bool{"iam": true, "ssm": true, "secretsmanager": true, "s3": true, "sts": true}
		m["svc_iam"], m["svc_ssm"] = trackingBit(svc == "iam"), trackingBit(svc == "ssm")
		m["svc_secretsmanager"], m["svc_s3"] = trackingBit(svc == "secretsmanager"), trackingBit(svc == "s3")
		m["svc_sts"], m["svc_bedrock"] = trackingBit(svc == "sts"), trackingBit(bedrock)
		m["svc_other"] = trackingBit(!bedrock && !known[svc])

		e := agentruntime.Event{EventSource: svc + ".amazonaws.com", EventName: name}
		var readOnly *bool
		if rec != nil {
			e.EventType, readOnly = rec.EventType, rec.ReadOnly
		}
		m["model_call"] = trackingBit(e.IsModelCall())
		write := trackingWriteName(name)
		if readOnly != nil {
			write = !*readOnly
		}
		m["iam_change"] = trackingBit(svc == "iam" && write)
		m["logging_change"] = trackingBit(svc == "cloudtrail" && write)
	}
	if rec != nil {
		if rec.ReadOnly != nil {
			m["read_only"] = trackingBit(*rec.ReadOnly)
		}
		m["secret_read"] = trackingBit(rec.SecretRead)
	}

	// Outcome.
	switch in.EventOutcome {
	case "success", "denied", "error":
		m["outcome_denied"], m["outcome_error"] = trackingBit(in.EventOutcome == "denied"), trackingBit(in.EventOutcome == "error")
	}

	// Target and sensitivity at the event's time (Q10).
	switch in.TargetBasis {
	case "", "not_tracked":
	case "not_recorded":
		m["target_known"] = trackingBit(false)
	default:
		m["target_known"] = trackingBit(in.TargetKnown)
		if lv, ok := map[string]float64{agentruntime.TargetUnknown: 0, agentruntime.TargetFromError: 1,
			agentruntime.TargetFromRequest: 2, agentruntime.TargetFromResources: 3}[in.TargetBasis]; ok {
			m["target_basis_level"] = trackingNum(lv)
		}
	}
	valid := in.SensValidAtEvent == TrackingValidTrue
	m["sens_verified_at_event"] = trackingBit(valid && in.SensVerified)
	m["sens_crown_jewel_at_event"] = trackingBit(valid && in.SensCrownJewel)
	m["sens_unknown_at_event"] = trackingBit(!valid)

	// Privilege change, as the request stated it (never today's inventory).
	if in.PrivEvaluated {
		p := in.Privilege
		m["priv_change"] = trackingBit(p != nil)
		if p == nil {
			m["priv_potential_exposure"], m["priv_set_as_default"] = trackingBit(false), trackingBit(false)
		} else {
			// tracking/4 split "broad" into broad (administrative potential)
			// and broad_below_admin: both stay 1, as tracking_features/1 had it.
			lv, adminKnown := map[string]float64{agentruntime.PolicyAdminNone: 0, agentruntime.PolicyAdminBroad: 1,
				agentruntime.PolicyAdminBroadLimited: 1, agentruntime.PolicyAdminConditional: 2, agentruntime.PolicyAdminFull: 3}[p.Admin]
			if adminKnown {
				m["priv_admin_level"] = trackingNum(lv)
			}
			switch p.Change {
			case "policy_version_created":
				if p.SetAsDefault != nil {
					m["priv_set_as_default"] = trackingBit(*p.SetAsDefault)
					if adminKnown {
						m["priv_potential_exposure"] = trackingBit(!*p.SetAsDefault &&
							(trackingAdminish(p.Admin) || p.Admin == agentruntime.PolicyAdminBroadLimited) &&
							in.EventOutcome == "success")
					}
				}
			case "policy_version_default":
				m["priv_set_as_default"] = trackingBit(true)
				if adminKnown {
					m["priv_potential_exposure"] = trackingBit(false)
				}
			default:
				m["priv_set_as_default"] = trackingBit(false)
				if adminKnown {
					m["priv_potential_exposure"] = trackingBit(false)
				}
			}
		}
	}

	// The live pipeline's outcome at the time: context only.
	top, sup, quiet, declared := 0, false, false, false
	for _, l := range in.Live {
		top = max(top, trackingSeverityRank[l.LiveSeverity])
		sup, quiet, declared = sup || l.Suppressed, quiet || l.Quiet, declared || l.Declared
	}
	m["live_finding_count"] = trackingNum(float64(len(in.Live)))
	m["live_max_severity_rank"] = trackingNum(float64(top))
	m["live_suppressed"], m["live_quiet"] = trackingBit(sup), trackingBit(quiet)
	if len(in.Live) > 0 {
		m["automation_declared"] = trackingBit(declared)
	}
	explained := min(in.ExplainedCount, len(in.Live))
	m["live_explained_count"] = trackingNum(float64(explained))
	m["live_unexplained_count"] = trackingNum(float64(len(in.Live) - explained))

	// Run link, history, test.
	if lv, ok := map[string]float64{TrackingLinkInsufficient: 0, TrackingLinkWeak: 1,
		TrackingLinkSupporting: 2, TrackingLinkStrong: 3}[in.LinkStrength]; ok {
		m["link_strength_level"] = trackingNum(lv)
	}
	m["historical"], m["test"] = trackingBit(in.Historical), trackingBit(in.Test)
	return m
}

// trackingFeatures is x: the features in manifest order.
func trackingFeatures(in trackingFeatureInput) []*float64 {
	m := trackingFeatureMap(in)
	x := make([]*float64, len(TrackingFeatureNames))
	for i, n := range TrackingFeatureNames {
		x[i] = m[n]
	}
	return x
}

/* ------------------------------------------------------------------------- */
/*                                  Labels                                    */
/* ------------------------------------------------------------------------- */

// trackingLabelOf maps an analyst's alert outcome to a class (rank 1..3);
// 0: never a label (duplicate, not_recorded, system outcomes).
func trackingLabelOf(outcome string) int {
	switch outcome {
	case AgentAlertOutcomeTruePositive:
		return 3
	case AgentAlertOutcomeBenign:
		return 2
	case AgentAlertOutcomeFalsePositive:
		return 1
	}
	return 0
}

// trackingExportLabels is the highest label class rank (1..3) of the alerts
// citing each of ids, read in tx (both export versions). An alert cites an
// event by its evidence array's event_id and cannot be seen before its first
// event. Only analysts' resolutions label (never duplicate, not_recorded or a
// system outcome).
func trackingExportLabels(tx *gorm.DB, ws uuid.UUID, oldest time.Time, ids []string) (map[string]int, error) {
	label := map[string]int{}
	var ls []struct {
		EventID string `gorm:"column:event_id"`
		Outcome string `gorm:"column:outcome"`
	}
	if err := tx.Raw(`SELECT ref->>'event_id' AS event_id, a.outcome
	                    FROM agent_alert a, jsonb_array_elements(
	                         CASE WHEN jsonb_typeof(a.evidence) = 'array' THEN a.evidence ELSE '[]'::jsonb END) ref
	                   WHERE a.workspace_id = ? AND a.state = 'resolved'
	                     AND a.outcome IN ('true_positive', 'benign', 'false_positive')
	                     AND a.last_seen >= ? AND ref->>'event_id' = ANY(?)`,
		ws, oldest.Add(-time.Hour), pq.Array(ids)).Scan(&ls).Error; err != nil {
		return nil, err
	}
	for _, l := range ls {
		label[l.EventID] = max(label[l.EventID], trackingLabelOf(l.Outcome))
	}
	return label, nil
}

/* ------------------------------------------------------------------------- */
/*                                  Export                                    */
/* ------------------------------------------------------------------------- */

type trackingExportKey struct {
	EventTime time.Time
	Provider  string
	EventID   string
}

// TrackingExport writes the export of [from, to) to w, one page (one
// read-only workspace transaction) at a time, calling flush after each page.
// It returns the number of rows written. The caller validated the range and
// TrackingExportReady, and read k (TrackingExportRefKey) for ws.
func (s *AgentEvidenceService) TrackingExport(ctx context.Context, ws uuid.UUID, k trackingRefKey, from, to time.Time, w io.Writer, flush func()) (int, error) {
	from, to = from.UTC(), to.UTC()
	if k.ws != ws || k.version < 1 || len(k.derived) == 0 {
		return 0, errTrackingRefKey
	}
	// TENANT-EXEMPT: the 280 schema check reads the Postgres catalog only.
	labels, _ := agentTrackingLabelGate.status(s.db)
	meta := TrackingExportMeta{V: 1, FeaturesVersion: TrackingFeaturesVersion, Names: TrackingFeatureNames,
		Checksum: TrackingFeaturesChecksum(), Classes: TrackingExportClasses,
		From: from.Format(time.RFC3339), To: to.Format(time.RFC3339), LabelsAvailable: labels,
		RefScheme: TrackingExportRefScheme, RefKeyVersion: k.version}
	enc := json.NewEncoder(w)
	if err := enc.Encode(map[string]any{"meta": meta}); err != nil {
		return 0, err
	}
	if flush != nil {
		flush()
	}
	wsRef := k.workspaceRef()
	n := 0
	var after *trackingExportKey
	for {
		if err := ctx.Err(); err != nil {
			return n, err
		}
		var rows []trackingDecisionRow
		evidence := map[string]*trackingExportEvidence{}
		label := map[string]int{}
		err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
			q := `WITH page AS (
			        SELECT DISTINCT d.event_time, d.provider, d.event_id FROM agent_tracking_decision d
			         WHERE d.workspace_id = ? AND d.event_time >= ? AND d.event_time < ? AND ` +
				notPurgedConnectorSQL("d", "connector_id")
			args := []any{ws, from, to}
			if after != nil {
				q += ` AND (d.event_time, d.provider, d.event_id) > (?, ?, ?)`
				args = append(args, after.EventTime, after.Provider, after.EventID)
			}
			q += ` ORDER BY 1, 2, 3 LIMIT ?)
			      SELECT DISTINCT ON (d.provider, d.event_id) d.* FROM agent_tracking_decision d
			        JOIN page p ON p.provider = d.provider AND p.event_id = d.event_id
			       WHERE d.workspace_id = ?
			       ORDER BY d.provider, d.event_id, (d.policy_version = ?) DESC, d.decided_at DESC, d.revision DESC`
			args = append(args, trackingExportPage, ws, TrackingPolicyVersion)
			if err := tx.Raw(q, args...).Scan(&rows).Error; err != nil {
				return err
			}
			if len(rows) == 0 {
				return nil
			}
			byProvider := map[string][]string{}
			oldest := rows[0].EventTime
			var ids []string
			for _, r := range rows {
				byProvider[r.Provider] = append(byProvider[r.Provider], r.EventID)
				ids = append(ids, r.EventID)
				if r.EventTime.Before(oldest) {
					oldest = r.EventTime
				}
			}
			for provider, pids := range byProvider {
				var evs []trackingExportEvidence
				if err := tx.Raw(`SELECT event_id, source, principal_kind, body FROM agent_evidence_event
				                   WHERE workspace_id = ? AND provider = ? AND event_id = ANY(?)`,
					ws, provider, pq.Array(pids)).Scan(&evs).Error; err != nil {
					return err
				}
				for i := range evs {
					evidence[provider+"|"+evs[i].EventID] = &evs[i]
				}
			}
			if labels {
				var err error
				if label, err = trackingExportLabels(tx, ws, oldest, ids); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return n, err
		}
		if len(rows) == 0 {
			return n, nil
		}
		sort.Slice(rows, func(i, j int) bool {
			a, b := rows[i], rows[j]
			if !a.EventTime.Equal(b.EventTime) {
				return a.EventTime.Before(b.EventTime)
			}
			if a.Provider != b.Provider {
				return a.Provider < b.Provider
			}
			return a.EventID < b.EventID
		})
		for _, r := range rows {
			row := trackingExportRowOf(ws, wsRef, r, evidence[r.Provider+"|"+r.EventID], label[r.EventID])
			row.EventRef = k.eventRef(r.EventID)
			if r.IdentityID != nil {
				row.Ident = k.identityRef(*r.IdentityID)
			}
			if err := enc.Encode(row); err != nil {
				return n, err
			}
			n++
		}
		if flush != nil {
			flush()
		}
		last := rows[len(rows)-1]
		after = &trackingExportKey{EventTime: last.EventTime, Provider: last.Provider, EventID: last.EventID}
		if len(rows) < trackingExportPage {
			return n, nil
		}
	}
}

// trackingExportRowOf is one row without its event_ref and ident, which
// only TrackingExport sets, from the keyed references (Q10): this function
// never derives a reference itself. label: the highest class rank of the
// alerts citing the event (0: none). TEST rows are never labelled.
func trackingExportRowOf(_ uuid.UUID, wsRef string, r trackingDecisionRow, ev *trackingExportEvidence, label int) TrackingExportRow {
	row := TrackingExportRow{WS: wsRef, EventTime: r.EventTime.UTC().Format(time.RFC3339),
		PolicyVersion: r.PolicyVersion, Baseline: r.Disposition, Sampling: "all", Historical: r.Historical, Test: r.Test,
		X: trackingFeatures(trackingFeatureInputOf(r, ev))}
	switch {
	case ev != nil && validEvidenceSource(ev.Source):
		row.Source = ev.Source
	case len(r.EvidenceRefs) > 0 && strings.HasPrefix(r.EvidenceRefs[0], "guardduty:"):
		row.Source = "guardduty"
	default:
		row.Source = "unavailable"
	}
	if label > 0 && !r.Test {
		row.Label, row.LabelSource = TrackingExportClasses[label-1], "alert_outcome"
	}
	return row
}
