package services

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/awsevent"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/tenancy"
)

/* agent_tracking_features.go: aws_event/1 feature vectors (wt/BRIEF-tracking-round5.md
   Agent M; AS-360..364; contract wt/SPEC-aws-event-1-features.md; the
   computation is internal/agentruntime/awsevent, the ONE function for the
   export now and for runtime inference later).

   Capture (shadow): the alert sink's identity loop calls trackingObserveAWSEvent
   right where the tracking decision reads the baseline before evaluation
   (features 0-49), and trackingCompleteAWSEvent right after
   detect.EvaluateCtx (50-64). Both are in memory, inside the alert
   transaction, add no statement to it and recover their own panics: a
   failure leaves the event without a vector and never touches alerting.
   res.crown_jewel needs the inventory: it is NaN in memory and filled by the
   decision writer, in its own workspace transaction, with the
   classification valid at the event's time (trackingCrownJewels).

   Store: agent_tracking_decision.features_aws_event (real[], NULL element =
   unknown) and features_version (migration 525), on the decision row of the
   event. A decision written before 525 or for an event the sink does not
   evaluate (GuardDuty, no principal) has none: vectors are never recomputed.

   Export: GET /agent-runtime/tracking/export?features=aws_event/1 (default
   stays tracking_features/1). References are the workspace-scoped HMAC refs
   of agent_tracking_refs.go (ws, ident, event_ref): no plain event_id_hash,
   no principal name (Q10). */

// agentTrackingFeaturesGate: migration 525. Without it the vectors are not
// written and the aws_event/1 export answers 503.
var agentTrackingFeaturesGate = &agentSchemaGate{head: "525", relations: []string{"agent_tracking_decision"},
	columns: [][2]string{{"agent_tracking_decision", "features_aws_event"}, {"agent_tracking_decision", "features_version"},
		{"agent_tracking_decision", "features_bucket"}}}

// AWSEventFeaturesVersion is the aws_event/1 contract (awsevent.Version).
const AWSEventFeaturesVersion = awsevent.Version

// TrackingExportFeatureVersions are the export's feature contracts.
var TrackingExportFeatureVersions = []string{TrackingFeaturesVersion, AWSEventFeaturesVersion}

// trackingAWSEventIn is one event's features 0-49 and bucket, captured
// before evaluation.
type trackingAWSEventIn struct {
	v      awsevent.Vector
	bucket string
}

// trackingObserveAWSEvent is features 0-49 of e and its bucket (before
// evaluation); nil on a panic (logged, never propagated into the alert
// transaction).
func trackingObserveAWSEvent(e agentruntime.Event, b *detect.Baseline, x detect.EvalContext, subj agentruntime.Subject,
	cfg detect.Config, now time.Time) (in *trackingAWSEventIn) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("[tracking] aws_event features not computed: panic recovered")
			in = nil
		}
	}()
	return &trackingAWSEventIn{v: awsevent.Observe(e, b, x, subj, cfg, now, nil), bucket: awsevent.Bucket(e, x)}
}

// trackingCompleteAWSEvent adds features 50-64 from the event's findings as
// the live pipeline acts on them (merged per detection, after the
// workspace's severities) and records the vector on the batch. rule.suppressed
// counts a suppression in force now that had started by the event's time.
func (t *trackingBatch) trackingCompleteAWSEvent(fv *trackingAWSEventIn, e agentruntime.Event, fs []detect.Finding,
	env *agentDetectEnv, identity uuid.UUID) {
	if t == nil || fv == nil || fv.v == nil {
		return
	}
	defer func() {
		if p := recover(); p != nil {
			log.Printf("[tracking] aws_event features not completed: panic recovered")
		}
	}()
	var sup func(detect.Finding) bool
	if env != nil && len(env.suppressions) > 0 {
		sup = func(f detect.Finding) bool {
			return !f.Quiet && env.suppressions.matchStarted(identity, f.Detection, e)
		}
	}
	awsevent.Complete(fv.v, e, fs, sup, env.historical(e))
	if in := t.byID[e.EventID]; in != nil {
		in.awsEvent, in.awsBucket = fv.v, fv.bucket
	}
}

// trackingOrphanAWSEvent computes the features of an event with no
// principal: an empty baseline (AuthSec keeps none for such events: learning,
// every present key new, nothing known, no denial counted before), the
// detection context of no subject, and no findings (the pipeline raises none
// for them). Shadow: a panic leaves the event without a vector.
func (t *trackingBatch) trackingOrphanAWSEvent(e agentruntime.Event, env *agentDetectEnv, cfg detect.Config, now time.Time) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("[tracking] aws_event orphan features not computed: panic recovered")
		}
	}()
	x := env.evalContext(agentruntime.Subject{}, false, false)
	fv := trackingObserveAWSEvent(e, detect.NewBaseline(time.Time{}), x, agentruntime.Subject{}, cfg, now)
	t.trackingCompleteAWSEvent(fv, e, nil, env, uuid.Nil)
}

// matchStarted is match, counting only a suppression that had started by the
// event's time (a later one is information from after the event).
func (set agentSuppressionSet) matchStarted(identity uuid.UUID, d detect.ID, e agentruntime.Event) bool {
	id := set.match(identity, d, e)
	if id == nil {
		return false
	}
	for i := range set {
		if set[i].ID == *id {
			return set[i].StartsAt != nil && !set[i].StartsAt.After(e.EventTime.UTC())
		}
	}
	return false
}

/* ------------------------------------------------------------------------- */
/*                         Crown jewels at the event                          */
/* ------------------------------------------------------------------------- */

// trackingCJ is one crown-jewel resource and when its classification was
// established (nil: not recorded).
type trackingCJ struct{ at *time.Time }

// trackingCJSet implements awsevent.CrownJewelSet over the current
// inventory's crown jewels (a removed integration's resources excluded).
type trackingCJSet map[string]trackingCJ

// CrownJewelAt: Yes when the crown-jewel classification was established at
// or before at (customer classification: classified_at; aws_tag and
// provider metadata: classification_observed_at), Unknown when it is a crown
// jewel today but that time is later or not recorded, No otherwise.
func (s trackingCJSet) CrownJewelAt(arn string, at time.Time) awsevent.Tri {
	c, ok := s[arn]
	switch {
	case !ok:
		return awsevent.No
	case c.at != nil && !c.at.After(at):
		return awsevent.Yes
	}
	return awsevent.Unknown
}

// trackingCrownJewels reads the crown jewels among arns (lower-cased) in tx.
func trackingCrownJewels(tx *gorm.DB, ws uuid.UUID, arns []string) (trackingCJSet, error) {
	set := trackingCJSet{}
	if len(arns) == 0 {
		return set, nil
	}
	var rows []struct {
		Arn          string     `gorm:"column:arn"`
		Source       string     `gorm:"column:sensitivity_source"`
		ClassifiedAt *time.Time `gorm:"column:classified_at"`
		ObservedAt   *time.Time `gorm:"column:classification_observed_at"`
	}
	if err := tx.Raw(`SELECT lower(native_id) AS arn, coalesce(sensitivity_source, '') AS sensitivity_source, classified_at,
	                         (to_jsonb(r) ->> 'classification_observed_at')::timestamptz AS classification_observed_at
	                    FROM cloud_resource r
	                   WHERE r.workspace_id = ? AND r.crown_jewel AND lower(r.native_id) = ANY(?) AND `+
		notRemovedConnectorSQL("r", "connector_id"), ws, pq.Array(arns)).Scan(&rows).Error; err != nil {
		return nil, err
	}
	for _, r := range rows {
		var at *time.Time
		switch r.Source {
		case "customer_classification":
			at = r.ClassifiedAt
		case "aws_tag", "provider_metadata":
			at = r.ObservedAt
		}
		if prev, ok := set[r.Arn]; ok && prev.at != nil && (at == nil || prev.at.Before(*at)) {
			continue // the earliest established classification of the ARN
		}
		set[r.Arn] = trackingCJ{at: at}
	}
	return set, nil
}

// trackingFillCrownJewels fills res.crown_jewel of every vector of batch
// (CrownJewelValue, the one computation) from the inventory read in tx. A
// read failure leaves it NaN and fails nothing.
func trackingFillCrownJewels(tx *gorm.DB, ws uuid.UUID, batch *trackingBatch) error {
	var arns []string
	for _, in := range batch.events {
		if in.awsEvent != nil {
			arns = append(arns, awsevent.CrownJewelCandidates(in.e)...)
		}
	}
	if len(arns) == 0 {
		return nil
	}
	var set awsevent.CrownJewelSet
	err := tx.Transaction(func(sp *gorm.DB) error { // a savepoint: a failed read never aborts the decisions
		s, err := trackingCrownJewels(sp, ws, arns)
		if err == nil {
			set = s
		}
		return err
	})
	if err != nil {
		log.Printf("[tracking] aws_event crown jewels unknown: workspace=%s: %s", ws, trackingErrClass(err))
	}
	for _, in := range batch.events {
		if in.awsEvent != nil {
			in.awsEvent[awsevent.IdxCrownJewel] = awsevent.CrownJewelValue(set, in.e)
		}
	}
	return nil
}

// trackingFeaturesLiteral is v as a Postgres real[] literal; NaN is NULL.
func trackingFeaturesLiteral(v awsevent.Vector) *string {
	if len(v) != awsevent.Dim() {
		return nil
	}
	var b strings.Builder
	b.WriteByte('{')
	for i, f := range v {
		if i > 0 {
			b.WriteByte(',')
		}
		if awsevent.IsNaN(f) {
			b.WriteString("NULL")
			continue
		}
		b.WriteString(strconv.FormatFloat(float64(f), 'g', -1, 32))
	}
	b.WriteByte('}')
	s := b.String()
	return &s
}

/* ------------------------------------------------------------------------- */
/*                                  Export                                    */
/* ------------------------------------------------------------------------- */

// AWSEventExportMeta is the aws_event/1 export's first line (Aman's
// conformance pack: v, features_version, names, names_sha256, classes, from,
// to; the rest are extra keys, none holding a name or a path).
type AWSEventExportMeta struct {
	V               int      `json:"v"`
	FeaturesVersion string   `json:"features_version"`
	Names           []string `json:"names"`
	NamesSHA256     string   `json:"names_sha256"`
	Classes         []string `json:"classes"`
	From            string   `json:"from"`
	To              string   `json:"to"`
	RefScheme       string   `json:"ref_scheme"`
	RefKeyVersion   int      `json:"ref_key_version"`
	// Sampling "all": every event of the window that has a stored vector
	// (kept_because full_inclusion when no §6.6 reason holds).
	Sampling        string `json:"sampling"`
	LabelsAvailable bool   `json:"labels_available"`
}

// AWSEventExportRow is one event's line (spec §9.3 as the conformance pack
// fixes it). ws, ident, event_id_hash are keyed references
// (agent_tracking_refs.go); run_ref is always null until trusted execution
// attribution exists.
type AWSEventExportRow struct {
	V               int        `json:"v"`
	WS              string     `json:"ws"`
	Ident           string     `json:"ident"`
	EventIDHash     string     `json:"event_id_hash"`
	EventTime       string     `json:"event_time"`
	EventSource     string     `json:"event_source"`
	EventName       string     `json:"event_name"`
	Bucket          string     `json:"bucket"`
	Level           string     `json:"level"`
	Attention       float64    `json:"attention"`
	Scorer          string     `json:"scorer"`
	ModelID         string     `json:"model_id"`
	FeaturesVersion string     `json:"features_version"`
	X               []*float64 `json:"x"`
	Label           string     `json:"label"`
	LabelSource     string     `json:"label_source"`
	AlertDetections []string   `json:"alert_detections"`
	KeptBecause     string     `json:"kept_because"`
	Historical      bool       `json:"historical"`
	RunRef          *string    `json:"run_ref"`
	Test            bool       `json:"test"`
}

// TrackingAWSEventExportReady: 475 and 525.
func (s *AgentEvidenceService) TrackingAWSEventExportReady() error {
	if err := s.TrackingExportReady(); err != nil {
		return err
	}
	// TENANT-EXEMPT: the 525 schema check reads the Postgres catalog only.
	if ok, _ := agentTrackingFeaturesGate.status(s.db); !ok {
		return govErr(http.StatusServiceUnavailable, "features_unavailable",
			"aws_event/1 feature vectors are not available yet (migration 525).", nil)
	}
	return nil
}

type awsEventExportDecision struct {
	ID         uuid.UUID  `gorm:"column:id"`
	Provider   string     `gorm:"column:provider"`
	EventID    string     `gorm:"column:event_id"`
	IdentityID *uuid.UUID `gorm:"column:identity_id"`
	EventTime  time.Time  `gorm:"column:event_time"`
	Historical bool       `gorm:"column:historical"`
	Test       bool       `gorm:"column:test"`
	Observed   []byte     `gorm:"column:observed"`
	Action     string     `gorm:"column:action"`
	Version    string     `gorm:"column:features_version"`
	Bucket     string     `gorm:"column:features_bucket"`
	Features   string     `gorm:"column:features"`
}

// TrackingExportAWSEvent writes the aws_event/1 export of [from, to) to w,
// a page (one read-only workspace transaction) at a time. The caller
// validated the range and TrackingAWSEventExportReady, and read k for ws:
// one key version for the whole export (read once, before streaming).
//
// Rows: every event of the window whose decision carries a stored vector
// (sampling "all"; events decided before 525 and GuardDuty findings have
// none and are left out). kept_because is the first §6.6 reason that holds
// (attention, finding, denied, ai_subject, sample = the real fnv32a 2% hit),
// else full_inclusion: the row is there only because every event is.
func (s *AgentEvidenceService) TrackingExportAWSEvent(ctx context.Context, ws uuid.UUID, k trackingRefKey, from, to time.Time, w io.Writer, flush func()) (int, error) {
	from, to = from.UTC(), to.UTC()
	if k.ws != ws || k.version < 1 || len(k.derived) == 0 {
		return 0, errTrackingRefKey
	}
	// TENANT-EXEMPT: the 280 schema check reads the Postgres catalog only.
	labels, _ := agentTrackingLabelGate.status(s.db)
	enc := json.NewEncoder(w)
	if err := enc.Encode(map[string]any{"meta": awsEventExportMetaOf(k, from, to, labels)}); err != nil {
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
		var rows []awsEventExportDecision
		names := map[string][2]string{}
		label := map[string]int{}
		err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
			q := `WITH page AS (
			        SELECT DISTINCT d.event_time, d.provider, d.event_id FROM agent_tracking_decision d
			         WHERE d.workspace_id = ? AND d.event_time >= ? AND d.event_time < ? AND d.features_aws_event IS NOT NULL AND ` +
				notPurgedConnectorSQL("d", "connector_id")
			args := []any{ws, from, to}
			if after != nil {
				q += ` AND (d.event_time, d.provider, d.event_id) > (?, ?, ?)`
				args = append(args, after.EventTime, after.Provider, after.EventID)
			}
			q += ` ORDER BY 1, 2, 3 LIMIT ?)
			      SELECT DISTINCT ON (d.provider, d.event_id) d.id, d.provider, d.event_id, d.identity_id, d.event_time,
			             d.historical, d.test, d.observed, coalesce(d.context->>'action', '') AS action, d.features_version,
			             d.features_bucket, array_to_json(d.features_aws_event)::text AS features
			        FROM agent_tracking_decision d
			        JOIN page p ON p.provider = d.provider AND p.event_id = d.event_id AND p.event_time = d.event_time
			       WHERE d.workspace_id = ? AND d.features_aws_event IS NOT NULL
			       ORDER BY d.provider, d.event_id, (d.policy_version = ?) DESC, d.decided_at DESC, d.revision DESC`
			args = append(args, trackingExportPage, ws, TrackingPolicyVersion)
			if err := tx.Raw(q, args...).Scan(&rows).Error; err != nil {
				return err
			}
			if len(rows) == 0 {
				return nil
			}
			oldest := rows[0].EventTime
			byProvider := map[string][]string{}
			var ids []string
			for _, r := range rows {
				byProvider[r.Provider] = append(byProvider[r.Provider], r.EventID)
				ids = append(ids, r.EventID)
				if r.EventTime.Before(oldest) {
					oldest = r.EventTime
				}
			}
			for provider, pids := range byProvider {
				var evs []struct {
					EventID     string `gorm:"column:event_id"`
					EventSource string `gorm:"column:event_source"`
					EventName   string `gorm:"column:event_name"`
				}
				if err := tx.Raw(`SELECT event_id, coalesce(event_source, '') AS event_source, coalesce(event_name, '') AS event_name
				                    FROM agent_evidence_event WHERE workspace_id = ? AND provider = ? AND event_id = ANY(?)`,
					ws, provider, pq.Array(pids)).Scan(&evs).Error; err != nil {
					return err
				}
				for _, e := range evs {
					names[provider+"|"+e.EventID] = [2]string{e.EventSource, e.EventName}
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
			row, ok := awsEventExportLine(k, wsRef, r, names[r.Provider+"|"+r.EventID], label[r.EventID])
			if !ok {
				continue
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

// awsEventExportMetaOf is the export's meta line under key k.
func awsEventExportMetaOf(k trackingRefKey, from, to time.Time, labels bool) AWSEventExportMeta {
	return AWSEventExportMeta{V: 1, FeaturesVersion: awsevent.Version, Names: awsevent.Names, NamesSHA256: awsevent.Checksum(),
		Classes: awsevent.Classes, From: from.UTC().Format(time.RFC3339), To: to.UTC().Format(time.RFC3339),
		RefScheme: TrackingExportRefScheme, RefKeyVersion: k.version, Sampling: "all", LabelsAvailable: labels}
}

// awsEventExportLine is one exported row: awsEventExportRowOf with its keyed
// references (event_id_hash of the provider event id, ident of the identity).
func awsEventExportLine(k trackingRefKey, wsRef string, r awsEventExportDecision, name [2]string, label int) (AWSEventExportRow, bool) {
	row, ok := awsEventExportRowOf(wsRef, r, name, label)
	if !ok {
		return row, false
	}
	row.EventIDHash = k.eventRef(r.EventID)
	if r.IdentityID != nil {
		row.Ident = k.identityRef(*r.IdentityID)
	}
	return row, true
}

// awsEventExportRowOf is one row without event_id_hash and ident (only the
// export sets them, from the keyed refs); ok false when the stored vector is
// not 65 values. The raw event id is read only for the keep reason's fnv32a
// sample test and never written.
func awsEventExportRowOf(wsRef string, r awsEventExportDecision, name [2]string, label int) (AWSEventExportRow, bool) {
	var x []*float64
	if err := json.Unmarshal([]byte(r.Features), &x); err != nil || len(x) != awsevent.Dim() {
		return AWSEventExportRow{}, false
	}
	v := awsevent.New()
	for i, f := range x {
		if f != nil {
			v[i] = float32(*f)
		}
	}
	sc := awsevent.Rules1(v, r.Bucket)
	row := AWSEventExportRow{V: 1, WS: wsRef, EventTime: r.EventTime.UTC().Format(time.RFC3339), EventSource: name[0],
		EventName: name[1], Bucket: r.Bucket, Level: sc.Level, Attention: sc.Attention, Scorer: awsevent.Scorer,
		ModelID: awsevent.ModelID, FeaturesVersion: r.Version, X: x, KeptBecause: awsevent.KeptBecause(v, sc.Level, r.EventID),
		Historical: r.Historical, Test: r.Test, AlertDetections: []string{}}
	if row.EventName == "" {
		// The evidence record is gone: the decision's action ("svc:Name").
		if svc, op, ok := strings.Cut(r.Action, ":"); ok {
			row.EventSource, row.EventName = svc+".amazonaws.com", op
		}
	}
	var obs trackingObserved
	_ = json.Unmarshal(r.Observed, &obs)
	seen := map[string]bool{}
	for _, l := range obs.Detections {
		if l != nil && l.AlertID != nil && !seen[l.Detection] {
			seen[l.Detection] = true
			row.AlertDetections = append(row.AlertDetections, l.Detection)
		}
	}
	sort.Strings(row.AlertDetections)
	if label > 0 && !r.Test {
		row.Label, row.LabelSource = awsevent.Classes[label-1], "alert_outcome"
	}
	return row, true
}

/* ------------------------------------------------------------------------- */
/*                             Principal lookup                               */
/* ------------------------------------------------------------------------- */

// trackingPrincipalIdentities resolves principals (an ARN, or an identity's
// name) to the identity ids the export's ident is made of, in ws: inventory
// identities of a current integration matched by ARN (case-insensitive) or
// by exact name, and, for an ARN the inventory does not hold, the stable id
// the alert sink gives that unresolved principal when a tracked decision
// carries it. Unknown principals map to no id.
// trackingUnresolvedRowLimit bounds the evidence rows one principal's
// unresolved lookup reads.
const trackingUnresolvedRowLimit = 2000

// trackingUnresolvedIdentities are the unresolved identities (the alert
// sink's derived ids, unresolvedSubject) whose decisions an ARN names (AS-398).
//
// The sink keys an unresolved principal with unresolvedPrincipalKey over the
// event: "arn:" + the session issuer (the IAM role ARN, path included, as
// CloudTrail wrote it) for an assumed role, the user ARN for an IAM user, and,
// for a record without a session issuer, the access key or the principal ARN.
// The ARN asked is matched these ways, never by a guessed name:
//   - the key the sink derives from that exact ARN;
//   - every decision whose evidence names the ARN as its session issuer or
//     its principal (case-insensitive), or, for an IAM role ARN, whose
//     evidence has no session issuer and a principal that is one of the
//     role's sessions (arn:<partition>:sts::<account>:assumed-role/<role
//     name>/..., AWS's form: role names are unique in an account, paths
//     are not part of it); each kept only when its identity is the id the
//     sink's key function derives from that evidence record.
func trackingUnresolvedIdentities(tx *gorm.DB, ws uuid.UUID, arn string) ([]uuid.UUID, error) {
	cand := []uuid.UUID{unresolvedSubject(ws, uuid.Nil, "arn:"+arn, "").IdentityID}
	sessions := assumedRolePrefixOf(arn)
	var rows []struct {
		IdentityID         uuid.UUID `gorm:"column:identity_id"`
		PrincipalType      string    `gorm:"column:principal_type"`
		PrincipalARN       string    `gorm:"column:principal_arn"`
		PrincipalAccountID string    `gorm:"column:principal_account_id"`
		AccessKeyID        string    `gorm:"column:access_key_id"`
		SessionIssuer      string    `gorm:"column:session_issuer"`
		AccountID          string    `gorm:"column:account_id"`
	}
	if err := tx.Raw(`SELECT DISTINCT d.identity_id, COALESCE(ev.body->>'principal_type', '') AS principal_type,
	                         COALESCE(ev.body->>'principal_arn', '') AS principal_arn,
	                         COALESCE(ev.body->>'principal_account_id', '') AS principal_account_id,
	                         ev.access_key_id, ev.session_issuer, ev.account_id
	                    FROM agent_tracking_decision d
	                    JOIN agent_evidence_event ev ON ev.workspace_id = d.workspace_id AND ev.id = d.evidence_id
	                   WHERE d.workspace_id = ? AND d.identity_id IS NOT NULL
	                     AND (lower(ev.session_issuer) = lower(?) OR lower(COALESCE(ev.body->>'principal_arn', '')) = lower(?)
	                          OR (? <> '' AND ev.session_issuer = ''
	                              AND left(lower(COALESCE(ev.body->>'principal_arn', '')), length(?)) = lower(?)))
	                   LIMIT ?`, ws, arn, arn, sessions, sessions, sessions, trackingUnresolvedRowLimit).Scan(&rows).Error; err != nil {
		return nil, err
	}
	for _, r := range rows {
		e := agentruntime.Event{PrincipalType: r.PrincipalType, PrincipalARN: r.PrincipalARN, PrincipalAccountID: r.PrincipalAccountID,
			AccessKeyID: r.AccessKeyID, SessionIssuerARN: r.SessionIssuer, AccountID: r.AccountID}
		key, _, ok := unresolvedPrincipalKey(e)
		if ok && unresolvedSubject(ws, uuid.Nil, key, "").IdentityID == r.IdentityID {
			cand = append(cand, r.IdentityID)
		}
	}
	var ids []uuid.UUID
	if err := tx.Raw(`SELECT DISTINCT identity_id FROM agent_tracking_decision
	                   WHERE workspace_id = ? AND identity_id = ANY(?) ORDER BY identity_id`,
		ws, pq.Array(cand)).Scan(&ids).Error; err != nil {
		return nil, err
	}
	return ids, nil
}

// assumedRolePrefixOf is the prefix of an IAM role's session ARNs
// (arn:<partition>:sts::<account>:assumed-role/<name>/), "" when arn is not
// an IAM role ARN.
func assumedRolePrefixOf(arn string) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) != 6 || !strings.EqualFold(parts[0], "arn") || !strings.EqualFold(parts[2], "iam") || parts[4] == "" ||
		!strings.HasPrefix(parts[5], "role/") {
		return ""
	}
	name := parts[5][strings.LastIndex(parts[5], "/")+1:]
	if name == "" {
		return ""
	}
	return "arn:" + parts[1] + ":sts::" + parts[4] + ":assumed-role/" + name + "/"
}

func trackingPrincipalIdentities(ctx context.Context, db *gorm.DB, ws uuid.UUID, principals []string) (map[string][]uuid.UUID, error) {
	out := map[string][]uuid.UUID{}
	err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		for _, p := range principals {
			var ids []uuid.UUID
			arn := strings.HasPrefix(strings.ToLower(p), "arn:")
			q := `SELECT i.id FROM cloud_identity i WHERE i.workspace_id = ? AND ` + notRemovedConnectorSQL("i", "connector_id")
			if arn {
				q += ` AND lower(i.native_id) = lower(?)`
			} else {
				q += ` AND i.name = ?`
			}
			if err := tx.Raw(q+` ORDER BY i.id`, ws, p).Scan(&ids).Error; err != nil {
				return err
			}
			if len(ids) == 0 && arn {
				var err error
				if ids, err = trackingUnresolvedIdentities(tx, ws, p); err != nil {
					return err
				}
			}
			out[p] = ids
		}
		return nil
	})
	return out, err
}
