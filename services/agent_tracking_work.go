package services

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/awsevent"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/monitoring"
)

// Durable tracking decisions (migration 556, agent_tracking_work).
//
// The alert transaction marks an event as seen and commits; its shadow
// decision is written afterwards, so that nothing about it can fail or delay
// an alert. A crash, a timeout or a failed write in between used to lose the
// decision for good: the marker keeps the event from being evaluated again.
//
// What the decision needs is therefore captured in the alert transaction
// itself (a savepoint: a capture that fails rolls back alone, is logged and
// counted, and the alert stands), and removed in the transaction that writes
// the decision. RunTrackingDecisionRecovery decides what is left, from the
// captured inputs: it evaluates no detection, opens no alert, sends nothing
// and teaches no baseline. Deciding an event twice writes nothing new (the
// decision table's key and sameInterpretation).
//
// A recovered decision says so (context.recovery): when its inputs were
// captured, under which policy version, and what could not be kept. The
// policy that decides is always this build's, and the row's policy_version
// names it; a different captured version is a retrospective reading and is
// marked as one.

// agentTrackingWorkGate: migration 556. Without it decisions are written as
// before, with nothing to recover them from.
var agentTrackingWorkGate = &agentSchemaGate{head: "556", relations: []string{"agent_tracking_work"}}

const (
	// trackingWorkGrace is how long the alert sink has to write the decision
	// itself before the recovery worker takes the row.
	trackingWorkGrace = 2 * time.Minute
	// trackingWorkMaxAttempts: after this many tries the row is failed; it is
	// still tried once a day (a fix, or a passing fault, lets it through).
	trackingWorkMaxAttempts = 10
	trackingWorkFailedRetry = 24 * time.Hour
	trackingWorkBatch       = 200
	// trackingWorkMaxCapture is just under the column's limit.
	trackingWorkMaxCapture = 30 << 10
	trackingWorkEvery      = 30 * time.Second
	trackingWorkVersion    = 1
)

// Recovery bases.
const (
	// TrackingRecoveryOriginal: decided late, from the inputs of its time and
	// by the policy version of its time.
	TrackingRecoveryOriginal = "original_inputs"
	// TrackingRecoveryNewPolicy: decided late, from the inputs of its time, by
	// a later policy version.
	TrackingRecoveryNewPolicy = "original_inputs_later_policy"
)

// TrackingRecovery says how a decision that was not written with its alert
// came to be.
type TrackingRecovery struct {
	Basis          string    `json:"basis"`
	CapturedAt     time.Time `json:"captured_at"`
	CapturedPolicy string    `json:"captured_policy"`
	// InputsMissing names what the capture could not keep: policy_conditions
	// (a policy document's conditions are never stored).
	InputsMissing []string `json:"inputs_missing,omitempty"`
}

// trackingPrep is what a decision reads from memory beside the event: the
// provenance hooks' answers and the request's own privilege change, which the
// stored record cannot give back.
type trackingPrep struct {
	explained               []detect.ID
	explainedReason         string
	integrity, integrityWhy string
	own                     *TrackingOwnSetupCheck
	privilege               *TrackingPrivilege
}

// prepareTracking fills every event's prep from env (memory only). A panic in
// a hook is contained: the event is decided without that hook.
func prepareTracking(ws uuid.UUID, env *agentDetectEnv, b *trackingBatch) {
	if b == nil {
		return
	}
	for _, in := range b.events {
		if in.prep != nil {
			continue
		}
		p := &trackingPrep{}
		in.prep = p
		if in.sample {
			continue
		}
		func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[tracking] hook panic recovered: workspace=%s", ws)
				}
			}()
			if in.guardDuty == nil {
				p.privilege = trackingPrivilegeOf(in.e)
			}
			if TrackingExplains != nil && len(in.findings) > 0 {
				p.explained, p.explainedReason = TrackingExplains(env, in.e, in.findings)
			}
			if TrackingIntegrity != nil {
				p.integrity, p.integrityWhy = TrackingIntegrity(env, in.e)
			}
			if in.guardDuty == nil {
				p.own = trackingOwnSetupCheckOf(env, in.e)
			}
		}()
	}
}

// trackingCapture is agent_tracking_work.capture.
type trackingCapture struct {
	V      int             `json:"v"`
	Record json.RawMessage `json:"record"` // the redacted evidence record
	// PolicyName and PolicyDeny complete an IAM write: the inline policy's
	// name (the record leaves it out) and the class of the document's denies.
	PolicyName string          `json:"policy_name,omitempty"`
	PolicyDeny string          `json:"policy_deny,omitempty"`
	Label      string          `json:"label,omitempty"`
	Pre        *trackingPre    `json:"pre,omitempty"`
	Live       []*trackingLive `json:"live,omitempty"`
	Skipped    string          `json:"skipped,omitempty"`
	Historical bool            `json:"historical,omitempty"`
	Sample     bool            `json:"sample,omitempty"`
	GuardDuty  *uuid.UUID      `json:"guardduty,omitempty"`

	Explained       []detect.ID            `json:"explained,omitempty"`
	ExplainedReason string                 `json:"explained_reason,omitempty"`
	Integrity       string                 `json:"integrity,omitempty"`
	IntegrityReason string                 `json:"integrity_reason,omitempty"`
	OwnSetup        *TrackingOwnSetupCheck `json:"own_setup,omitempty"`
	Privilege       *TrackingPrivilege     `json:"privilege,omitempty"`

	// The aws_event/1 vector; null = unknown (NaN).
	Features []*float32 `json:"features,omitempty"`
	Bucket   string     `json:"bucket,omitempty"`

	InputsMissing []string `json:"inputs_missing,omitempty"`
}

func trackingCaptureOf(subj agentruntime.Subject, in *trackingEventIn, connectorID uuid.UUID, now time.Time) ([]byte, error) {
	body := agentruntime.NewEvidenceRecord(in.e, agentruntime.DeliveryOther, connectorID, now).Canonical()
	if body == nil {
		return nil, errors.New("record")
	}
	c := trackingCapture{V: trackingWorkVersion, Record: body, Label: subj.Label, Pre: in.pre, Live: in.live,
		Skipped: in.skipped, Historical: in.historical, Sample: in.sample, GuardDuty: in.guardDuty, Bucket: in.awsBucket,
		PolicyName: agentruntime.RedactFree(in.e.RequestFacts[agentruntime.FactPolicyName]),
		PolicyDeny: in.e.Shadow.Facts[agentruntime.FactPolicyDeny]}
	if p := in.prep; p != nil {
		c.Explained, c.ExplainedReason, c.Integrity, c.IntegrityReason = p.explained, p.explainedReason, p.integrity, p.integrityWhy
		c.OwnSetup, c.Privilege = p.own, p.privilege
		if p.privilege != nil && p.privilege.conds != nil {
			c.InputsMissing = append(c.InputsMissing, "policy_conditions")
		}
	}
	for _, f := range in.awsEvent {
		if awsevent.IsNaN(f) {
			c.Features = append(c.Features, nil)
			continue
		}
		v := f
		c.Features = append(c.Features, &v)
	}
	raw, err := json.Marshal(c)
	if err == nil && len(raw) > trackingWorkMaxCapture {
		c.Features, c.Bucket = nil, "" // metadata only; the decision does not need it
		c.InputsMissing = append(c.InputsMissing, "features")
		raw, err = json.Marshal(c)
	}
	if err == nil && len(raw) > trackingWorkMaxCapture {
		return nil, errors.New("too large")
	}
	return raw, err
}

// enqueueTrackingWork records, in the alert transaction tx, every event of b
// whose decision is still to be written. It returns nothing: a failure rolls
// back to its savepoint, is logged and counted, and leaves tx usable.
func enqueueTrackingWork(tx *gorm.DB, ws, connectorID uuid.UUID, b *trackingBatch, now time.Time) {
	if tx == nil || b == nil || !b.recoverable || len(b.events) == 0 {
		return
	}
	defer func() {
		if p := recover(); p != nil {
			log.Printf("[tracking] decision inputs not captured: workspace=%s events=%d: panic recovered", ws, len(b.events))
			monitoring.RecordTrackingDecisions("capture_failed", len(b.events))
		}
	}()
	at := now.UTC().Truncate(time.Microsecond) // as Postgres keeps it
	var rows []trackingCaptured
	for _, in := range b.events {
		raw, err := trackingCaptureOf(b.subj, in, connectorID, now)
		if err != nil {
			log.Printf("[tracking] decision inputs not captured: workspace=%s event: %s", ws, err)
			monitoring.RecordTrackingDecisions("capture_failed", 1)
			continue
		}
		rows = append(rows, trackingCaptured{in, raw})
	}
	insert := func(rows []trackingCaptured) error {
		if err := insertTrackingWork(tx, ws, connectorID, b.subj.IdentityID, rows, at); err != nil {
			return err
		}
		for _, r := range rows {
			r.in.capturedAt = &at
		}
		return nil
	}
	err := insert(rows)
	if err == nil {
		return
	}
	// One event the table refuses must not cost the others theirs.
	lost := len(rows)
	if lost > 1 {
		for _, r := range rows {
			if tx.Statement.Context.Err() != nil {
				break // the delivery's time is up: nothing more can be written
			}
			if insert([]trackingCaptured{r}) == nil {
				lost--
			}
		}
	}
	log.Printf("[tracking] decision inputs not captured: workspace=%s events=%d of %d: %s", ws, lost, len(rows), trackingErrClass(err))
	monitoring.RecordTrackingDecisions("capture_failed", lost)
}

// trackingRecoverable reports whether migrations 475 and 556 are in. It is
// asked before the alert transaction opens: a catalog read that failed inside
// it would take the alert with it.
func trackingRecoverable(db *gorm.DB) bool {
	if db == nil {
		return false
	}
	// TENANT-EXEMPT: the 475 schema check reads the Postgres catalog only.
	if ok, _ := agentTrackingDecisionGate.status(db); !ok {
		return false
	}
	// TENANT-EXEMPT: the 556 schema check reads the Postgres catalog only.
	ok, reason := agentTrackingWorkGate.status(db)
	if !ok {
		agentTrackingWorkGate.logWait("tracking decision recovery", reason)
	}
	return ok
}

// trackingCaptured is one event with the inputs of its decision.
type trackingCaptured struct {
	in  *trackingEventIn
	raw []byte
}

// insertTrackingWork writes rows under one savepoint: all of them or none.
func insertTrackingWork(tx *gorm.DB, ws, connectorID, identityID uuid.UUID, rows []trackingCaptured, at time.Time) error {
	var conn, ident *uuid.UUID
	if connectorID != uuid.Nil {
		conn = &connectorID
	}
	if identityID != uuid.Nil {
		ident = &identityID
	}
	return tx.Transaction(func(sp *gorm.DB) error {
		for rest := rows; len(rest) > 0; {
			chunk := rest[:min(len(rest), trackingInsertChunk)]
			rest = rest[len(chunk):]
			var q strings.Builder
			q.WriteString(`INSERT INTO agent_tracking_work (workspace_id, provider, event_id, connector_id, identity_id, event_time,
			        policy_version, capture, captured_at, next_attempt_at) VALUES `)
			args := make([]any, 0, len(chunk)*10)
			for i, r := range chunk {
				if i > 0 {
					q.WriteString(", ")
				}
				q.WriteString(`(?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?, ?)`)
				t := r.in.e.EventTime.UTC()
				if t.IsZero() {
					t = at
				}
				args = append(args, ws, agentruntime.ProviderAWS, r.in.e.EventID, conn, ident, t, TrackingPolicyVersion, string(r.raw), at,
					at.Add(trackingWorkGrace))
			}
			q.WriteString(` ON CONFLICT (workspace_id, provider, event_id) DO UPDATE SET connector_id = EXCLUDED.connector_id,
			        identity_id = EXCLUDED.identity_id, event_time = EXCLUDED.event_time, policy_version = EXCLUDED.policy_version,
			        capture = EXCLUDED.capture, state = 'pending', attempts = 0, last_error = '', captured_at = EXCLUDED.captured_at,
			        next_attempt_at = EXCLUDED.next_attempt_at`)
			if err := sp.Exec(q.String(), args...).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

// finishTrackingWork removes b's rows in the transaction that writes their
// decisions. A row captured again since (a later update of the same finding)
// stays: its decision is another one.
func finishTrackingWork(tx *gorm.DB, ws uuid.UUID, b *trackingBatch) error {
	var ids, ats []string
	for _, in := range b.events {
		if in.capturedAt != nil {
			ids = append(ids, in.e.EventID)
			ats = append(ats, in.capturedAt.UTC().Format(time.RFC3339Nano))
		}
	}
	if len(ids) == 0 {
		return nil
	}
	return tx.Exec(`DELETE FROM agent_tracking_work w
	                 USING unnest(?::text[], ?::timestamptz[]) AS done(event_id, captured_at)
	                 WHERE w.workspace_id = ? AND w.provider = ? AND w.event_id = done.event_id AND w.captured_at = done.captured_at`,
		pq.Array(ids), pq.Array(ats), ws, agentruntime.ProviderAWS).Error
}

// noteTrackingWorkError records why b's decisions were not written (a class,
// never the error's text); the rows stay for the recovery worker. Best
// effort, on its own context: the caller's may be what ended.
func noteTrackingWorkError(ctx context.Context, db *gorm.DB, ws uuid.UUID, b *trackingBatch, class string, now time.Time) {
	var ids []string
	for _, in := range b.events {
		if in.capturedAt != nil {
			ids = append(ids, in.e.EventID)
		}
	}
	if len(ids) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		return tx.Exec(`UPDATE agent_tracking_work SET last_error = ?,
		                       state = CASE WHEN attempts >= ? THEN 'failed' ELSE state END,
		                       next_attempt_at = CASE WHEN attempts >= ? THEN ?::timestamptz ELSE next_attempt_at END
		                 WHERE workspace_id = ? AND provider = ? AND event_id = ANY(?)`,
			truncate(class, 64), trackingWorkMaxAttempts, trackingWorkMaxAttempts, now.Add(trackingWorkFailedRetry),
			ws, agentruntime.ProviderAWS, pq.Array(ids)).Error
	}); err != nil {
		log.Printf("[tracking] decision retry not recorded: workspace=%s events=%d: %s", ws, len(ids), trackingErrClass(err))
	}
}

/* ------------------------------------------------------------------------- */
/*                                 Recovery                                   */
/* ------------------------------------------------------------------------- */

type trackingWorkRow struct {
	EventID       string     `gorm:"column:event_id"`
	ConnectorID   *uuid.UUID `gorm:"column:connector_id"`
	IdentityID    *uuid.UUID `gorm:"column:identity_id"`
	PolicyVersion string     `gorm:"column:policy_version"`
	Capture       []byte     `gorm:"column:capture"`
	CapturedAt    time.Time  `gorm:"column:captured_at"`
}

// trackingEventOfRecord is the event a capture's redacted record states, with
// the fields agentEventFromRecord leaves out.
func trackingEventOfRecord(body json.RawMessage) (agentruntime.Event, bool) {
	e, ok := agentEventFromRecord(body)
	if !ok {
		return e, false
	}
	rec := recordTarget(body)
	e.Target, e.TargetBasis, e.TargetReason, e.SourceIdentity = rec.Target, rec.TargetBasis, rec.TargetReason, rec.SourceIdentity
	if t, err := time.Parse(time.RFC3339, rec.SessionCreatedAt); err == nil {
		t = t.UTC()
		e.SessionCreatedAt = &t
	}
	return e, true
}

// event rebuilds what the alert sink held for the row.
func (r trackingWorkRow) event() (agentruntime.Subject, *trackingEventIn, error) {
	var c trackingCapture
	if err := json.Unmarshal(r.Capture, &c); err != nil || c.V != trackingWorkVersion {
		return agentruntime.Subject{}, nil, errors.New("capture unreadable")
	}
	e, ok := trackingEventOfRecord(c.Record)
	if !ok || e.EventID != r.EventID {
		return agentruntime.Subject{}, nil, errors.New("capture unreadable")
	}
	if c.PolicyName != "" {
		if e.RequestFacts == nil {
			e.RequestFacts = map[string]string{}
		}
		e.RequestFacts[agentruntime.FactPolicyName] = c.PolicyName
	}
	if c.PolicyDeny != "" {
		e.Shadow.Facts = map[string]string{agentruntime.FactPolicyDeny: c.PolicyDeny}
	}
	at := r.CapturedAt.UTC()
	in := &trackingEventIn{e: e, pre: c.Pre, live: c.Live, historical: c.Historical, skipped: c.Skipped, sample: c.Sample,
		guardDuty: c.GuardDuty, awsBucket: c.Bucket, capturedAt: &at,
		prep: &trackingPrep{explained: c.Explained, explainedReason: c.ExplainedReason, integrity: c.Integrity,
			integrityWhy: c.IntegrityReason, own: c.OwnSetup, privilege: c.Privilege},
		recovery: &TrackingRecovery{Basis: TrackingRecoveryOriginal, CapturedAt: at, CapturedPolicy: r.PolicyVersion,
			InputsMissing: c.InputsMissing}}
	if r.PolicyVersion != TrackingPolicyVersion {
		in.recovery.Basis = TrackingRecoveryNewPolicy
	}
	if len(c.Features) > 0 {
		in.awsEvent = make(awsevent.Vector, len(c.Features))
		for i, f := range c.Features {
			in.awsEvent[i] = awsevent.NaN
			if f != nil {
				in.awsEvent[i] = *f
			}
		}
	}
	subj := agentruntime.Subject{Label: c.Label}
	if r.IdentityID != nil {
		subj.IdentityID = *r.IdentityID
	}
	return subj, in, nil
}

// RecoverTrackingDecisions writes ws's decisions that are due, from their
// captured inputs, and reports how many were settled and how many failed
// again. It raises no alert. Workers may run it at once: each claims other
// rows, and a decision written twice is one row.
func RecoverTrackingDecisions(ctx context.Context, db *gorm.DB, ws uuid.UUID, now time.Time) (settled, failed int, err error) {
	now = now.UTC()
	for ctx.Err() == nil {
		var rows []trackingWorkRow
		if err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
			// The claim is a lease: attempts and the next try move on before
			// the work, so a crash here costs a wait, never the row.
			return tx.Raw(`UPDATE agent_tracking_work w SET attempts = w.attempts + 1,
			                      next_attempt_at = ?::timestamptz + least(30 * power(2, least(w.attempts, 10)), 3600) * interval '1 second'
			                 FROM (SELECT provider, event_id FROM agent_tracking_work
			                        WHERE workspace_id = ? AND next_attempt_at <= ?
			                        ORDER BY event_time, event_id LIMIT ? FOR UPDATE SKIP LOCKED) due
			                WHERE w.workspace_id = ? AND w.provider = due.provider AND w.event_id = due.event_id
			            RETURNING w.event_id, w.connector_id, w.identity_id, w.policy_version, w.capture, w.captured_at`,
				now, ws, now, trackingWorkBatch, ws).Scan(&rows).Error
		}); err != nil {
			return settled, failed, err
		}
		if len(rows) == 0 {
			return settled, failed, nil
		}
		type key struct {
			connector, identity uuid.UUID
			label               string
		}
		batches := map[key]*trackingBatch{}
		var order []key
		for _, r := range rows {
			subj, in, err := r.event()
			if err != nil {
				failed++
				b := newTrackingBatch(agentruntime.Subject{})
				at := r.CapturedAt.UTC()
				b.events = []*trackingEventIn{{e: agentruntime.Event{EventID: r.EventID}, capturedAt: &at}}
				noteTrackingWorkError(ctx, db, ws, b, "capture_unreadable", now)
				continue
			}
			k := key{identity: subj.IdentityID, label: subj.Label}
			if r.ConnectorID != nil {
				k.connector = *r.ConnectorID
			}
			b, ok := batches[k]
			if !ok {
				b = newTrackingBatch(subj)
				batches[k] = b
				order = append(order, k)
			}
			b.events = append(b.events, in)
			b.byID[in.e.EventID] = in
		}
		for _, k := range order {
			b := batches[k]
			// In event order, as the alert sink decides: a policy version made
			// default reads the class of the version created before it.
			sort.SliceStable(b.events, func(i, j int) bool { return b.events[i].e.EventTime.Before(b.events[j].e.EventTime) })
			if decideTracking(ctx, db, ws, k.connector, b, now) == nil {
				settled += len(b.events)
				continue
			}
			// One event must not hold the others back.
			for _, in := range b.events {
				one := newTrackingBatch(b.subj)
				one.events, one.byID[in.e.EventID] = []*trackingEventIn{in}, in
				if err := decideTracking(ctx, db, ws, k.connector, one, now); err != nil {
					failed++
					noteTrackingWorkError(ctx, db, ws, one, trackingErrClass(err), now)
					continue
				}
				settled++
			}
		}
		if len(rows) < trackingWorkBatch {
			return settled, failed, nil
		}
	}
	return settled, failed, ctx.Err()
}

// TrackingBacklog is what waits for a decision.
type TrackingBacklog struct {
	Pending int64      `json:"pending" gorm:"column:pending"`
	Failed  int64      `json:"failed" gorm:"column:failed"`
	Oldest  *time.Time `json:"oldest_captured_at" gorm:"column:oldest"`
}

func readTrackingBacklog(tx *gorm.DB, ws uuid.UUID) (TrackingBacklog, error) {
	var b TrackingBacklog
	err := tx.Raw(`SELECT count(*) FILTER (WHERE state = 'pending') AS pending, count(*) FILTER (WHERE state = 'failed') AS failed,
	                      min(captured_at) AS oldest FROM agent_tracking_work WHERE workspace_id = ?`, ws).Scan(&b).Error
	return b, err
}

// RunTrackingDecisionRecovery settles, every half minute until ctx ends, the
// decisions that were not written with their alerts, and publishes how many
// wait and for how long. AUTHSEC_DISABLE_TRACKING_DECISION_RECOVERY=true
// turns it off on a replica.
func RunTrackingDecisionRecovery(ctx context.Context, db *gorm.DB) {
	if os.Getenv("AUTHSEC_DISABLE_TRACKING_DECISION_RECOVERY") == "true" {
		log.Printf("[tracking] decision recovery not started: AUTHSEC_DISABLE_TRACKING_DECISION_RECOVERY=true")
		return
	}
	for {
		// TENANT-EXEMPT: the 556 schema check reads the Postgres catalog only.
		if ok, reason := agentTrackingWorkGate.status(db); !ok {
			agentTrackingWorkGate.logWait("tracking decision recovery", reason)
		} else {
			recoverAllTrackingDecisions(ctx, db)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(trackingWorkEvery):
		}
	}
}

func recoverAllTrackingDecisions(ctx context.Context, db *gorm.DB) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("[tracking] recovery: panic recovered")
		}
	}()
	wss, err := listWorkspaceIDs(ctx, db)
	if err != nil {
		log.Printf("[tracking] recovery: workspaces: %s", trackingErrClass(err))
		return
	}
	var pending, failed int64
	var oldest time.Time
	for _, ws := range wss {
		if ctx.Err() != nil {
			return
		}
		now := time.Now().UTC()
		n, bad, err := RecoverTrackingDecisions(ctx, db, ws, now)
		if err != nil {
			log.Printf("[tracking] recovery: workspace=%s: %s", ws, trackingErrClass(err))
		}
		monitoring.RecordTrackingDecisions("recovered", n)
		if n+bad > 0 {
			log.Printf("[tracking] recovery: workspace=%s settled=%d failed=%d", ws, n, bad)
		}
		var b TrackingBacklog
		if err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
			var err error
			b, err = readTrackingBacklog(tx, ws)
			return err
		}); err != nil {
			continue
		}
		pending, failed = pending+b.Pending, failed+b.Failed
		if b.Oldest != nil && (oldest.IsZero() || b.Oldest.Before(oldest)) {
			oldest = *b.Oldest
		}
	}
	age := time.Duration(0)
	if !oldest.IsZero() {
		age = time.Since(oldest)
	}
	monitoring.SetTrackingBacklog(pending, failed, age)
}
