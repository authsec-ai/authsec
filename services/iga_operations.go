package services

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/tenancy"
)

// Write recovery for the IGA console (SPEC-authsec-iga-backend.md §5.4 item
// 1, SecOps batch 3 track a4, migration 300). Every create, stop, release,
// fix and approval under /api/iga/v1 -- every write route of the tier map
// (governance_tiers.go) -- accepts an Idempotency-Key header. The first
// request with a key runs and its answer is kept; a repeat with the same key
// and the same request returns that answer again without acting; the same key
// with a different request is 409 idempotency_conflict. GET
// /api/iga/v1/operations/:key returns the operation's state and result for a
// client that lost the response.
//
// DECISION A4-1 (scope): a key belongs to (workspace, actor). Another
// workspace's or another actor's key is unknown (404 on the read; on a write
// it is simply a different, new operation). The actor is the token's user id
// (sub for an automation identity). The request is the method, the request
// path with its query, and the body (canonical JSON when it parses, else the
// bytes): the same key on another route or record is a different request.
//
// DECISION A4-2 (where): the operation is taken after authentication,
// workspace resolution and the tier guard (automation, governance:remediate),
// and before the route's own permission and schema gate. A replay therefore
// answers only the actor's own earlier answer, in the workspace it was given
// in, while the key is kept.
//
// DECISION A4-3 (concurrency): a second request with a key whose first is
// still running is NOT made to wait: it gets 409 idempotency_in_progress with
// Retry-After (and GET /operations/:key reports in_progress). An operation
// still in_progress after OperationStaleAfter (longer than the server's 120 s
// request timeout plus its grace) is taken to have died with its process.
// Since L3 (DECISION L3-1) it is NOT run again: its outcome is unknown.
//
// DECISION A4-4 (which answers are kept), as amended by L3-1: every answer is
// kept as the operation's result, except
//   - 401, 403, 425 and 429 written before any external write started on the
//     request (auth, tier, the route's permission, a rate limit, or a check
//     inside a transaction the handler rolled back): "failed", and a repeat
//     with the same key and body runs again -- nothing was done;
//   - every 5xx, a panic, 408, a request that reached the server's deadline,
//     a 401/403/425/429 written after an external write started, and an
//     operation found in_progress past OperationStaleAfter: "outcome_unknown".
// A kept 4xx (400, 404, 409 ...) is replayed like a 2xx: the client fixes the
// request under a new key.
//
// DECISION L3-1 (never repeat on an unknown outcome; review of PR #114 §1.5,
// plan §5.4.1): an outcome_unknown operation is never run again under its key.
// A repeat answers 409 operation_outcome_unknown with the operation (its key
// is its id), why its outcome is unknown, and how to reconcile: read the
// operation and the record it changed (a fix's steps, a stop's state); only a
// person who has confirmed it did not apply repeats it, under a NEW key. When
// recording an answer fails after it was sent, the record is retried, then
// marked outcome_unknown; if even that fails the operation stays in_progress
// and becomes outcome_unknown once stale -- never re-run.
//
// DECISION A4-7 (secrets): an answer that carries a credential shown once
// (Cache-Control: no-store, or an action of OperationSecretActions) is never
// stored: the operation is completed with result_withheld 'secret', the read
// shows no result, and a replay answers 409 idempotency_result_not_kept. The
// client that lost such an answer rotates again under a new key. The request
// body is never stored either (only its hash).
//
// DECISION A4-5 (retention): an operation is kept OperationRetention (24 h)
// from its last change; an expired key is unknown and may be used again. The
// rows are purged lazily by the workspace's own next operation (no
// cross-workspace job). An answer larger than OperationMaxBody is not kept:
// the operation is completed, the read says result_kept false, and a replay
// answers 409 idempotency_result_not_kept (the client reads the record).

// Operation states.
const (
	OperationInProgress = "in_progress"
	OperationCompleted  = "completed"
	OperationFailed     = "failed"
	// OperationOutcomeUnknown: the handler may have acted and its answer is
	// not known (DECISION L3-1); never run again under the key.
	OperationOutcomeUnknown = "outcome_unknown"
	// Reservation states (N4, migration 365; iga_operations_reserve.go).
	// OperationReserved: POST /operations reserved the key; the write has
	// not started. OperationAbandoned: the deadline passed before the write
	// started (nothing ran), or a reconcile read that it did not apply.
	// OperationNeedsReconciliation: the write was still in flight past its
	// deadline (and its stale window); never run again, the record is read.
	// OperationReconcileFailed: reading the record could not decide it.
	OperationReserved            = "reserved"
	OperationAbandoned           = "abandoned"
	OperationNeedsReconciliation = "needs_reconciliation"
	OperationReconcileFailed     = "reconcile_failed"
)

// Why an operation's outcome is unknown (iga_operation.outcome_reason, 340).
const (
	OutcomeReasonServerError  = "server_error"
	OutcomeReasonPanic        = "panic"
	OutcomeReasonTimeout      = "timeout"
	OutcomeReasonAbandoned    = "abandoned"
	OutcomeReasonFinishFailed = "finish_failed"
	OutcomeReasonAfterWrite   = "refused_after_external_write"
	// N4 (365).
	OutcomeReasonDeadlinePassed       = "deadline_passed"
	OutcomeReasonInFlightPastDeadline = "in_flight_past_deadline"
	OutcomeReasonReconciledNotApplied = "reconciled_not_applied"
)

// Operation limits (DECISIONS A4-3, A4-5).
const (
	OperationRetention  = 24 * time.Hour
	OperationStaleAfter = 5 * time.Minute
	OperationMaxBody    = 1 << 20
	// OperationMaxRequest is the largest request body hashed for a key; a
	// larger body with a key is refused (no write of the console is near it).
	OperationMaxRequest = 1 << 20
)

// OperationsSchemaHead is the migration write recovery needs (340: the
// outcome_unknown state and outcome_reason; 365: the reservation model).
const OperationsSchemaHead = "365"

var operationsGate = &agentSchemaGate{head: OperationsSchemaHead, relations: []string{"iga_operation"},
	columns: [][2]string{{"iga_operation", "request_hash"}, {"iga_operation", "result_kept"}, {"iga_operation", "outcome_reason"},
		{"iga_operation", "deadline_at"}, {"iga_operation", "reconcile_outcome"}}}

// OperationsStatus is whether write recovery can serve (migrations 300 and
// 340 verified). Without it a write carrying Idempotency-Key is refused 503
// idempotency_unavailable (fail closed: the client asked for at-most-once and
// the server cannot give it); a write without the header runs as before.
func OperationsStatus(db *gorm.DB) (bool, string) { return operationsGate.status(db) }

// OperationsCapabilities is /capabilities' write_recovery block.
func OperationsCapabilities(db *gorm.DB) map[string]any {
	ok, reason := OperationsStatus(db)
	return map[string]any{"available": ok, "reason": nullable(reason),
		"header":           "Idempotency-Key",
		"replayed_header":  "Idempotency-Replayed",
		"read":             "/api/iga/v1/operations/{key}",
		"reserve":          "/api/iga/v1/operations",
		"list":             "/api/iga/v1/operations?mine=1",
		"deadline_seconds": map[string]int{"default": int(OperationDeadlineDefault.Seconds()), "min": int(OperationDeadlineMin.Seconds()), "max": int(OperationDeadlineMax.Seconds())},
		"states": []string{OperationReserved, OperationInProgress, OperationCompleted, OperationFailed, OperationOutcomeUnknown,
			OperationAbandoned, OperationNeedsReconciliation, OperationReconcileFailed},
		"not_yours":               OpCodeNotYours,
		"scope":                   "workspace+actor",
		"retention_seconds":       int(OperationRetention.Seconds()),
		"abandoned_after_seconds": int(OperationStaleAfter.Seconds()),
		"concurrent_duplicate":    OpCodeInProgress,
		"conflict":                OpCodeConflict,
		"outcome_unknown":         OpCodeOutcomeUnknown,
		"rerun_after":             []int{401, 403, 425, 429},
		"never_rerun":             "5xx, panic, 408, the server's deadline, in_progress past abandoned_after_seconds, needs_reconciliation, reconcile_failed",
		"routes":                  "every write route of the tier map (governance_tiers.go)",
		"not_covered":             OperationsNotCovered}
}

// OperationSecretActions are the tiered actions whose answer carries a
// credential shown once (DECISION A4-7), whether or not the handler marks it
// no-store.
var OperationSecretActions = map[string]bool{
	"agent_activity.otlp_token.create":   true,
	"agent_gateway.create":               true,
	"agent_gateway.rotate":               true,
	"agent_gateway.agent_key.issue":      true,
	"agent_gateway.agent_key.rotate":     true,
	"agent_gateway.provider_key.add":     true,
	"agent_gateway.provider_key.rotate":  true,
	"agent_evidence.azure_ingest.create": true,
	"model_provider.connect":             true,
	"model_provider.rotate":              true,
	"agent_event_stream.enable":          true,
	"agent_event_stream.rotate":          true,
	"agent_alert.siem_endpoint.create":   true,
}

// OperationsNotCovered are the /api/iga/v1 write route prefixes outside the
// tier map, so outside write recovery (DECISION A4-12): the Policy product
// (Phase 3), the GitHub integration routes and their webhook, and the Phase 2
// review queue's decisions. A request to them with Idempotency-Key runs as
// without it. Second pass: tier them (routes/a4_write_recovery_test.go pins
// the list).
//
// POST /api/iga/v1/operations (the reservation, DECISION N4-1) stays outside
// for good, not for a second pass: it reserves a key for another write and is
// idempotent by the key in its body (same key and request answers the
// reservation as it is), so write recovery around it would key a key. It is
// a write of the store, never of a governed object, so it has no tier.
var OperationsNotCovered = []string{
	"/api/iga/v1/policy/",
	"/api/iga/v1/integrations",
	"/api/iga/v1/webhooks/github/",
	"/api/iga/v1/classification-candidates/",
	"/api/iga/v1/ownership-candidates/",
	"/api/iga/v1/workloads/",
	"/api/iga/v1/operations",
}

// Why a completed operation's answer was not kept.
const (
	OperationWithheldTooLarge = "too_large"
	OperationWithheldSecret   = "secret"
	// OperationWithheldReconciled: the outcome was read from the record the
	// write changed (N4); the answer itself was never recorded.
	OperationWithheldReconciled = "reconciled"
)

// Operation error codes.
const (
	OpCodeKeyInvalid      = "idempotency_key_invalid"
	OpCodeConflict        = "idempotency_conflict"
	OpCodeInProgress      = "idempotency_in_progress"
	OpCodeResultNotKept   = "idempotency_result_not_kept"
	OpCodeUnavailable     = "idempotency_unavailable"
	OpCodeRequestTooLarge = "idempotency_request_too_large"
	// OpCodeOutcomeUnknown: the operation may have acted and its answer is
	// unknown; it is never run again under this key (DECISION L3-1).
	OpCodeOutcomeUnknown = "operation_outcome_unknown"
	// OpCodeNotYours: the key is held by another actor of the workspace
	// (DECISION N4-2): never a new operation, never that actor's answer.
	OpCodeNotYours = "operation_not_yours"
	// OpCodeAbandoned: the reservation's deadline passed before the write
	// started, or a reconcile read that the write did not apply.
	OpCodeAbandoned = "operation_abandoned"
	// OpCodeReservationsExhausted: too many live reservations for the actor.
	OpCodeReservationsExhausted = "operation_reservations_exhausted"
)

var operationKeyRe = regexp.MustCompile(`^[\x21-\x7e]{1,255}$`)

// ValidOperationKey reports whether key is a usable Idempotency-Key: 1..255
// printable ASCII characters without spaces (a UUID is the usual choice).
func ValidOperationKey(key string) bool { return operationKeyRe.MatchString(key) }

// OperationRequestHash is the request a key stands for: method, path with
// query, and the body (canonical JSON when it parses, so key order and
// whitespace do not make a retry a different request).
func OperationRequestHash(method, pathWithQuery string, body []byte) string {
	canon := bytes.TrimSpace(body)
	if len(canon) > 0 {
		var v any
		dec := json.NewDecoder(bytes.NewReader(canon))
		dec.UseNumber()
		if err := dec.Decode(&v); err == nil && !dec.More() {
			if b, err := json.Marshal(v); err == nil {
				canon = b
			}
		}
	}
	h := sha256.New()
	fmt.Fprintf(h, "%s %s\n", method, pathWithQuery)
	h.Write(canon)
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// OperationKeptStatus reports whether an answer with status is kept as the
// operation's result (DECISION A4-4); false means it is not (failed or
// outcome_unknown: OperationOutcomeOf decides).
func OperationKeptStatus(status int) bool {
	switch {
	case status >= 500:
		return false
	case status == http.StatusUnauthorized, status == http.StatusForbidden, status == http.StatusRequestTimeout,
		status == http.StatusTooEarly, status == http.StatusTooManyRequests:
		return false
	}
	return true
}

// OperationEnd is how a run operation's request ended.
type OperationEnd struct {
	Status int
	// Panicked: the handler panicked (the recovery middleware answers 500).
	Panicked bool
	// Expired: the request reached the server's deadline (opsafety).
	Expired bool
	// ExternalWrite: an external write was started on the request.
	ExternalWrite bool
}

// OperationOutcomeOf is the state an ended run leaves the operation in, and
// why when outcome_unknown (DECISIONS A4-4, L3-1).
func OperationOutcomeOf(e OperationEnd) (state, reason string) {
	switch {
	case e.Panicked:
		return OperationOutcomeUnknown, OutcomeReasonPanic
	case e.Expired || e.Status == http.StatusRequestTimeout:
		return OperationOutcomeUnknown, OutcomeReasonTimeout
	case e.Status >= 500:
		return OperationOutcomeUnknown, OutcomeReasonServerError
	case !OperationKeptStatus(e.Status):
		// 401, 403, 425, 429: a refusal; re-runnable only when nothing was
		// written outside AuthSec before it.
		if e.ExternalWrite {
			return OperationOutcomeUnknown, OutcomeReasonAfterWrite
		}
		return OperationFailed, ""
	}
	return OperationCompleted, ""
}

// Operation is one kept write (iga_operation, 300).
type Operation struct {
	WorkspaceID         uuid.UUID `gorm:"column:workspace_id" json:"-"`
	Actor               string    `gorm:"column:actor" json:"-"`
	Key                 string    `gorm:"column:idempotency_key" json:"key"`
	Method              string    `gorm:"column:method" json:"method"`
	Route               string    `gorm:"column:route" json:"route"`
	Path                string    `gorm:"column:path" json:"path"`
	Action              string    `gorm:"column:action" json:"action"`
	RequestHash         string    `gorm:"column:request_hash" json:"-"`
	State               string    `gorm:"column:state" json:"state"`
	Attempts            int       `gorm:"column:attempts" json:"attempts"`
	ResponseStatus      *int      `gorm:"column:response_status" json:"response_status"`
	ResponseContentType string    `gorm:"column:response_content_type" json:"-"`
	ResponseBody        []byte    `gorm:"column:response_body" json:"-"`
	ResultKept          bool      `gorm:"column:result_kept" json:"result_kept"`
	// ResultWithheld: why a completed answer was not kept ("" kept or not
	// completed, too_large, secret).
	ResultWithheld string `gorm:"column:result_withheld" json:"result_withheld"`
	// OutcomeReason: why the outcome is unknown ("" otherwise; 340).
	OutcomeReason string     `gorm:"column:outcome_reason" json:"outcome_reason"`
	CreatedAt     time.Time  `gorm:"column:created_at" json:"created_at"`
	StartedAt     time.Time  `gorm:"column:started_at" json:"started_at"`
	CompletedAt   *time.Time `gorm:"column:completed_at" json:"completed_at"`
	ExpiresAt     time.Time  `gorm:"column:expires_at" json:"expires_at"`
	// Reservation (N4, 365): when the key was reserved (null: header-only)
	// and the deadline the write had to start by.
	ReservedAt *time.Time `gorm:"column:reserved_at" json:"reserved_at"`
	DeadlineAt *time.Time `gorm:"column:deadline_at" json:"deadline_at"`
	// Reconcile of a needs_reconciliation operation (365).
	ReconcileOutcome  string     `gorm:"column:reconcile_outcome" json:"reconcile_outcome"`
	ReconcileError    string     `gorm:"column:reconcile_error" json:"reconcile_error"`
	ReconcileAttempts int        `gorm:"column:reconcile_attempts" json:"reconcile_attempts"`
	ReconciledAt      *time.Time `gorm:"column:reconciled_at" json:"reconciled_at"`
}

// OperationView is the GET /operations/:key answer's data.
type OperationView struct {
	Operation
	// Abandoned: in_progress past OperationStaleAfter. Since L3 its state
	// reads outcome_unknown and a repeat is refused (409
	// operation_outcome_unknown), never run again.
	Abandoned bool `json:"abandoned"`
	// Reserved: the key was reserved by POST /operations (N4).
	Reserved bool `json:"reserved"`
	// Rerun is what a repeat under the key does: starts_on_first_write
	// (reserved), runs_again (failed), replayed (completed), in_progress,
	// or never (abandoned, outcome_unknown, needs_reconciliation,
	// reconcile_failed: use a new key once the record is read).
	Rerun string `json:"rerun"`
	// Result is the kept answer's JSON body (null when none was kept, or it
	// was not JSON).
	Result json.RawMessage `json:"result"`
}

// OperationBegin is what a request with a key may do.
type OperationBegin struct {
	// Run: the caller owns the operation and runs the handler.
	Run bool
	// Replay: the kept answer, answered as is.
	Replay *Operation
	// Err: a GovError to answer (conflict, in progress, result not kept).
	Err error
}

// IGAOperations is the store over iga_operation.
type IGAOperations struct{ db *gorm.DB }

// NewIGAOperations builds the store.
func NewIGAOperations(db *gorm.DB) *IGAOperations { return &IGAOperations{db: db} }

// Status is OperationsStatus over the store's database.
// TENANT-EXEMPT: not a statement here: the schema gate reads the Postgres catalog only.
func (s *IGAOperations) Status() (bool, string) { return OperationsStatus(s.db) }

const operationCols = `workspace_id, actor, idempotency_key, method, route, path, action, request_hash, state, attempts,
	response_status, response_content_type, response_body, result_kept, result_withheld, outcome_reason, created_at, started_at, completed_at, expires_at,
	reserved_at, deadline_at, reconcile_outcome, reconcile_error, reconcile_attempts, reconciled_at`

// operationKeyLock serialises every use of one key in a workspace (any
// actor), so the "held by another actor" check (DECISION N4-2) and the insert
// cannot interleave. A transaction-scoped advisory lock: released at commit.
func operationKeyLock(tx *gorm.DB, ws uuid.UUID, key string) error {
	return tx.Exec(`SELECT pg_advisory_xact_lock(hashtextextended('iga_operation/' || ?::text || '/' || ?::text, 0))`, ws.String(), key).Error
}

// operationPurge is the lazy retention (DECISION A4-5): a handful of this
// workspace's expired operations, and this key's own if it expired.
func operationPurge(tx *gorm.DB, ws uuid.UUID, actor, key string) error {
	if err := tx.Exec(`DELETE FROM iga_operation WHERE workspace_id = ? AND (actor, idempotency_key) IN (
		SELECT actor, idempotency_key FROM iga_operation WHERE workspace_id = ? AND expires_at < now() LIMIT 50)`, ws, ws).Error; err != nil {
		return err
	}
	return tx.Exec(`DELETE FROM iga_operation WHERE workspace_id = ? AND actor = ? AND idempotency_key = ? AND expires_at < now()`,
		ws, actor, key).Error
}

// operationHeldByOther reports whether another actor of the workspace holds
// a live operation under key (DECISION N4-2).
func operationHeldByOther(tx *gorm.DB, ws uuid.UUID, actor, key string) (bool, error) {
	var n int64
	err := tx.Raw(`SELECT count(*) FROM iga_operation WHERE workspace_id = ? AND idempotency_key = ? AND actor <> ? AND expires_at >= now()`,
		ws, key, actor).Scan(&n).Error
	return n > 0, err
}

// OperationNotYoursError is the 403 for a key another actor of the workspace
// holds (DECISION N4-2). It names nothing of that operation.
func OperationNotYoursError(key string) error {
	return NewGovError(http.StatusForbidden, OpCodeNotYours,
		"This Idempotency-Key belongs to another person's operation in this workspace. Use a key of your own.",
		map[string]any{"key": key})
}

// OperationEffectiveState is the state an operation reads as at now: a
// reserved key past its deadline is abandoned; a reserved operation still in
// flight past its deadline and its stale window needs reconciliation; a
// header-only operation in flight past its stale window is outcome_unknown
// (DECISIONS L3-1, N4-3). Otherwise the stored state.
func OperationEffectiveState(op *Operation, now time.Time) (state, reason string) {
	switch op.State {
	case OperationReserved:
		if op.DeadlineAt != nil && now.After(*op.DeadlineAt) {
			return OperationAbandoned, OutcomeReasonDeadlinePassed
		}
	case OperationInProgress:
		stale := now.Sub(op.StartedAt) > OperationStaleAfter
		if op.DeadlineAt != nil {
			if stale && now.After(*op.DeadlineAt) {
				return OperationNeedsReconciliation, OutcomeReasonInFlightPastDeadline
			}
			return op.State, op.OutcomeReason
		}
		if stale {
			return OperationOutcomeUnknown, OutcomeReasonAbandoned
		}
	}
	return op.State, op.OutcomeReason
}

// operationSettle stores the effective state of op when it moved (lazily,
// as the worker would), and sets it on op.
func operationSettle(tx *gorm.DB, ws uuid.UUID, op *Operation, now time.Time) error {
	state, reason := OperationEffectiveState(op, now)
	if state == op.State {
		return nil
	}
	if err := tx.Exec(`UPDATE iga_operation SET state = ?, outcome_reason = ?, completed_at = COALESCE(completed_at, now()),
		expires_at = GREATEST(expires_at, now() + make_interval(secs => ?))
		WHERE workspace_id = ? AND actor = ? AND idempotency_key = ? AND state = ?`,
		state, reason, OperationRetention.Seconds(), ws, op.Actor, op.Key, op.State).Error; err != nil {
		return err
	}
	op.State, op.OutcomeReason = state, reason
	return nil
}

// Begin takes the operation (ws, actor, key) for a request, or says why not.
func (s *IGAOperations) Begin(ctx context.Context, ws uuid.UUID, actor, key, method, route, path, action, hash string) (OperationBegin, error) {
	var out OperationBegin
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		if err := operationKeyLock(tx, ws, key); err != nil {
			return err
		}
		if err := operationPurge(tx, ws, actor, key); err != nil {
			return err
		}
		var prior Operation
		if err := tx.Raw(`SELECT `+operationCols+` FROM iga_operation
			WHERE workspace_id = ? AND actor = ? AND idempotency_key = ? FOR UPDATE`, ws, actor, key).Scan(&prior).Error; err != nil {
			return err
		}
		if prior.Key == "" {
			// Another actor's key is refused, never a new operation
			// (DECISION N4-2; before N4 it simply started one).
			other, err := operationHeldByOther(tx, ws, actor, key)
			if err != nil {
				return err
			}
			if other {
				out.Err = OperationNotYoursError(key)
				return nil
			}
			res := tx.Exec(`INSERT INTO iga_operation (workspace_id, actor, idempotency_key, method, route, path, action, request_hash, state, expires_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'in_progress', now() + make_interval(secs => ?))
				ON CONFLICT (workspace_id, actor, idempotency_key) DO NOTHING`,
				ws, actor, key, method, route, truncate(path, 2048), action, hash, OperationRetention.Seconds())
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 1 {
				out.Run = true
				return nil
			}
			// Taken between the read and the insert (not under the key
			// lock): this request is told to retry.
			out.Err = operationInProgress(key)
			return nil
		}
		if prior.RequestHash != hash {
			out.Err = NewGovError(http.StatusConflict, OpCodeConflict,
				"This Idempotency-Key was used for a different request (route or body). Use a new key for a new request.",
				map[string]any{"key": key, "route": prior.Route, "path": prior.Path})
			return nil
		}
		if err := operationSettle(tx, ws, &prior, time.Now()); err != nil {
			return err
		}
		switch prior.State {
		case OperationReserved:
			// The write starts under its reservation (DECISION N4-1).
			res := tx.Exec(`UPDATE iga_operation SET state = 'in_progress', started_at = now(), route = ?, path = ?, action = ?
				WHERE workspace_id = ? AND actor = ? AND idempotency_key = ? AND state = 'reserved'`,
				truncate(route, 512), truncate(path, 2048), action, ws, actor, key)
			if res.Error != nil {
				return res.Error
			}
			out.Run = res.RowsAffected == 1
			if !out.Run {
				out.Err = operationInProgress(key)
			}
			return nil
		case OperationAbandoned:
			out.Err = OperationAbandonedError(&prior)
			return nil
		case OperationCompleted:
			if prior.ResultKept {
				out.Replay = &prior
				return nil
			}
			msg := "This operation completed but its answer was too large to keep; read the record it changed."
			switch prior.ResultWithheld {
			case OperationWithheldSecret:
				msg = "This operation completed; its answer carried a secret shown once and is never kept. Read the record, or repeat the action under a new key."
			case OperationWithheldReconciled:
				msg = "This operation applied (read from the record it changed); its answer was never recorded. Read the record."
			}
			out.Err = NewGovError(http.StatusConflict, OpCodeResultNotKept, msg,
				map[string]any{"key": key, "response_status": prior.ResponseStatus, "path": prior.Path,
					"withheld": prior.ResultWithheld})
			return nil
		case OperationInProgress:
			out.Err = operationInProgress(key)
			return nil
		case OperationOutcomeUnknown, OperationNeedsReconciliation, OperationReconcileFailed:
			// The outcome is unknown: never run again (DECISIONS L3-1, N4-3).
			out.Err = OperationOutcomeUnknownError(&prior)
			return nil
		}
		// failed (a refusal before anything was written): run again.
		if err := tx.Exec(`UPDATE iga_operation SET state = 'in_progress', attempts = attempts + 1, started_at = now(),
			response_status = NULL, response_content_type = '', response_body = NULL, result_kept = false, result_withheld = '', outcome_reason = '', completed_at = NULL,
			expires_at = GREATEST(expires_at, now() + make_interval(secs => ?))
			WHERE workspace_id = ? AND actor = ? AND idempotency_key = ? AND state = 'failed'`, OperationRetention.Seconds(), ws, actor, key).Error; err != nil {
			return err
		}
		out.Run = true
		return nil
	})
	return out, err
}

// OperationAbandonedError is the 409 a write under an abandoned reservation
// gets: nothing ran under the key; repeat under a new key.
func OperationAbandonedError(op *Operation) error {
	msg := "This reservation's deadline passed before the write started: nothing ran under this key. Reserve a new key and repeat."
	if op.OutcomeReason == OutcomeReasonReconciledNotApplied {
		msg = "Reading the record this write changes showed it did not apply: nothing will run under this key. Repeat under a new key."
	}
	return NewGovError(http.StatusConflict, OpCodeAbandoned, msg,
		map[string]any{"key": op.Key, "operation_id": op.Key, "reason": op.OutcomeReason, "deadline_at": op.DeadlineAt})
}

// OperationOutcomeUnknownError is the 409 a repeat of an outcome_unknown
// operation gets (DECISION L3-1): the operation, why, and how to reconcile.
// Since N4 also for needs_reconciliation and reconcile_failed (DECISION
// N4-3): operation.state is the operation's own state.
func OperationOutcomeUnknownError(op *Operation) error {
	return NewGovError(http.StatusConflict, OpCodeOutcomeUnknown,
		"This operation may have acted and its outcome is not known, so it is not run again under this key. "+
			"Read the operation and the record it changed; repeat it under a new key only once you have confirmed it did not apply.",
		map[string]any{"key": op.Key, "operation_id": op.Key,
			"operation": map[string]any{"key": op.Key, "method": op.Method, "route": op.Route, "path": op.Path, "action": op.Action,
				"state": op.State, "reason": op.OutcomeReason, "response_status": op.ResponseStatus,
				"attempts": op.Attempts, "started_at": op.StartedAt},
			"reconcile": map[string]any{
				"read":   "/api/iga/v1/operations/" + op.Key,
				"record": op.Path,
				"hint":   "Read the record at `record` (a fix lists each step's state, a stop its effect): it shows whether the change applied. Repeat only under a new Idempotency-Key.",
			}})
}

func operationInProgress(key string) error {
	return NewGovError(http.StatusConflict, OpCodeInProgress,
		"A request with this Idempotency-Key is still running; retry shortly or read GET /api/iga/v1/operations/{key}.",
		map[string]any{"key": key, "retry_after_seconds": 1})
}

// Finish records the answer of a run operation: kept (completed), failed
// (a refusal before anything was written) or outcome_unknown, per DECISIONS
// A4-4 and L3-1.
// tooLarge: the answer exceeded OperationMaxBody and body is not all of it.
// secret: the answer carries a credential shown once (DECISION A4-7).
func (s *IGAOperations) Finish(ctx context.Context, ws uuid.UUID, actor, key string, end OperationEnd, contentType string, body []byte, tooLarge, secret bool) error {
	state, reason := OperationOutcomeOf(end)
	withheld := ""
	if state == OperationCompleted {
		switch {
		case secret:
			withheld = OperationWithheldSecret
		case tooLarge || len(body) > OperationMaxBody:
			withheld = OperationWithheldTooLarge
		}
	}
	kept := state == OperationCompleted && withheld == ""
	var stored []byte
	if kept {
		stored = body
		if stored == nil {
			stored = []byte{}
		}
	}
	var status any
	if end.Status >= 100 && end.Status <= 599 {
		status = end.Status
	}
	return tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		return tx.Exec(`UPDATE iga_operation SET state = ?, response_status = ?, response_content_type = ?, response_body = ?,
			result_kept = ?, result_withheld = ?, outcome_reason = ?, completed_at = now(), expires_at = now() + make_interval(secs => ?)
			WHERE workspace_id = ? AND actor = ? AND idempotency_key = ? AND state IN ('in_progress', 'needs_reconciliation')`,
			state, status, truncate(contentType, 128), stored, kept, withheld, reason, OperationRetention.Seconds(), ws, actor, key).Error
	})
}

// MarkUnknown records an in_progress operation as outcome_unknown (its answer
// could not be recorded; DECISION L3-1).
func (s *IGAOperations) MarkUnknown(ctx context.Context, ws uuid.UUID, actor, key, reason string) error {
	return tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		return tx.Exec(`UPDATE iga_operation SET state = 'outcome_unknown', outcome_reason = ?, result_kept = false, response_body = NULL,
			completed_at = now(), expires_at = now() + make_interval(secs => ?)
			WHERE workspace_id = ? AND actor = ? AND idempotency_key = ? AND state = 'in_progress'`,
			reason, OperationRetention.Seconds(), ws, actor, key).Error
	})
}

// ErrOperationNotFound: no live operation of this workspace and actor has
// the key (another workspace's or actor's, expired, or never used).
var ErrOperationNotFound = errors.New("operation not found")

// ErrOperationNotYours: the key is held by another actor of the workspace
// (DECISION N4-2: 403 operation_not_yours; another workspace's is 404).
var ErrOperationNotYours = errors.New("operation not yours")

// Get reads one operation of (ws, actor). A live operation of another actor
// of ws under the key is ErrOperationNotYours; nothing of it is returned.
func (s *IGAOperations) Get(ctx context.Context, ws uuid.UUID, actor, key string) (*OperationView, error) {
	var op Operation
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		// The caller's own first (two actors may hold one key from before
		// N4).
		return tx.Raw(`SELECT `+operationCols+` FROM iga_operation
			WHERE workspace_id = ? AND idempotency_key = ? AND expires_at >= now()
			ORDER BY (actor = ?) DESC LIMIT 1`, ws, key, actor).Scan(&op).Error
	})
	if err != nil {
		return nil, err
	}
	if op.Key == "" {
		return nil, ErrOperationNotFound
	}
	if op.Actor != actor {
		return nil, ErrOperationNotYours
	}
	return operationViewOf(op, time.Now(), true), nil
}

// operationViewOf is op as the API shows it at now: its effective state
// (OperationEffectiveState) and, when withResult, its kept JSON answer.
func operationViewOf(op Operation, now time.Time, withResult bool) *OperationView {
	v := &OperationView{Operation: op, Result: json.RawMessage("null")}
	if state, reason := OperationEffectiveState(&op, now); state != op.State {
		// What a repeat (or the worker) would find (DECISIONS L3-1, N4-3).
		v.Abandoned = op.DeadlineAt == nil && state == OperationOutcomeUnknown
		v.State, v.OutcomeReason = state, reason
	}
	v.Reserved = op.ReservedAt != nil
	switch v.State {
	case OperationReserved:
		v.Rerun = "starts_on_first_write"
	case OperationFailed:
		v.Rerun = "runs_again"
	case OperationCompleted:
		v.Rerun = "replayed"
	case OperationInProgress:
		v.Rerun = "in_progress"
	default:
		v.Rerun = "never"
	}
	if withResult && op.ResultKept && len(op.ResponseBody) > 0 && json.Valid(op.ResponseBody) {
		v.Result = json.RawMessage(op.ResponseBody)
	}
	return v
}
