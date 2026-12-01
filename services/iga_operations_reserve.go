package services

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/tenancy"
)

// The reservation model of write recovery (PR #114 review §2 "Write recovery
// and console contracts"; SPEC-authsec-iga-backend.md §5.4 item 1; N4,
// migration 365). iga_operations.go holds the header-only rules (DECISIONS
// A4-1..A4-12, L3-1), which are unchanged for a client that does not reserve.
//
//	reserved --write starts--> in_progress --> completed | failed | outcome_unknown
//	reserved --deadline passes, no write--> abandoned
//	in_progress --past deadline and stale window--> needs_reconciliation
//	needs_reconciliation --reconcile: applied--> completed (result_withheld reconciled)
//	needs_reconciliation --reconcile: not applied--> abandoned (reconciled_not_applied)
//	needs_reconciliation --reconcile cannot decide / keeps failing--> reconcile_failed
//
// DECISION N4-1 (reserve): POST /api/iga/v1/operations {key?, method, path,
// body?, deadline_seconds?} reserves the key for the caller (workspace +
// actor, A4-1) with the intended request -- its hash is computed exactly as
// a write's (OperationRequestHash over method, path with query and the body)
// -- and a deadline (default 5 min, 10 s .. 1 h). The write is then sent with
// Idempotency-Key = key; it starts only while the reservation is live and
// only for the same request (else 409 idempotency_conflict). Reserving again
// with the same key and request answers the operation as it is (200; 201
// when this call reserved it). At most OperationMaxLiveReservations live
// reservations per actor (429 operation_reservations_exhausted). The
// reserved path is not matched against the router: a key reserved for a path
// no tiered write serves is simply abandoned at its deadline.
//
// DECISION N4-2 (another actor's key): a key held by another actor of the
// same workspace is 403 operation_not_yours -- on a write (never a new
// operation), on a reservation, and on GET /operations/:key (the reviewer's
// rule; before N4 a write started a new operation and the read was 404). The
// answer names nothing of that operation. Another workspace's key stays
// unknown (404 on the read; a write in workspace B with A's key is B's own
// operation): workspace isolation is unchanged. Every use of a key takes a
// transaction advisory lock on (workspace, key), so the check and the insert
// cannot interleave.
//
// DECISION N4-3 (deadline and in-flight): a reservation's deadline bounds
// when its write may START. A write still in_progress after its deadline is
// moved to needs_reconciliation only once it is also past
// OperationStaleAfter from its start (longer than the server's 120 s timeout
// plus its grace, L3-2), so a write that started just before its deadline is
// never declared lost while it can still be running. needs_reconciliation is
// never run again (as outcome_unknown, L3-1); a repeat is 409
// operation_outcome_unknown with operation.state needs_reconciliation. An
// answer recorded late (the handler finished after all) still lands and
// replaces needs_reconciliation with the real outcome.
//
// DECISION N4-4 (reconcile): the worker reconciles a needs_reconciliation
// operation by reading the record its route changes, through a reconciler
// registered for the route (RegisterOperationReconciler): applied ->
// completed with result_withheld 'reconciled' (the answer is unknown, the
// effect is not); not applied -> abandoned with reason
// reconciled_not_applied (nothing will run under the key; the client repeats
// under a new key); cannot decide, or OperationReconcileMaxAttempts errors ->
// reconcile_failed with reconcile_error (a person reads the record; never run
// again). A route without a reconciler stays needs_reconciliation (the 409's
// reconcile hint names the record). Built in: a containment release and a fix
// apply, the two writes whose record shows on its own whether the request
// was accepted (a release request or the containment's release, a fix's
// apply_requested_at); every other route is left to a person.
//
// DECISION N4-5 (the worker): RunOperationReservationWorker sweeps each
// workspace every OperationSweepEvery in that workspace's own transaction
// (AUTHSEC_DISABLE_OPERATION_WORKER=true turns it off; reads and repeats
// still settle lazily, so the states hold without it).
//
// DECISION N4-6 (?mine=1): GET /api/iga/v1/operations?mine=1 lists the
// caller's own live operations in the workspace, newest first, with their
// effective states and without their answers (GET /operations/:key has the
// answer), paginated by an opaque cursor (limit 1..100, default 50). mine=1 is
// required: there is no listing of other actors' operations.

// Reservation limits (DECISIONS N4-1, N4-4, N4-5).
const (
	OperationDeadlineDefault      = 5 * time.Minute
	OperationDeadlineMin          = 10 * time.Second
	OperationDeadlineMax          = time.Hour
	OperationMaxLiveReservations  = 500
	OperationReconcileMaxAttempts = 3
	OperationSweepEvery           = 30 * time.Second
)

// Reconcile outcomes (iga_operation.reconcile_outcome, 365).
const (
	OperationReconcileApplied    = "applied"
	OperationReconcileNotApplied = "not_applied"
	// OperationReconcileUnknown: the record cannot tell (never stored as an
	// outcome: the operation becomes reconcile_failed).
	OperationReconcileUnknown = "unknown"
)

// OperationReserveRequest is POST /operations' body.
type OperationReserveRequest struct {
	Key             string          `json:"key"`
	Method          string          `json:"method"`
	Path            string          `json:"path"`
	Body            json.RawMessage `json:"body"`
	DeadlineSeconds *int            `json:"deadline_seconds"`
}

// Reserve reserves a key for (ws, actor) (DECISION N4-1). created is true
// when this call reserved it; false when the same reservation (or its
// operation) already existed and is returned as it is.
func (s *IGAOperations) Reserve(ctx context.Context, ws uuid.UUID, actor string, req OperationReserveRequest) (*OperationView, bool, error) {
	key := strings.TrimSpace(req.Key)
	if key == "" {
		key = uuid.NewString()
	}
	if !ValidOperationKey(key) {
		return nil, false, GovBadParam("key", "key must be 1 to 255 printable characters without spaces.")
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if !GovIsWriteMethod(method) {
		return nil, false, GovBadParam("method", "method must be POST, PUT, PATCH or DELETE.")
	}
	raw := strings.TrimSpace(req.Path)
	u, err := url.ParseRequestURI(raw)
	if raw == "" || len(raw) > 2048 || err != nil || u.Host != "" || u.Scheme != "" || !strings.HasPrefix(u.Path, "/") ||
		strings.ContainsAny(raw, " \t\r\n") {
		return nil, false, GovBadParam("path", "path must be the request path (with its query, if any) the write will be sent to, e.g. /api/iga/v1/remediations/{id}/apply.")
	}
	if strings.TrimRight(u.Path, "/") == "/api/iga/v1/operations" || strings.HasPrefix(u.Path, "/api/iga/v1/operations/") {
		return nil, false, GovBadParam("path", "An operation cannot be reserved for the operations routes.")
	}
	deadline := OperationDeadlineDefault
	if req.DeadlineSeconds != nil {
		deadline = time.Duration(*req.DeadlineSeconds) * time.Second
		if deadline < OperationDeadlineMin || deadline > OperationDeadlineMax {
			return nil, false, GovBadParam("deadline_seconds", "deadline_seconds must be between 10 and 3600.")
		}
	}
	var body []byte
	if b := strings.TrimSpace(string(req.Body)); b != "" {
		body = []byte(b)
	}
	if len(body) > OperationMaxRequest {
		return nil, false, NewGovError(http.StatusRequestEntityTooLarge, OpCodeRequestTooLarge, "The request body is too large for write recovery.", nil)
	}
	hash := OperationRequestHash(method, u.RequestURI(), body)
	var out *OperationView
	created := false
	err = tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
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
		if prior.Key != "" {
			if prior.RequestHash != hash {
				return NewGovError(http.StatusConflict, OpCodeConflict,
					"This key is already used for a different request (route or body). Use a new key.",
					map[string]any{"key": key, "route": prior.Route, "path": prior.Path})
			}
			if err := operationSettle(tx, ws, &prior, time.Now()); err != nil {
				return err
			}
			out = operationViewOf(prior, time.Now(), true)
			return nil
		}
		other, err := operationHeldByOther(tx, ws, actor, key)
		if err != nil {
			return err
		}
		if other {
			return OperationNotYoursError(key)
		}
		var live int64
		if err := tx.Raw(`SELECT count(*) FROM iga_operation WHERE workspace_id = ? AND actor = ? AND state = 'reserved' AND deadline_at > now()`,
			ws, actor).Scan(&live).Error; err != nil {
			return err
		}
		if live >= OperationMaxLiveReservations {
			return NewGovError(http.StatusTooManyRequests, OpCodeReservationsExhausted,
				"Too many reservations are waiting for their write; send those writes or let them expire.",
				map[string]any{"limit": OperationMaxLiveReservations})
		}
		if err := tx.Exec(`INSERT INTO iga_operation (workspace_id, actor, idempotency_key, method, route, path, action, request_hash, state,
				reserved_at, deadline_at, expires_at)
			VALUES (?, ?, ?, ?, ?, ?, '', ?, 'reserved', now(), now() + make_interval(secs => ?), now() + make_interval(secs => ?))`,
			ws, actor, key, method, truncate(u.Path, 512), truncate(u.Path, 2048), hash,
			deadline.Seconds(), (deadline + OperationRetention).Seconds()).Error; err != nil {
			return err
		}
		var op Operation
		if err := tx.Raw(`SELECT `+operationCols+` FROM iga_operation WHERE workspace_id = ? AND actor = ? AND idempotency_key = ?`,
			ws, actor, key).Scan(&op).Error; err != nil {
			return err
		}
		out, created = operationViewOf(op, time.Now(), false), true
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return out, created, nil
}

// OperationPage is one page of ?mine=1.
type OperationPage struct {
	Items      []*OperationView
	NextCursor string
}

// List is GET /operations?mine=1: the actor's own live operations in ws,
// newest first (DECISION N4-6).
func (s *IGAOperations) List(ctx context.Context, ws uuid.UUID, actor string, limit int, cursor string) (*OperationPage, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 100 {
		return nil, GovBadParam("limit", "limit must be between 1 and 100.")
	}
	var afterAt *time.Time
	afterKey := ""
	if cursor != "" {
		b, err := base64.RawURLEncoding.DecodeString(cursor)
		at, k, ok := strings.Cut(string(b), "|")
		t, terr := time.Parse(time.RFC3339Nano, at)
		if err != nil || !ok || terr != nil || k == "" {
			return nil, GovBadParam("cursor", "cursor is not one this server issued.")
		}
		afterAt, afterKey = &t, k
	}
	var rows []Operation
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		if afterAt != nil {
			return tx.Raw(`SELECT `+operationCols+` FROM iga_operation
				WHERE workspace_id = ? AND actor = ? AND expires_at >= now() AND (created_at, idempotency_key) < (?, ?)
				ORDER BY created_at DESC, idempotency_key DESC LIMIT ?`, ws, actor, *afterAt, afterKey, limit+1).Scan(&rows).Error
		}
		return tx.Raw(`SELECT `+operationCols+` FROM iga_operation
			WHERE workspace_id = ? AND actor = ? AND expires_at >= now()
			ORDER BY created_at DESC, idempotency_key DESC LIMIT ?`, ws, actor, limit+1).Scan(&rows).Error
	})
	if err != nil {
		return nil, err
	}
	page := &OperationPage{Items: make([]*OperationView, 0, len(rows))}
	now := time.Now()
	for i, op := range rows {
		if i == limit {
			last := rows[limit-1]
			page.NextCursor = base64.RawURLEncoding.EncodeToString([]byte(last.CreatedAt.UTC().Format(time.RFC3339Nano) + "|" + last.Key))
			break
		}
		page.Items = append(page.Items, operationViewOf(op, now, false))
	}
	return page, nil
}

/* -------------------------------- reconcile -------------------------------- */

// OperationReconcileResult is what a reconciler read from the record.
type OperationReconcileResult struct {
	// Outcome: applied, not_applied or unknown.
	Outcome string
	// Detail says what was read (stored as reconcile_error when unknown).
	Detail string
}

// OperationReconciler reads the record an operation's write changes, in a
// read transaction of the operation's workspace. params are the route's
// path parameters (":id" -> "id"). An error is retried up to
// OperationReconcileMaxAttempts.
type OperationReconciler func(ctx context.Context, tx *gorm.DB, ws uuid.UUID, op *Operation, params map[string]string) (OperationReconcileResult, error)

var (
	operationReconcilersMu sync.RWMutex
	operationReconcilers   = map[string]OperationReconciler{}
)

// RegisterOperationReconciler registers the reconciler of method+route (the
// route pattern, as gin's FullPath). It returns a function that restores the
// previous one (tests).
func RegisterOperationReconciler(method, route string, fn OperationReconciler) (restore func()) {
	k := strings.ToUpper(method) + " " + route
	operationReconcilersMu.Lock()
	defer operationReconcilersMu.Unlock()
	prev, had := operationReconcilers[k]
	operationReconcilers[k] = fn
	return func() {
		operationReconcilersMu.Lock()
		defer operationReconcilersMu.Unlock()
		if had {
			operationReconcilers[k] = prev
		} else {
			delete(operationReconcilers, k)
		}
	}
}

func operationReconcilerFor(method, route string) OperationReconciler {
	operationReconcilersMu.RLock()
	defer operationReconcilersMu.RUnlock()
	return operationReconcilers[strings.ToUpper(method)+" "+route]
}

// operationRouteParams matches path against a gin route pattern.
func operationRouteParams(route, path string) (map[string]string, bool) {
	rs, ps := strings.Split(strings.Trim(route, "/"), "/"), strings.Split(strings.Trim(path, "/"), "/")
	if len(rs) != len(ps) {
		return nil, false
	}
	out := map[string]string{}
	for i, r := range rs {
		switch {
		case strings.HasPrefix(r, ":"):
			out[r[1:]] = ps[i]
		case r != ps[i]:
			return nil, false
		}
	}
	return out, true
}

// OperationSweepResult counts one workspace's sweep.
type OperationSweepResult struct {
	Abandoned, NeedsReconciliation, Reconciled, ReconcileFailed int
}

// SweepOperations moves one workspace's expired reservations to abandoned,
// its in-flight writes past their deadline to needs_reconciliation, and
// reconciles those it can (DECISIONS N4-3..N4-5).
func (s *IGAOperations) SweepOperations(ctx context.Context, ws uuid.UUID) (OperationSweepResult, error) {
	var res OperationSweepResult
	var todo []Operation
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		r := tx.Exec(`UPDATE iga_operation SET state = 'abandoned', outcome_reason = 'deadline_passed', completed_at = now(),
			expires_at = GREATEST(expires_at, now() + make_interval(secs => ?))
			WHERE workspace_id = ? AND state = 'reserved' AND deadline_at IS NOT NULL AND deadline_at < now()`, OperationRetention.Seconds(), ws)
		if r.Error != nil {
			return r.Error
		}
		res.Abandoned = int(r.RowsAffected)
		r = tx.Exec(`UPDATE iga_operation SET state = 'needs_reconciliation', outcome_reason = 'in_flight_past_deadline', completed_at = now(),
			expires_at = GREATEST(expires_at, now() + make_interval(secs => ?))
			WHERE workspace_id = ? AND state = 'in_progress' AND deadline_at IS NOT NULL AND deadline_at < now()
			  AND started_at < now() - make_interval(secs => ?)`, OperationRetention.Seconds(), ws, OperationStaleAfter.Seconds())
		if r.Error != nil {
			return r.Error
		}
		res.NeedsReconciliation = int(r.RowsAffected)
		return tx.Raw(`SELECT `+operationCols+` FROM iga_operation
			WHERE workspace_id = ? AND state = 'needs_reconciliation' AND reconcile_attempts < ? AND expires_at >= now()
			ORDER BY started_at LIMIT 50`, ws, OperationReconcileMaxAttempts).Scan(&todo).Error
	})
	if err != nil {
		return res, err
	}
	for i := range todo {
		op := &todo[i]
		fn := operationReconcilerFor(op.Method, op.Route)
		if fn == nil {
			continue // a person reads the record (the 409's reconcile hint)
		}
		var got OperationReconcileResult
		rerr := func() (err error) {
			defer func() {
				if p := recover(); p != nil {
					err = errors.New("the reconciler panicked")
				}
			}()
			params, ok := operationRouteParams(op.Route, op.Path)
			if !ok {
				got = OperationReconcileResult{Outcome: OperationReconcileUnknown, Detail: "the operation's path does not match its route"}
				return nil
			}
			return tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
				var e error
				got, e = fn(ctx, tx, ws, op, params)
				return e
			})
		}()
		state, err := s.recordReconcile(ctx, ws, op, got, rerr)
		if err != nil {
			return res, err
		}
		switch state {
		case OperationCompleted, OperationAbandoned:
			res.Reconciled++
		case OperationReconcileFailed:
			res.ReconcileFailed++
		}
	}
	return res, nil
}

// recordReconcile stores one reconcile and returns the state it left.
func (s *IGAOperations) recordReconcile(ctx context.Context, ws uuid.UUID, op *Operation, got OperationReconcileResult, rerr error) (string, error) {
	state := OperationNeedsReconciliation
	var q string
	var args []any
	switch {
	case rerr != nil:
		if op.ReconcileAttempts+1 >= OperationReconcileMaxAttempts {
			state = OperationReconcileFailed
		}
		q = `UPDATE iga_operation SET state = ?, reconcile_attempts = reconcile_attempts + 1, reconcile_error = ?`
		args = []any{state, truncate(rerr.Error(), 2000)}
	case got.Outcome == OperationReconcileApplied:
		state = OperationCompleted
		q = `UPDATE iga_operation SET state = 'completed', reconcile_attempts = reconcile_attempts + 1, reconcile_outcome = 'applied',
			reconcile_error = '', reconciled_at = now(), result_kept = false, response_body = NULL, result_withheld = 'reconciled'`
	case got.Outcome == OperationReconcileNotApplied:
		state = OperationAbandoned
		q = `UPDATE iga_operation SET state = 'abandoned', outcome_reason = 'reconciled_not_applied', reconcile_attempts = reconcile_attempts + 1,
			reconcile_outcome = 'not_applied', reconcile_error = '', reconciled_at = now()`
	default:
		state = OperationReconcileFailed
		detail := got.Detail
		if detail == "" {
			detail = "the record does not show whether the write applied"
		}
		q = `UPDATE iga_operation SET state = 'reconcile_failed', reconcile_attempts = reconcile_attempts + 1, reconcile_error = ?`
		args = []any{truncate(detail, 2000)}
	}
	q += `, expires_at = GREATEST(expires_at, now() + make_interval(secs => ?))
		WHERE workspace_id = ? AND actor = ? AND idempotency_key = ? AND state = 'needs_reconciliation'`
	args = append(args, OperationRetention.Seconds(), ws, op.Actor, op.Key)
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error { return tx.Exec(q, args...).Error })
	return state, err
}

// RunOperationReservationWorker sweeps every workspace each
// OperationSweepEvery (DECISION N4-5).
func RunOperationReservationWorker(ctx context.Context, db *gorm.DB) {
	if os.Getenv("AUTHSEC_DISABLE_OPERATION_WORKER") == "true" {
		log.Printf("[operations] reservation worker not started: AUTHSEC_DISABLE_OPERATION_WORKER=true")
		return
	}
	store := NewIGAOperations(db)
	for {
		if ok, _ := store.Status(); ok {
			var wss []uuid.UUID
			// TENANT-EXEMPT: the worker runs across workspaces and lists workspace ids only; each is swept in its own workspace-bound transaction (tenancy.InWorkspace).
			if err := db.WithContext(ctx).Raw(`SELECT id FROM workspaces ORDER BY id`).Scan(&wss).Error; err != nil && ctx.Err() == nil {
				log.Printf("[operations] list workspaces: %v", err)
			}
			for _, ws := range wss {
				if ctx.Err() != nil {
					return
				}
				if r, err := store.SweepOperations(ctx, ws); err != nil {
					log.Printf("[operations] sweep workspace %s: %v", ws, err)
				} else if r != (OperationSweepResult{}) {
					log.Printf("[operations] workspace %s: %d abandoned, %d need reconciliation, %d reconciled, %d reconcile failed",
						ws, r.Abandoned, r.NeedsReconciliation, r.Reconciled, r.ReconcileFailed)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(OperationSweepEvery):
		}
	}
}

/* --------------------------- built-in reconcilers --------------------------- */

// Route patterns of the built-in reconcilers (DECISION N4-4).
const (
	opRouteContainmentRelease = "/api/iga/v1/agent-runtime/containments/:id/release"
	opRouteRemediationApply   = "/api/iga/v1/remediations/:id/apply"
)

func init() {
	RegisterOperationReconciler(http.MethodPost, opRouteContainmentRelease, reconcileContainmentRelease)
	RegisterOperationReconciler(http.MethodPost, opRouteRemediationApply, reconcileRemediationApply)
}

// reconcileContainmentRelease: the release applied when the actor's release
// request, or the containment's own release, dates from the operation's
// start. The request is accepted in one transaction (the restore runs in the
// agent_contain job), so neither means it did not apply.
func reconcileContainmentRelease(_ context.Context, tx *gorm.DB, ws uuid.UUID, op *Operation, params map[string]string) (OperationReconcileResult, error) {
	id, err := uuid.Parse(params["id"])
	actor, aerr := uuid.Parse(op.Actor)
	if err != nil || aerr != nil {
		return OperationReconcileResult{Outcome: OperationReconcileUnknown, Detail: "the containment or the actor is not a uuid"}, nil
	}
	since := op.StartedAt.Add(-time.Second)
	var n int64
	if err := tx.Raw(`SELECT count(*) FROM agent_containment_release_request
		WHERE workspace_id = ? AND containment_id = ? AND requested_by = ? AND requested_at >= ?`, ws, id, actor, since).Scan(&n).Error; err != nil {
		return OperationReconcileResult{}, err
	}
	if n == 0 {
		if err := tx.Raw(`SELECT count(*) FROM agent_containment
			WHERE workspace_id = ? AND id = ? AND release_requested_at >= ?`, ws, id, since).Scan(&n).Error; err != nil {
			return OperationReconcileResult{}, err
		}
	}
	if n > 0 {
		return OperationReconcileResult{Outcome: OperationReconcileApplied, Detail: "a release was requested on the containment after the write started"}, nil
	}
	return OperationReconcileResult{Outcome: OperationReconcileNotApplied, Detail: "no release was requested on the containment after the write started"}, nil
}

// reconcileRemediationApply: applied when the fix's apply_requested_at dates
// from the operation's start; not applied only for a write-mode fix still
// draft, failed or needs_attention and unchanged since the start (its apply
// is one transaction; the run is kicked after it). Anything else -- a pull
// request mode fix, whose apply opens the pull request outside the
// transaction -- cannot be decided from the record.
func reconcileRemediationApply(_ context.Context, tx *gorm.DB, ws uuid.UUID, op *Operation, params map[string]string) (OperationReconcileResult, error) {
	id, err := uuid.Parse(params["id"])
	if err != nil {
		return OperationReconcileResult{Outcome: OperationReconcileUnknown, Detail: "the remediation id is not a uuid"}, nil
	}
	var rows []struct {
		Mode             string
		State            string
		ApplyRequestedAt *time.Time
		UpdatedAt        time.Time
	}
	if err := tx.Raw(`SELECT mode, state, apply_requested_at, updated_at FROM agent_remediation WHERE workspace_id = ? AND id = ?`,
		ws, id).Scan(&rows).Error; err != nil {
		return OperationReconcileResult{}, err
	}
	if len(rows) == 0 {
		return OperationReconcileResult{Outcome: OperationReconcileUnknown, Detail: "the remediation is gone"}, nil
	}
	r, since := rows[0], op.StartedAt.Add(-time.Second)
	switch {
	case r.ApplyRequestedAt != nil && !r.ApplyRequestedAt.Before(since):
		return OperationReconcileResult{Outcome: OperationReconcileApplied, Detail: "the remediation's apply was requested after the write started"}, nil
	case r.Mode == RemediationModeWrite && r.UpdatedAt.Before(since) &&
		(r.State == RemediationDraft || r.State == RemediationFailed || r.State == RemediationNeedsAttention):
		return OperationReconcileResult{Outcome: OperationReconcileNotApplied, Detail: "the remediation is unchanged since the write started"}, nil
	}
	return OperationReconcileResult{Outcome: OperationReconcileUnknown,
		Detail: "the remediation (mode " + r.Mode + ", state " + r.State + ") does not show whether this apply took effect"}, nil
}
