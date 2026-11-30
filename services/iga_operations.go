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
// request timeout) is taken to have died with its process; a repeat then runs
// it again ("abandoned", attempts counts the runs).
//
// DECISION A4-4 (which answers are kept): every answer is kept as the
// operation's result, except those that mean the request was not taken in:
// 401, 403, 408, 425, 429 and every 5xx. Those leave the operation "failed"
// and a repeat with the same key and body runs again. A kept 4xx (400, 404,
// 409 ...) is replayed like a 2xx: the client fixes the request under a new key.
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

// OperationsSchemaHead is the migration write recovery needs.
const OperationsSchemaHead = "300"

var operationsGate = &agentSchemaGate{head: OperationsSchemaHead, relations: []string{"iga_operation"},
	columns: [][2]string{{"iga_operation", "request_hash"}, {"iga_operation", "result_kept"}}}

// OperationsStatus is whether write recovery can serve (migration 300
// verified). Without it a write carrying Idempotency-Key is refused 503
// idempotency_unavailable (fail closed: the client asked for at-most-once and
// the server cannot give it); a write without the header runs as before.
func OperationsStatus(db *gorm.DB) (bool, string) { return operationsGate.status(db) }

// OperationsCapabilities is /capabilities' write_recovery block.
func OperationsCapabilities(db *gorm.DB) map[string]any {
	ok, reason := OperationsStatus(db)
	return map[string]any{"available": ok, "reason": nullable(reason),
		"header":                  "Idempotency-Key",
		"replayed_header":         "Idempotency-Replayed",
		"read":                    "/api/iga/v1/operations/{key}",
		"scope":                   "workspace+actor",
		"retention_seconds":       int(OperationRetention.Seconds()),
		"abandoned_after_seconds": int(OperationStaleAfter.Seconds()),
		"concurrent_duplicate":    OpCodeInProgress,
		"conflict":                OpCodeConflict,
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
}

// OperationsNotCovered are the /api/iga/v1 write route prefixes outside the
// tier map, so outside write recovery (DECISION A4-12): the Policy product
// (Phase 3), the GitHub integration routes and their webhook, and the Phase 2
// review queue's decisions. A request to them with Idempotency-Key runs as
// without it. Second pass: tier them (routes/a4_write_recovery_test.go pins
// the list).
var OperationsNotCovered = []string{
	"/api/iga/v1/policy/",
	"/api/iga/v1/integrations",
	"/api/iga/v1/webhooks/github/",
	"/api/iga/v1/classification-candidates/",
	"/api/iga/v1/ownership-candidates/",
	"/api/iga/v1/workloads/",
}

// Why a completed operation's answer was not kept.
const (
	OperationWithheldTooLarge = "too_large"
	OperationWithheldSecret   = "secret"
)

// Operation error codes.
const (
	OpCodeKeyInvalid      = "idempotency_key_invalid"
	OpCodeConflict        = "idempotency_conflict"
	OpCodeInProgress      = "idempotency_in_progress"
	OpCodeResultNotKept   = "idempotency_result_not_kept"
	OpCodeUnavailable     = "idempotency_unavailable"
	OpCodeRequestTooLarge = "idempotency_request_too_large"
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
// operation's result (DECISION A4-4); false leaves the operation failed.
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
	ResultWithheld string     `gorm:"column:result_withheld" json:"result_withheld"`
	CreatedAt      time.Time  `gorm:"column:created_at" json:"created_at"`
	StartedAt      time.Time  `gorm:"column:started_at" json:"started_at"`
	CompletedAt    *time.Time `gorm:"column:completed_at" json:"completed_at"`
	ExpiresAt      time.Time  `gorm:"column:expires_at" json:"expires_at"`
}

// OperationView is the GET /operations/:key answer's data.
type OperationView struct {
	Operation
	// Abandoned: in_progress past OperationStaleAfter (a repeat runs again).
	Abandoned bool `json:"abandoned"`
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
	response_status, response_content_type, response_body, result_kept, result_withheld, created_at, started_at, completed_at, expires_at`

// Begin takes the operation (ws, actor, key) for a request, or says why not.
func (s *IGAOperations) Begin(ctx context.Context, ws uuid.UUID, actor, key, method, route, path, action, hash string) (OperationBegin, error) {
	var out OperationBegin
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		// Lazy retention (DECISION A4-5): a handful of this workspace's
		// expired operations, and this key's own if it expired.
		if err := tx.Exec(`DELETE FROM iga_operation WHERE workspace_id = ? AND (actor, idempotency_key) IN (
			SELECT actor, idempotency_key FROM iga_operation WHERE workspace_id = ? AND expires_at < now() LIMIT 50)`, ws, ws).Error; err != nil {
			return err
		}
		if err := tx.Exec(`DELETE FROM iga_operation WHERE workspace_id = ? AND actor = ? AND idempotency_key = ? AND expires_at < now()`,
			ws, actor, key).Error; err != nil {
			return err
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
		var prior Operation
		if err := tx.Raw(`SELECT `+operationCols+` FROM iga_operation
			WHERE workspace_id = ? AND actor = ? AND idempotency_key = ? FOR UPDATE`, ws, actor, key).Scan(&prior).Error; err != nil {
			return err
		}
		if prior.Key == "" {
			// Deleted between the insert and the read (retention): a new
			// operation next time; this request is told to retry.
			out.Err = operationInProgress(key)
			return nil
		}
		if prior.RequestHash != hash {
			out.Err = NewGovError(http.StatusConflict, OpCodeConflict,
				"This Idempotency-Key was used for a different request (route or body). Use a new key for a new request.",
				map[string]any{"key": key, "route": prior.Route, "path": prior.Path})
			return nil
		}
		stale := prior.State == OperationInProgress && time.Since(prior.StartedAt) > OperationStaleAfter
		switch {
		case prior.State == OperationCompleted && prior.ResultKept:
			out.Replay = &prior
			return nil
		case prior.State == OperationCompleted:
			msg := "This operation completed but its answer was too large to keep; read the record it changed."
			if prior.ResultWithheld == OperationWithheldSecret {
				msg = "This operation completed; its answer carried a secret shown once and is never kept. Read the record, or repeat the action under a new key."
			}
			out.Err = NewGovError(http.StatusConflict, OpCodeResultNotKept, msg,
				map[string]any{"key": key, "response_status": prior.ResponseStatus, "path": prior.Path,
					"withheld": prior.ResultWithheld})
			return nil
		case prior.State == OperationInProgress && !stale:
			out.Err = operationInProgress(key)
			return nil
		}
		// failed, or abandoned: run again.
		if err := tx.Exec(`UPDATE iga_operation SET state = 'in_progress', attempts = attempts + 1, started_at = now(),
			response_status = NULL, response_content_type = '', response_body = NULL, result_kept = false, result_withheld = '', completed_at = NULL,
			expires_at = now() + make_interval(secs => ?)
			WHERE workspace_id = ? AND actor = ? AND idempotency_key = ?`, OperationRetention.Seconds(), ws, actor, key).Error; err != nil {
			return err
		}
		out.Run = true
		return nil
	})
	return out, err
}

func operationInProgress(key string) error {
	return NewGovError(http.StatusConflict, OpCodeInProgress,
		"A request with this Idempotency-Key is still running; retry shortly or read GET /api/iga/v1/operations/{key}.",
		map[string]any{"key": key, "retry_after_seconds": 1})
}

// Finish records the answer of a run operation: kept (completed) or not
// (failed), per DECISION A4-4.
// tooLarge: the answer exceeded OperationMaxBody and body is not all of it.
// secret: the answer carries a credential shown once (DECISION A4-7).
func (s *IGAOperations) Finish(ctx context.Context, ws uuid.UUID, actor, key string, status int, contentType string, body []byte, tooLarge, secret bool) error {
	state := OperationFailed
	if OperationKeptStatus(status) {
		state = OperationCompleted
	}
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
	return tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		return tx.Exec(`UPDATE iga_operation SET state = ?, response_status = ?, response_content_type = ?, response_body = ?,
			result_kept = ?, result_withheld = ?, completed_at = now(), expires_at = now() + make_interval(secs => ?)
			WHERE workspace_id = ? AND actor = ? AND idempotency_key = ? AND state = 'in_progress'`,
			state, status, truncate(contentType, 128), stored, kept, withheld, OperationRetention.Seconds(), ws, actor, key).Error
	})
}

// ErrOperationNotFound: no live operation of this workspace and actor has
// the key (another workspace's or actor's, expired, or never used).
var ErrOperationNotFound = errors.New("operation not found")

// Get reads one operation of (ws, actor).
func (s *IGAOperations) Get(ctx context.Context, ws uuid.UUID, actor, key string) (*OperationView, error) {
	var op Operation
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		return tx.Raw(`SELECT `+operationCols+` FROM iga_operation
			WHERE workspace_id = ? AND actor = ? AND idempotency_key = ? AND expires_at >= now()`, ws, actor, key).Scan(&op).Error
	})
	if err != nil {
		return nil, err
	}
	if op.Key == "" {
		return nil, ErrOperationNotFound
	}
	v := &OperationView{Operation: op, Result: json.RawMessage("null")}
	v.Abandoned = op.State == OperationInProgress && time.Since(op.StartedAt) > OperationStaleAfter
	if op.ResultKept && len(op.ResponseBody) > 0 && json.Valid(op.ResponseBody) {
		v.Result = json.RawMessage(op.ResponseBody)
	}
	return v, nil
}
