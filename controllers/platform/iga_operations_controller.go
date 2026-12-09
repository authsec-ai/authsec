package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/opsafety"
	"github.com/authsec-ai/authsec/services"
)

// Write recovery on the wire (SPEC-authsec-iga-backend.md §5.4 item 1;
// services/iga_operations.go holds the rules, DECISIONS A4-1..A4-5).
//
// The Idempotency-Key header is honoured by TierGuard on every write route
// of the tier map (governance_tiers.go: /api/iga/v1, the operator routes and
// the event stream's enable and rotate) -- every create, stop, release, fix
// and approval of the console -- after the tier check (DECISION A4-2). Without the
// header a request runs as before (today's console sends none). A replayed
// answer carries the header Idempotency-Replayed: true.
//
// GET /api/iga/v1/operations/:key returns the caller's own operation:
//
//	{"data": {"key", "state": "in_progress"|"completed"|"failed"|"outcome_unknown",
//	          "outcome_reason", "abandoned",
//	          "attempts", "method", "route", "path", "action",
//	          "response_status", "result_kept", "result": <kept JSON body|null>,
//	          "created_at", "started_at", "completed_at", "expires_at"},
//	 "meta": {}}
//
// 404 not_found for a key this workspace does not hold (another
// workspace's, expired or never used); 403 operation_not_yours for a key
// another person of the workspace holds (DECISION N4-2).
//
// Reservations (N4, services/iga_operations_reserve.go, DECISIONS N4-1..N4-6):
//
//	POST /api/iga/v1/operations {key?, method, path, body?, deadline_seconds?}
//	  201 {"data": <operation, state "reserved", deadline_at>} -- reserved
//	  200 the same reservation (same key and request) as it is now
//	  409 idempotency_conflict (the key stands for another request)
//	  403 operation_not_yours (another person's key) · 429 operation_reservations_exhausted
//	GET /api/iga/v1/operations?mine=1[&limit=1..100][&cursor=]
//	  {"data": [<operation without result>], "meta": {"next_cursor"}}

const (
	// IdempotencyKeyHeader is the request header of write recovery.
	IdempotencyKeyHeader = "Idempotency-Key"
	// IdempotencyReplayedHeader marks a kept answer answered again.
	IdempotencyReplayedHeader = "Idempotency-Replayed"
	opHandledKey              = "iga_operation_handled"
)

var (
	operationsDBMu sync.RWMutex
	operationsDB   = func() *gorm.DB { return config.DB }
)

// SetOperationsDB sets the database the operations store uses (SetupIGARoutes
// passes the IGA controllers' database; the default is config.DB).
func SetOperationsDB(db func() *gorm.DB) {
	operationsDBMu.Lock()
	defer operationsDBMu.Unlock()
	if db != nil {
		operationsDB = db
	}
}

func operationsStore() *services.IGAOperations {
	operationsDBMu.RLock()
	defer operationsDBMu.RUnlock()
	db := operationsDB()
	if db == nil {
		return nil
	}
	return services.NewIGAOperations(db)
}

// operationActor is the actor a key belongs to: the token's user id, else its
// subject or client id (an automation identity). Empty: none.
func operationActor(c *gin.Context) string {
	for _, k := range []string{"user_id", "sub", "client_id"} {
		if v := strings.TrimSpace(c.GetString(k)); v != "" {
			return v
		}
	}
	return ""
}

// operationApplies reports whether a request is under write recovery: a
// write method of a tiered route carrying the header, not already taken by an
// outer TierGuard of the same chain.
func operationApplies(c *gin.Context) bool {
	if c.GetHeader(IdempotencyKeyHeader) == "" || !services.GovIsWriteMethod(c.Request.Method) {
		return false
	}
	// Every route of the tier map (TierGuard calls this only for a mapped
	// write route): /api/iga/v1, the operator routes and the event stream's
	// enable and rotate.
	return c.FullPath() != "" && !c.GetBool(opHandledKey)
}

// runWithOperation runs the rest of the chain under the request's
// Idempotency-Key (when it carries one), keeping or replaying the answer.
func runWithOperation(c *gin.Context, action string) {
	if !operationApplies(c) {
		c.Next()
		return
	}
	c.Set(opHandledKey, true)
	key := c.GetHeader(IdempotencyKeyHeader)
	if !services.ValidOperationKey(key) {
		policyErr(c, http.StatusBadRequest, services.OpCodeKeyInvalid,
			"Idempotency-Key must be 1 to 255 printable characters without spaces.", nil)
		return
	}
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	actor := operationActor(c)
	store := operationsStore()
	if actor == "" || store == nil {
		policyErr(c, http.StatusServiceUnavailable, services.OpCodeUnavailable,
			"Write recovery is not available for this request; send it without Idempotency-Key.", nil)
		return
	}
	if ok, reason := store.Status(); !ok {
		policyErr(c, http.StatusServiceUnavailable, services.OpCodeUnavailable,
			"Write recovery is not available on this server; send the request without Idempotency-Key.",
			gin.H{"reason": reason})
		return
	}
	var body []byte
	if c.Request.Body != nil {
		var err error
		body, err = io.ReadAll(io.LimitReader(c.Request.Body, services.OperationMaxRequest+1))
		if err != nil {
			policyErr(c, http.StatusBadRequest, "invalid_body", "The request body could not be read.", nil)
			return
		}
		if len(body) > services.OperationMaxRequest {
			policyErr(c, http.StatusRequestEntityTooLarge, services.OpCodeRequestTooLarge,
				"The request body is too large for write recovery.", nil)
			return
		}
		c.Request.Body = io.NopCloser(bytes.NewReader(body))
	}
	ctx := c.Request.Context()
	hash := services.OperationRequestHash(c.Request.Method, c.Request.URL.RequestURI(), body)
	begin, err := store.Begin(ctx, ws, actor, key, c.Request.Method, c.FullPath(), c.Request.URL.Path, action, hash)
	if err != nil {
		policyInternal(c, err)
		return
	}
	if begin.Err != nil {
		var ge *services.GovError
		if errors.As(begin.Err, &ge) && ge.Code == services.OpCodeInProgress {
			c.Header("Retry-After", "1")
		}
		govErrorOut(c, begin.Err)
		return
	}
	if op := begin.Replay; op != nil {
		ct := op.ResponseContentType
		if ct == "" {
			ct = "application/json; charset=utf-8"
		}
		c.Header(IdempotencyReplayedHeader, "true")
		status := http.StatusOK
		if op.ResponseStatus != nil {
			status = *op.ResponseStatus
		}
		c.Data(status, ct, op.ResponseBody)
		c.Abort()
		return
	}

	// Run it, keeping the answer. A client gone mid-request must not stop the
	// answer being kept: that is the case write recovery is for.
	keep := context.WithoutCancel(ctx)
	// The request's write guard (installed by the timeout middleware, else
	// here): did the request reach its deadline, did it start an external
	// write (DECISIONS L3-1, L3-2)?
	gctx, guard := opsafety.Ensure(ctx)
	c.Request = c.Request.WithContext(gctx)
	w := &opCaptureWriter{ResponseWriter: c.Writer}
	c.Writer = w
	done := false
	defer func() {
		if !done { // a panic: the outcome is unknown; the recovery middleware answers
			finishOperation(keep, store, ws, actor, key, c, services.OperationEnd{Status: http.StatusInternalServerError, Panicked: true,
				Expired: guard.Expired(), ExternalWrite: guard.Began()}, "", nil, false, false)
		}
	}()
	c.Next()
	c.Writer = w.ResponseWriter
	done = true
	secret := services.OperationSecretActions[action] || strings.Contains(strings.ToLower(w.Header().Get("Cache-Control")), "no-store")
	finishOperation(keep, store, ws, actor, key, c, services.OperationEnd{Status: w.Status(), Expired: guard.Expired(), ExternalWrite: guard.Began()},
		w.Header().Get("Content-Type"), w.body.Bytes(), w.overflow, secret)
}

// operationFinishBackoff is how long finishOperation waits between tries.
var operationFinishBackoff = []time.Duration{100 * time.Millisecond, 500 * time.Millisecond, 2 * time.Second}

// finishOperation records a run operation's end. The answer already went out,
// so a failed record must never make the operation re-runnable (review of PR
// #114 §1.5, DECISION L3-1): the record is retried; if it still fails the
// operation is marked outcome_unknown; if even that fails it stays
// in_progress and reads outcome_unknown once stale.
func finishOperation(ctx context.Context, store *services.IGAOperations, ws uuid.UUID, actor, key string, c *gin.Context,
	end services.OperationEnd, contentType string, body []byte, tooLarge, secret bool) {
	var err error
	for i := 0; ; i++ {
		if err = store.Finish(ctx, ws, actor, key, end, contentType, body, tooLarge, secret); err == nil {
			return
		}
		if i >= len(operationFinishBackoff) {
			break
		}
		time.Sleep(operationFinishBackoff[i])
	}
	log.Printf("[operations] keep the answer of %s %s: %v; marking its outcome unknown", c.Request.Method, c.FullPath(), err)
	if merr := store.MarkUnknown(ctx, ws, actor, key, services.OutcomeReasonFinishFailed); merr != nil {
		log.Printf("[operations] mark %s %s outcome_unknown: %v (it reads outcome_unknown once stale)", c.Request.Method, c.FullPath(), merr)
	}
}

// opCaptureWriter tees the answer into a buffer (up to OperationMaxBody).
type opCaptureWriter struct {
	gin.ResponseWriter
	body     bytes.Buffer
	overflow bool
}

func (w *opCaptureWriter) tee(b []byte) {
	if w.overflow {
		return
	}
	if w.body.Len()+len(b) > services.OperationMaxBody {
		w.overflow = true
		w.body.Reset()
		return
	}
	w.body.Write(b)
}

func (w *opCaptureWriter) Write(b []byte) (int, error) {
	w.tee(b)
	return w.ResponseWriter.Write(b)
}

func (w *opCaptureWriter) WriteString(s string) (int, error) {
	w.tee([]byte(s))
	return w.ResponseWriter.WriteString(s)
}

// IGAOperationsController serves GET /api/iga/v1/operations/:key.
type IGAOperationsController struct{}

// MountIGAOperationRoutes mounts the operation read behind auth (the §5.2
// envelope for an auth denial) and points the store at db.
func MountIGAOperationRoutes(r gin.IRouter, db func() *gorm.DB, auth gin.HandlerFunc) {
	SetOperationsDB(db)
	g := r.Group("/api/iga/v1")
	g.Use(GraphEnvelope(auth))
	ctl := &IGAOperationsController{}
	g.GET("/operations/:key", ctl.GetOperation)
	g.GET("/operations", ctl.ListOperations)
	g.POST("/operations", ctl.ReserveOperation)
}

// operationsReady answers 503 when write recovery cannot serve; returns the
// store and the caller otherwise.
func operationsReady(c *gin.Context) (*services.IGAOperations, string, bool) {
	actor := operationActor(c)
	store := operationsStore()
	if store == nil || actor == "" {
		policyErr(c, http.StatusServiceUnavailable, services.OpCodeUnavailable, "Write recovery is not available.", nil)
		return nil, "", false
	}
	if ok, reason := store.Status(); !ok {
		policyErr(c, http.StatusServiceUnavailable, services.OpCodeUnavailable, "Write recovery is not available on this server.",
			gin.H{"reason": reason})
		return nil, "", false
	}
	return store, actor, true
}

// operationNotYours is the 403 of DECISION N4-2.
func operationNotYours(c *gin.Context, key string) {
	govErrorOut(c, services.OperationNotYoursError(key))
}

// ReserveOperation handles POST /operations (DECISION N4-1). Like the read,
// it needs only a session of the workspace: a reservation acts on nothing,
// and the write it is for still passes its own tier and permission.
func (ctl *IGAOperationsController) ReserveOperation(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	store, actor, ok := operationsReady(c)
	if !ok {
		return
	}
	var req services.OperationReserveRequest
	dec := json.NewDecoder(io.LimitReader(c.Request.Body, services.OperationMaxRequest+64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		policyErr(c, http.StatusBadRequest, "invalid_body",
			"The body must be {key?, method, path, body?, deadline_seconds?}.", gin.H{"reason": err.Error()})
		return
	}
	v, created, err := store.Reserve(c.Request.Context(), ws, actor, req)
	if err != nil {
		govErrorOut(c, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	c.JSON(status, gin.H{"data": v, "meta": gin.H{}})
}

// ListOperations handles GET /operations?mine=1 (DECISION N4-6).
func (ctl *IGAOperationsController) ListOperations(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	if m := c.Query("mine"); m != "1" && m != "true" {
		policyErr(c, http.StatusBadRequest, "invalid_parameter", "mine=1 is required: only your own operations are listed.",
			gin.H{"parameter": "mine"})
		return
	}
	store, actor, ok := operationsReady(c)
	if !ok {
		return
	}
	limit := 0
	if l := c.Query("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 1 {
			policyErr(c, http.StatusBadRequest, "invalid_parameter", "limit must be between 1 and 100.", gin.H{"parameter": "limit"})
			return
		}
		limit = n
	}
	page, err := store.List(c.Request.Context(), ws, actor, limit, c.Query("cursor"))
	if err != nil {
		govErrorOut(c, err)
		return
	}
	var next any
	if page.NextCursor != "" {
		next = page.NextCursor
	}
	c.JSON(http.StatusOK, gin.H{"data": page.Items, "meta": gin.H{"next_cursor": next}})
}

// GetOperation handles GET /operations/:key: the caller's own operation. It
// needs no right beyond a session of the workspace: it reads only what this
// actor sent under this key (DECISION A4-1).
func (ctl *IGAOperationsController) GetOperation(c *gin.Context) {
	ws, ok := policyWorkspace(c)
	if !ok {
		return
	}
	key := c.Param("key")
	actor := operationActor(c)
	store := operationsStore()
	if !services.ValidOperationKey(key) || actor == "" {
		policyNotFound(c)
		return
	}
	if store == nil {
		policyErr(c, http.StatusServiceUnavailable, services.OpCodeUnavailable, "Write recovery is not available.", nil)
		return
	}
	if ok, reason := store.Status(); !ok {
		policyErr(c, http.StatusServiceUnavailable, services.OpCodeUnavailable, "Write recovery is not available on this server.",
			gin.H{"reason": reason})
		return
	}
	v, err := store.Get(c.Request.Context(), ws, actor, key)
	if errors.Is(err, services.ErrOperationNotFound) {
		policyNotFound(c)
		return
	}
	if errors.Is(err, services.ErrOperationNotYours) {
		operationNotYours(c, key)
		return
	}
	if err != nil {
		policyInternal(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": v, "meta": gin.H{}})
}
