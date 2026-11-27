package platform

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/config"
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
//	{"data": {"key", "state": "in_progress"|"completed"|"failed", "abandoned",
//	          "attempts", "method", "route", "path", "action",
//	          "response_status", "result_kept", "result": <kept JSON body|null>,
//	          "created_at", "started_at", "completed_at", "expires_at"},
//	 "meta": {}}
//
// 404 not_found for a key this workspace and actor do not hold (another
// workspace's, another person's, expired or never used).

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
	w := &opCaptureWriter{ResponseWriter: c.Writer}
	c.Writer = w
	done := false
	defer func() {
		if !done { // a panic: the operation failed; the recovery middleware answers
			_ = store.Finish(keep, ws, actor, key, http.StatusInternalServerError, "", nil, false, false)
		}
	}()
	c.Next()
	c.Writer = w.ResponseWriter
	done = true
	secret := services.OperationSecretActions[action] || strings.Contains(strings.ToLower(w.Header().Get("Cache-Control")), "no-store")
	if err := store.Finish(keep, ws, actor, key, w.Status(), w.Header().Get("Content-Type"), w.body.Bytes(), w.overflow, secret); err != nil {
		// The answer went out; the operation stays in_progress until it is
		// abandoned (OperationStaleAfter), then a repeat runs again.
		log.Printf("[operations] keep the answer of %s %s: %v", c.Request.Method, c.FullPath(), err)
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
	if err != nil {
		policyInternal(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": v, "meta": gin.H{}})
}
