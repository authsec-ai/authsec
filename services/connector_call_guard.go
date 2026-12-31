package services

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/connectoradapters"
	"github.com/authsec-ai/authsec/internal/tenancy"
)

// ConnectorCallGuard keeps connector actions safe to retry and limits how many
// a client runs. Its state is in Postgres, so it holds across replicas.
type ConnectorCallGuard struct{ db *gorm.DB }

// NewConnectorCallGuard returns the guard over db.
func NewConnectorCallGuard(db *gorm.DB) *ConnectorCallGuard { return &ConnectorCallGuard{db: db} }

const (
	connectorCallResultTTL      = 24 * time.Hour
	connectorCallResultMaxBytes = 256 << 10
	connectorCallsPerMinute     = 120
)

var (
	// ErrConnectorCallRunning: an earlier call with the key has no recorded
	// outcome. It is still running, or its process died.
	ErrConnectorCallRunning = errors.New("an earlier call with this Idempotency-Key has no recorded outcome")
	// ErrConnectorCallMismatch: the key was used with another input.
	ErrConnectorCallMismatch = errors.New("this Idempotency-Key was used with a different input")
)

// ConnectorCall names one keyed action call.
type ConnectorCall struct {
	WorkspaceID, ConnectorID, SubjectID uuid.UUID
	ClientID, ActionKey, Key            string
}

func (k ConnectorCall) where() (string, []any) {
	return ` WHERE workspace_id = ? AND connector_id = ? AND client_id = ? AND subject_id = ? AND action_key = ? AND idempotency_key = ?`,
		[]any{k.WorkspaceID, k.ConnectorID, k.ClientID, k.SubjectID, k.ActionKey, k.Key}
}

// ConnectorCallOutcome is what the caller of an action got.
type ConnectorCallOutcome struct {
	HTTPStatus int
	Result     *connectoradapters.Result // nil when the provider call failed
}

// ValidIdempotencyKey accepts 1 to 255 visible ASCII characters.
func ValidIdempotencyKey(key string) bool {
	if len(key) == 0 || len(key) > 255 {
		return false
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x21 || key[i] > 0x7e {
			return false
		}
	}
	return true
}

// Allow counts one action of client on a connector and reports whether it is
// within the limit per minute (CONNECTOR_ACTIONS_PER_MINUTE, 0 for none). When
// it is not, retryAfter is the number of seconds until the next window.
func (g *ConnectorCallGuard) Allow(ctx context.Context, ws, connector uuid.UUID, client string) (ok bool, retryAfter int, err error) {
	limit := connectorCallsPerMinute
	if n, perr := strconv.Atoi(os.Getenv("CONNECTOR_ACTIONS_PER_MINUTE")); perr == nil && n >= 0 {
		limit = n
	}
	if limit == 0 {
		return true, 0, nil
	}
	var row struct{ Calls, Wait int }
	err = tenancy.InWorkspace(ctx, g.db, ws, func(tx *gorm.DB) error {
		return tx.Raw(`INSERT INTO connector_call_window AS w (workspace_id, connector_id, client_id, window_start, calls)
			VALUES (?, ?, ?, date_trunc('minute', clock_timestamp()), 1)
			ON CONFLICT (workspace_id, connector_id, client_id) DO UPDATE
			   SET calls = CASE WHEN w.window_start >= EXCLUDED.window_start THEN w.calls + 1 ELSE 1 END,
			       window_start = GREATEST(w.window_start, EXCLUDED.window_start)
			RETURNING calls, ceil(extract(epoch FROM window_start + interval '1 minute' - clock_timestamp()))::int AS wait`,
			ws, connector, client).Scan(&row).Error
	})
	if err != nil {
		return false, 0, err
	}
	return row.Calls <= limit, max(row.Wait, 1), nil
}

type connectorCallRow struct {
	RequestHash string
	HTTPStatus  *int
	Response    []byte
}

func (r connectorCallRow) outcome() (*ConnectorCallOutcome, error) {
	out := &ConnectorCallOutcome{HTTPStatus: *r.HTTPStatus}
	if len(r.Response) > 0 {
		return out, json.Unmarshal(r.Response, &out.Result)
	}
	return out, nil
}

func inputHash(input map[string]interface{}) (string, error) {
	raw, err := json.Marshal(input) // map keys are sorted
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Finished returns what an earlier call with the key got, or nil when none has
// finished. It takes nothing, so a retry can be answered before anything that a
// new call needs: its share of the limit, a working connection.
func (g *ConnectorCallGuard) Finished(ctx context.Context, k ConnectorCall, input map[string]interface{}) (*ConnectorCallOutcome, error) {
	hash, err := inputHash(input)
	if err != nil {
		return nil, err
	}
	where, args := k.where()
	var row connectorCallRow
	err = tenancy.InWorkspace(ctx, g.db, k.WorkspaceID, func(tx *gorm.DB) error {
		return tx.Raw(`SELECT request_hash, http_status, response FROM connector_call_result`+where+
			` AND http_status IS NOT NULL AND expires_at >= now()`, args...).Scan(&row).Error
	})
	switch {
	case err != nil || row.HTTPStatus == nil:
		return nil, err
	case row.RequestHash != hash:
		return nil, ErrConnectorCallMismatch
	}
	return row.outcome()
}

// Begin takes the key for a call that is about to run. A nil outcome means the
// caller runs the action and must then call Finish. A non-nil one is what the
// first call with the key got: the action must not run again.
func (g *ConnectorCallGuard) Begin(ctx context.Context, k ConnectorCall, input map[string]interface{}) (*ConnectorCallOutcome, error) {
	hash, err := inputHash(input)
	if err != nil {
		return nil, err
	}
	where, args := k.where()
	var out *ConnectorCallOutcome
	err = tenancy.InWorkspace(ctx, g.db, k.WorkspaceID, func(tx *gorm.DB) error {
		if err := tx.Exec(`DELETE FROM connector_call_result`+where+` AND expires_at < now()`, args...).Error; err != nil {
			return err
		}
		ins := tx.Exec(`INSERT INTO connector_call_result
			(workspace_id, connector_id, client_id, subject_id, action_key, idempotency_key, request_hash, expires_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`, append(args, hash, time.Now().Add(connectorCallResultTTL))...)
		if ins.Error != nil || ins.RowsAffected == 1 {
			return ins.Error
		}
		var row connectorCallRow
		res := tx.Raw(`SELECT request_hash, http_status, response FROM connector_call_result`+where, args...).Scan(&row)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 { // released since: the caller may try again
			return ErrConnectorCallRunning
		}
		if row.RequestHash != hash {
			return ErrConnectorCallMismatch
		}
		if row.HTTPStatus == nil {
			return ErrConnectorCallRunning
		}
		out, err = row.outcome()
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Finish records what the call returned. A call that was refused (by the
// provider, or for its input before it was sent) did nothing, so its key is released and can be used again. Every other outcome
// is kept, also a failed connection: the provider may have acted on it.
func (g *ConnectorCallGuard) Finish(ctx context.Context, k ConnectorCall, o ConnectorCallOutcome) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	where, args := k.where()
	var response []byte
	if r := o.Result; r != nil {
		if r.Refused || (r.StatusCode >= 400 && r.StatusCode < 500 && r.StatusCode != http.StatusRequestTimeout) {
			return tenancy.InWorkspace(ctx, g.db, k.WorkspaceID, func(tx *gorm.DB) error {
				return tx.Exec(`DELETE FROM connector_call_result`+where, args...).Error
			})
		}
		kept := *r
		if len(kept.Body)+len(kept.Note) > connectorCallResultMaxBytes {
			kept.Body, kept.Note = nil, "The provider's answer was too large to keep for a retry."
		}
		var err error
		if response, err = json.Marshal(kept); err != nil {
			return err
		}
	}
	return tenancy.InWorkspace(ctx, g.db, k.WorkspaceID, func(tx *gorm.DB) error {
		return tx.Exec(`UPDATE connector_call_result SET http_status = ?, response = ?, finished_at = now()`+where,
			append([]any{o.HTTPStatus, response}, args...)...).Error
	})
}
