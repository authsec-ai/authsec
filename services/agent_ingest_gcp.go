package services

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
)

// POST /authsec/ingest/gcp/events/<connector id>: Google Cloud audit logs,
// exported by a log sink to Pub/Sub and pushed by a subscription.
//
// Pub/Sub can't send AuthSec's secret header. It signs each request with a
// Google id_token instead, for a service account the customer chooses. AuthSec
// keeps that account's address per connector and accepts a request only when
// Google signed the token, for that account and for this connector's audience.
// There is no secret to keep or leak.
//
// Pub/Sub sends a message again, for days, until it gets a 2xx. A message that
// can never be accepted is therefore answered 2xx and counted as rejected.

const (
	GCPEventIngestPath  = "/authsec/ingest/gcp/events"
	ingestSecretKindGCP = "gcp_pubsub"
)

var (
	// ErrGCPIngestNotFound: the connector has no Pub/Sub ingest.
	ErrGCPIngestNotFound = errors.New("no Pub/Sub ingest for this connector")
	// ErrGCPPushAccount: not a service account's address (400).
	ErrGCPPushAccount = errors.New("service_account must be the address of a Google Cloud service account")
	// ErrGCPConnectorRevoked: the connector is revoked (409).
	ErrGCPConnectorRevoked = errors.New("this Google Cloud connector is revoked")
)

// Accounts a person creates, and the ones Google creates in a project. Not
// Google's shared agents: any customer's subscription could act as one.
var gcpPushAccountRe = regexp.MustCompile(
	`^([a-z0-9][a-z0-9-]{4,61}@[a-z0-9][a-z0-9.-]{3,60}\.iam\.gserviceaccount\.com|[0-9]{6,20}-compute@developer\.gserviceaccount\.com|[a-z][a-z0-9-]{4,61}@appspot\.gserviceaccount\.com)$`)

// GCPIngestAudience is the audience the subscription's tokens must name.
func GCPIngestAudience(connectorID uuid.UUID) string {
	return "authsec:gcp-audit:" + connectorID.String()
}

// GCPIngestView is a connector's Pub/Sub ingest as the admin API shows it.
type GCPIngestView struct {
	ConnectorID    uuid.UUID  `json:"connector_id" gorm:"column:connector_id"`
	State          string     `json:"state" gorm:"-"`
	ServiceAccount string     `json:"service_account,omitempty" gorm:"column:push_account"`
	CreatedBy      string     `json:"created_by,omitempty" gorm:"column:created_by"`
	CreatedAt      *time.Time `json:"created_at,omitempty" gorm:"column:created_at"`
	ChangedAt      *time.Time `json:"changed_at,omitempty" gorm:"column:rotated_at"`
	RevokedAt      *time.Time `json:"revoked_at,omitempty" gorm:"column:revoked_at"`
	LastReceivedAt *time.Time `json:"last_received_at,omitempty" gorm:"column:last_received_at"`
	ReceivedCount  int64      `json:"received_count" gorm:"column:received_count"`
	RejectedCount  int64      `json:"rejected_count" gorm:"column:rejected_count"`
	EndpointPath   string     `json:"endpoint_path" gorm:"-"`
	Audience       string     `json:"audience" gorm:"-"`
}

type gcpConnectorRef struct {
	ID        uuid.UUID
	Container string // "projects/<id>", "folders/<id>" or "organizations/<id>"
	Status    string
}

func loadGCPConnector(tx *gorm.DB, ws, id uuid.UUID) (gcpConnectorRef, error) {
	var c models.CloudConnector
	err := tx.Select("id", "workspace_id", "provider", "scope_kind", "scope_id", "status").
		Where("workspace_id = ? AND id = ? AND provider = ?", ws, id, models.CloudProviderGCP).Take(&c).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return gcpConnectorRef{}, repositories.ErrCloudConnectorNotFound
	}
	if err != nil {
		return gcpConnectorRef{}, err
	}
	kind := map[string]string{models.CloudScopeProject: "projects/", models.CloudScopeFolder: "folders/", models.CloudScopeOrg: "organizations/"}[c.ScopeKind]
	return gcpConnectorRef{ID: c.ID, Container: kind + strings.TrimSpace(c.ScopeID), Status: c.Status}, nil
}

func readGCPIngest(tx *gorm.DB, ws, conn uuid.UUID) (GCPIngestView, error) {
	v := GCPIngestView{}
	var rows []GCPIngestView
	if err := tx.Raw(`SELECT connector_id, push_account, created_by, created_at, rotated_at, revoked_at, last_received_at, received_count, rejected_count
	                    FROM agent_ingest_secret WHERE workspace_id = ? AND connector_id = ? AND kind = ?`,
		ws, conn, ingestSecretKindGCP).Scan(&rows).Error; err != nil {
		return v, err
	}
	v.State = AgentEventStreamNotConfigured
	if len(rows) > 0 {
		v = rows[0]
		v.State = AgentEventStreamActive
		if v.RevokedAt != nil {
			v.State = AgentEventStreamRevoked
		}
	}
	v.ConnectorID, v.EndpointPath, v.Audience = conn, GCPEventIngestPath+"/"+conn.String(), GCPIngestAudience(conn)
	return v, nil
}

// gcpPushHash is what an accepted request proves: this connector's audience
// and the account that signed. It fills the table's secret_hash.
func gcpPushHash(connectorID uuid.UUID, account string) string {
	sum := sha256.Sum256([]byte(GCPIngestAudience(connectorID) + "|" + account))
	return hex.EncodeToString(sum[:])
}

// EnableGCP accepts pushes signed for account on the connector, in place of any
// account set before.
func (s *CollectorService) EnableGCP(ctx context.Context, ws, connectorID uuid.UUID, account, actor string) (GCPIngestView, error) {
	var v GCPIngestView
	account = strings.ToLower(strings.TrimSpace(account))
	if !gcpPushAccountRe.MatchString(account) || strings.Contains(account, "@gcp-sa-") {
		return v, ErrGCPPushAccount
	}
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		conn, err := loadGCPConnector(tx, ws, connectorID)
		if err != nil {
			return err
		}
		if conn.Status == models.CloudConnectorRevoked {
			return ErrGCPConnectorRevoked
		}
		if err := tx.Exec(`INSERT INTO agent_ingest_secret (connector_id, workspace_id, kind, secret_hash, secret_prefix, push_account, created_by)
		                   VALUES (?, ?, ?, ?, '', ?, ?)
		                   ON CONFLICT (workspace_id, connector_id, kind) DO UPDATE SET
		                     secret_hash = EXCLUDED.secret_hash, push_account = EXCLUDED.push_account, rotated_at = now(), revoked_at = NULL`,
			connectorID, ws, ingestSecretKindGCP, gcpPushHash(connectorID, account), account, truncate(strings.TrimSpace(actor), 200)).Error; err != nil {
			return err
		}
		v, err = readGCPIngest(tx, ws, connectorID)
		return err
	})
	return v, err
}

// GetGCP returns the connector's ingest (not_configured when none).
func (s *CollectorService) GetGCP(ctx context.Context, ws, connectorID uuid.UUID) (GCPIngestView, error) {
	var v GCPIngestView
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		if _, err := loadGCPConnector(tx, ws, connectorID); err != nil {
			return err
		}
		var err error
		v, err = readGCPIngest(tx, ws, connectorID)
		return err
	})
	return v, err
}

// RevokeGCP stops the connector's ingest.
func (s *CollectorService) RevokeGCP(ctx context.Context, ws, connectorID uuid.UUID) (GCPIngestView, error) {
	var v GCPIngestView
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		if _, err := loadGCPConnector(tx, ws, connectorID); err != nil {
			return err
		}
		res := tx.Exec(`UPDATE agent_ingest_secret SET revoked_at = COALESCE(revoked_at, now())
		                 WHERE workspace_id = ? AND connector_id = ? AND kind = ?`, ws, connectorID, ingestSecretKindGCP)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrGCPIngestNotFound
		}
		var err error
		v, err = readGCPIngest(tx, ws, connectorID)
		return err
	})
	return v, err
}

// AuthenticateGCP resolves a push request's id_token to the connector it was
// made for, or nil when it proves nothing. An error is a failure of AuthSec's
// own, never an invalid token.
func (s *CollectorService) AuthenticateGCP(ctx context.Context, connectorID uuid.UUID, bearer string) (*CollectorPrincipal, error) {
	// Before Google's keys are needed: is this a connector that accepts pushes?
	var cred struct {
		WorkspaceID uuid.UUID
		SecretHash  string
	}
	// TENANT-EXEMPT: the connector id in the path decides the workspace, so it is looked up across workspaces (as the Azure secret is); nothing is accepted until the token below proves the sender, and everything after runs under this row's workspace.
	res := s.db.WithContext(ctx).Table("agent_ingest_secret").Select("workspace_id", "secret_hash").
		Where("connector_id = ? AND kind = ? AND revoked_at IS NULL", connectorID, ingestSecretKindGCP).Limit(1).Scan(&cred)
	if res.Error != nil || res.RowsAffected == 0 {
		return nil, res.Error
	}
	consoleSSOMu.RLock()
	google := consoleSSOProfiles["google"]
	consoleSSOMu.RUnlock()
	id, err := verifyConsoleIDToken(google, GCPIngestAudience(connectorID), strings.TrimSpace(bearer), nil)
	if errors.Is(err, errJWKSUnavailable) {
		return nil, err
	}
	if err != nil || !id.EmailVerified || gcpPushHash(connectorID, id.Email) != cred.SecretHash {
		return nil, nil
	}
	var conn gcpConnectorRef
	err = tenancy.InWorkspaceRead(ctx, s.db, cred.WorkspaceID, func(tx *gorm.DB) error {
		var err error
		conn, err = loadGCPConnector(tx, cred.WorkspaceID, connectorID)
		return err
	})
	if errors.Is(err, repositories.ErrCloudConnectorNotFound) || err == nil && conn.Status == models.CloudConnectorRevoked {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &CollectorPrincipal{WorkspaceID: cred.WorkspaceID, ConnectorID: connectorID, Scope: conn.Container}, nil
}

// IngestGCP takes one Pub/Sub message. A project's connector takes that
// project's log only. An organization's or folder's takes any project's: the
// customer's own sink decides which, and AuthSec can't check it from here.
func (s *CollectorService) IngestGCP(ctx context.Context, p CollectorPrincipal, body []byte) (CollectorResult, error) {
	res := CollectorResult{Received: 1}
	var events []agentruntime.Event
	raw, err := agentruntime.SplitPubSubBody(body)
	if err != nil {
		res.Rejected = 1
	} else {
		r := agentruntime.ParseGCPRecord(raw)
		switch {
		case r.Skipped:
			res.Skipped = 1
		case r.Err != nil || len(r.Event.EventID) > agentEvidenceMaxIDLen:
			res.Rejected = 1
		case strings.HasPrefix(p.Scope, "projects/") && r.Container != p.Scope:
			res.Rejected, res.RejectedTenant = 1, 1
		default:
			events = append(events, r.Event)
		}
	}
	err = tenancy.InWorkspace(ctx, s.db, p.WorkspaceID, func(tx *gorm.DB) error {
		upd := tx.Exec(`UPDATE agent_ingest_secret SET received_count = received_count + ?, rejected_count = rejected_count + ?,
		                       last_received_at = CASE WHEN ? > 0 THEN now() ELSE last_received_at END
		                 WHERE workspace_id = ? AND connector_id = ? AND kind = ? AND revoked_at IS NULL`,
			len(events), res.Rejected, len(events), p.WorkspaceID, p.ConnectorID, ingestSecretKindGCP)
		if upd.Error != nil {
			return upd.Error
		}
		if upd.RowsAffected == 0 {
			return ErrAgentEventUnauthenticated
		}
		return nil
	})
	if err != nil {
		return res, err
	}
	return s.dispatchCollected(ctx, p, agentruntime.DeliveryGCPPubSub, events, res)
}
