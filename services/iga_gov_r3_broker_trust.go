package services

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// Broker role trust verification (decision Q8, 2026-12-21; AS-327, AS-328).
//
// The R3 broker (DECISION R3-12) assumes a customer's bound role with
// AuthSec's own principal and the connector's ExternalId. What a CloudTrail
// record of that role proves depends on who else may assume it, so the
// role's trust policy is read (iam:GetRole through the connector's discovery
// role, RuntimeBrokerDeps.TrustDocument) and classified
// (awsdiscovery.ClassifyBrokerTrust):
//
//	exclusive           only AuthSec's principal, with this connector's
//	                    ExternalId, and it may set SourceIdentity and tags
//	non_exclusive       another principal, a wildcard, an account root, a
//	                    service or federation, NotPrincipal/NotAction, or
//	                    AuthSec's principal without the ExternalId
//	requirements_unmet  no other path, but AuthSec is not trusted or may not
//	                    set SourceIdentity / tag the session
//	unverified          the document could not be read
//
// Binding kinds: a NEW binding asked for as dedicated is created only with
// an exclusive trust (422 broker_role_trust_not_exclusive /
// broker_role_trust_unverified). Every other binding -- legacy (bound before
// migration 500) and shared (new, not dedicated) -- is only flagged: its
// activation and behaviour never depend on the check, and its sessions never
// link above "supporting" (services/agent_tracking_link.go).
//
// RunBrokerTrustWorker re-checks active bindings every brokerTrustRecheck and
// records drift (a state or document change) as broker_role.trust_drift. A
// failed read changes nothing recorded except trust_detail.last_attempt: an
// unreadable document is not evidence of a change, and the exclusive interval
// simply stops advancing. Never stored: the document, a principal ARN, a
// condition value, the ExternalId or error text.

// Broker trust events and refusal codes.
const (
	GovEventBrokerRoleTrustChecked = "broker_role.trust_checked"
	GovEventBrokerRoleTrustDrift   = "broker_role.trust_drift"

	GovCodeBrokerTrustNotExclusive = "broker_role_trust_not_exclusive"
	GovCodeBrokerTrustUnverified   = "broker_role_trust_unverified"
)

// Binding kinds (migration 500).
const (
	BrokerBindingLegacy    = "legacy"
	BrokerBindingShared    = "shared"
	BrokerBindingDedicated = "dedicated"
)

// brokerTrustRecheck is how often an active binding's trust is re-read.
const brokerTrustRecheck = time.Hour

// brokerTrustGate: migration 500's columns.
var brokerTrustGate = &agentSchemaGate{head: "500", relations: []string{"iga_gov_runtime_broker_role"},
	columns: [][2]string{{"iga_gov_runtime_broker_role", "binding_kind"}, {"iga_gov_runtime_broker_role", "trust_state"},
		{"iga_gov_runtime_broker_role", "trust_exclusive_from"}, {"iga_gov_runtime_broker_role", "trust_exclusive_to"},
		{"iga_gov_runtime_broker_role", "trust_drift_at"}}}

// brokerRoleName is the role name GetRole takes: the last path segment of
// the ARN's role/... resource.
func brokerRoleName(roleARN string) string {
	_, res, ok := strings.Cut(roleARN, ":role/")
	if !ok {
		return ""
	}
	if i := strings.LastIndex(res, "/"); i >= 0 {
		res = res[i+1:]
	}
	return res
}

// brokerTrustRead reads and classifies one role's trust. read is false when
// the document could not be obtained (the verdict is then unverified with a
// reason code; the error text is never kept).
func brokerTrustRead(ctx context.Context, deps *RuntimeBrokerDeps, ws, connectorID uuid.UUID, roleARN string) (v awsdiscovery.BrokerTrustVerdict, read bool) {
	unread := func(reason string) (awsdiscovery.BrokerTrustVerdict, bool) {
		return awsdiscovery.BrokerTrustVerdict{State: awsdiscovery.BrokerTrustUnverified, Reasons: []string{reason},
			OtherPrincipalKinds: []string{}, ExternalID: "not_applicable", Classifier: awsdiscovery.BrokerTrustClassifier}, false
	}
	if deps == nil || deps.TrustDocument == nil || deps.Inputs == nil {
		return unread("trust_reader_not_configured")
	}
	name := brokerRoleName(roleARN)
	if name == "" {
		return unread("role_arn_unreadable")
	}
	in, err := deps.Inputs(ctx, ws, connectorID)
	if err != nil || in == nil {
		return unread("connector_unavailable")
	}
	doc, err := deps.TrustDocument(ctx, ws, connectorID, name)
	if err != nil {
		return unread("trust_read_failed")
	}
	return awsdiscovery.ClassifyBrokerTrust(doc, deps.Principal, in.ExternalID), true
}

// brokerTrustDetail is trust_detail for a verdict, with the review flag.
func brokerTrustDetail(v awsdiscovery.BrokerTrustVerdict, kind string) json.RawMessage {
	m := map[string]any{"classifier": v.Classifier, "reasons": v.Reasons, "statements": v.Statements,
		"assume_paths": v.AssumePaths, "other_principal_kinds": v.OtherPrincipalKinds, "external_id": v.ExternalID,
		"set_source_identity": v.SetSourceIdentity, "tag_session": v.TagSession, "checked_by": "discovery_role"}
	if kind != BrokerBindingDedicated || v.State != awsdiscovery.BrokerTrustExclusive {
		// Flag only: never a change of activation or behaviour.
		m["review"] = "required"
	}
	b, _ := json.Marshal(m)
	return b
}

// recordBrokerTrust records one check of a binding under the caller's
// workspace transaction: it locks the row, writes the verdict and, when the
// state or the document changed since the last successful check, a
// broker_role.trust_drift event (the first successful check writes
// broker_role.trust_checked).
//
// suspendable (migration 515 verified) turns on decision Q2 for a DEDICATED
// binding: a confirmed loss of exclusive trust suspends new sessions and an
// exclusive read restores them (applyBrokerSuspension). Shared and legacy
// bindings are never suspended.
func recordBrokerTrust(tx *gorm.DB, ws, roleID uuid.UUID, v awsdiscovery.BrokerTrustVerdict, read, suspendable bool, now time.Time) (drift bool, err error) {
	var row models.IGAGovRuntimeBrokerRole
	if err := tx.Where("workspace_id = ? AND id = ?", ws, roleID).Clauses(lockForUpdate()).Take(&row).Error; err != nil {
		return false, err
	}
	if !read {
		detail := map[string]any{}
		_ = json.Unmarshal(row.TrustDetail, &detail)
		if row.TrustCheckedAt == nil {
			_ = json.Unmarshal(brokerTrustDetail(v, row.BindingKind), &detail)
		}
		detail["last_attempt"] = map[string]any{"result": "unreadable", "reasons": v.Reasons, "at": now.UTC().Format(time.RFC3339)}
		b, _ := json.Marshal(detail)
		return false, tx.Model(&models.IGAGovRuntimeBrokerRole{}).Where("workspace_id = ? AND id = ?", ws, roleID).
			Update("trust_detail", json.RawMessage(b)).Error
	}
	first := row.TrustCheckedAt == nil
	docChanged := row.TrustHash != nil && *row.TrustHash != v.Hash
	drift = !first && (row.TrustState != v.State || docChanged)
	upd := map[string]any{"trust_state": v.State, "trust_checked_at": now, "trust_hash": v.Hash,
		"trust_detail": brokerTrustDetail(v, row.BindingKind)}
	if v.State == awsdiscovery.BrokerTrustExclusive {
		if row.TrustState == awsdiscovery.BrokerTrustExclusive && !docChanged && row.TrustExclusiveFrom != nil {
			upd["trust_exclusive_to"] = now
		} else {
			upd["trust_exclusive_from"], upd["trust_exclusive_to"] = now, now
		}
	}
	if drift {
		upd["trust_drift_at"] = now
	}
	if err := tx.Model(&models.IGAGovRuntimeBrokerRole{}).Where("workspace_id = ? AND id = ?", ws, roleID).Updates(upd).Error; err != nil {
		return false, err
	}
	payload := map[string]any{"broker_role_id": roleID, "role_arn": row.RoleARN, "binding_kind": row.BindingKind,
		"trust_state": v.State, "reasons": v.Reasons, "classifier": v.Classifier}
	switch {
	case first:
		if err := appendGovEvent(tx, ws, GovEventBrokerRoleTrustChecked, models.GovActorSystem, runtimeSystemActor, govEventRefs{}, payload); err != nil {
			return false, err
		}
	case drift:
		payload["previous_trust_state"], payload["document_changed"] = row.TrustState, docChanged
		if err := appendGovEvent(tx, ws, GovEventBrokerRoleTrustDrift, models.GovActorSystem, runtimeSystemActor, govEventRefs{}, payload); err != nil {
			return false, err
		}
	}
	if suspendable {
		if err := applyBrokerSuspension(tx, ws, row, v, docChanged, now); err != nil {
			return false, err
		}
	}
	return drift, nil
}

// CheckBrokerRoleTrust reads, classifies and records one binding's trust.
func CheckBrokerRoleTrust(ctx context.Context, db *gorm.DB, ws, roleID uuid.UUID) (awsdiscovery.BrokerTrustVerdict, bool, error) {
	var row models.IGAGovRuntimeBrokerRole
	if err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		return tx.Where("workspace_id = ? AND id = ?", ws, roleID).Take(&row).Error
	}); err != nil {
		return awsdiscovery.BrokerTrustVerdict{}, false, err
	}
	v, read := brokerTrustRead(ctx, CurrentRuntimeBrokerDeps(), ws, row.ConnectorID, row.RoleARN)
	// TENANT-EXEMPT: the schema check reads the Postgres catalog only.
	suspendable, _ := brokerSuspendGate.status(db)
	var drift bool
	err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		var err error
		drift, err = recordBrokerTrust(tx, ws, roleID, v, read, suspendable, time.Now().UTC())
		return err
	})
	if drift {
		log.Printf("[runtime] workspace %s: broker role %s: trust drift to %s", ws, roleID, v.State)
	}
	return v, drift, err
}

// BrokerTrustPass re-checks every active binding not checked within
// brokerTrustRecheck, workspace by workspace. It does nothing while the
// schema (062, 500) is missing or no trust reader is installed.
func BrokerTrustPass(ctx context.Context, db *gorm.DB) error {
	// TENANT-EXEMPT: the schema checks read the Postgres catalog only.
	if ok, _ := brokerTrustGate.status(db); !ok {
		return nil
	}
	// TENANT-EXEMPT: the schema checks read the Postgres catalog only.
	if ok, _ := trackingBrokerGate.status(db); !ok {
		return nil
	}
	if d := CurrentRuntimeBrokerDeps(); d == nil || d.TrustDocument == nil {
		return nil
	}
	wss, err := listWorkspaceIDs(ctx, db)
	if err != nil {
		return err
	}
	cutoff := time.Now().UTC().Add(-brokerTrustRecheck)
	var errs []error
	for _, ws := range wss {
		if ws == uuid.Nil {
			continue // the platform row holds no bindings
		}
		var due []models.IGAGovRuntimeBrokerRole
		if err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
			return tx.Where("workspace_id = ? AND state = ? AND (trust_checked_at IS NULL OR trust_checked_at < ?)", ws, "active", cutoff).
				Order("trust_checked_at NULLS FIRST, id").Limit(100).Find(&due).Error
		}); err != nil {
			errs = append(errs, err)
			continue
		}
		for _, r := range due {
			if _, _, err := CheckBrokerRoleTrust(ctx, db, ws, r.ID); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// RunBrokerTrustWorker runs BrokerTrustPass every interval until ctx ends
// (AUTHSEC_DISABLE_BROKER_TRUST_CHECK=true keeps cmd/main.go from starting
// it). It does nothing while R3 is unavailable.
func RunBrokerTrustWorker(ctx context.Context, db *gorm.DB, interval time.Duration) {
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	for {
		if PolicyR3On() {
			if err := BrokerTrustPass(ctx, db); err != nil {
				log.Printf("[runtime] broker trust check: %v", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}
