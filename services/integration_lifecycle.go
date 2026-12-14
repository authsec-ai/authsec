package services

// The lifecycle of an AWS integration after it is connected (P2-DECISIONS
// D-89 as revised 2026-12-08; migration 370).
//
// "Deleted is not the same as can't see" (the industry behaviour of AWS
// Security Hub and Prisma Cloud): a scan that cannot assume the role or is
// denied everywhere retires nothing (internal/igagraph canEnd) and the
// connection reads "access lost" (internal/igaread/connections.go). Removing
// the integration is different: the operator says the account is no longer
// AuthSec's to watch. So:
//
//   - REMOVE (DELETE /authsec/discovery/aws/connectors/:id) revokes the
//     connector as before (status revoked, ExternalId purged from Vault,
//     schedule off) and then ARCHIVES what it collected, in one workspace
//     transaction (ArchiveAWSIntegration): its graph support ends and the
//     objects no other source supports retire as integration_removed (with
//     lifecycle events, so Changes records it); its open agent findings
//     resolve (resolved_reason integration_removed); its open and accepted
//     exposures close (status closed, never fixed); its open cases whose
//     every alert is its own close by the system (outcome
//     integration_removed), resolving their alerts, and its alerts in no open
//     case resolve (outcome not_recorded); its event stream, enforcement
//     binding and remediation bindings are marked revoked in AuthSec's
//     records. Nothing is deleted and nothing in AWS is called. The audit log
//     and the governance log keep everything.
//   - PURGE (POST .../connectors/:id/purge, a removed connector only, with the
//     account id typed back) deletes every last bit of what the integration
//     collected or derived, the connector row included, and says table by
//     table what it deleted (integration_purge.go). Only the audit log keeps
//     the record that the removal and the purge happened.
//
// A second removal archives nothing new. A purge deletes the connector, so a
// second purge of it answers 404.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/igagraph"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
)

// IntegrationRemovedReason is the reason every archived record carries.
const IntegrationRemovedReason = "integration_removed"

// AgentCaseOutcomeIntegrationRemoved is the outcome of a case the system
// closed because its integration was removed (migration 370). Never accepted
// from a client (ValidAgentCaseOutcome).
const AgentCaseOutcomeIntegrationRemoved = "integration_removed"

// Error codes of the lifecycle routes.
const (
	IntegrationCodeNotRemoved      = "integration_not_removed"
	IntegrationCodeConfirmMismatch = "confirm_mismatch"
)

// Governance log entries.
const (
	GovCatIntegration          = "integration"
	GovEventIntegrationRemoved = "integration.removed"
	GovEventIntegrationPurged  = "integration.purged"
)

func init() {
	GovEventVocabulary = append(GovEventVocabulary,
		GovEventKind{GovEventIntegrationRemoved, GovCatIntegration, GovObjConnector, "An AWS integration was removed: collection stopped and what it found was archived out of the screens (nothing deleted)."},
		GovEventKind{GovEventIntegrationPurged, GovCatIntegration, GovObjConnector, "A removed AWS integration's collected data was purged; the entry counts the rows deleted and kept, per table."},
	)
}

// integrationSystemActor is the case actor of a close the removal causes.
var integrationSystemActor = agentCaseActor{kind: models.GovActorSystem, id: "integration_removal", by: agentCaseSystem}

// IntegrationArchiveGraph is what the removal did to the graph.
type IntegrationArchiveGraph struct {
	// Available is false when the graph schema is absent (nothing to retire);
	// Reason says so.
	Available bool    `json:"available"`
	Reason    *string `json:"reason"`
	igagraph.RetireConnectorResult
}

// IntegrationCaseLeftOpen is an open case of the integration the removal did
// not close, and why: it holds alerts of another integration
// (other_integrations), something in it is pending (pending: a release
// request, a pending change or an unfinished fix), or no person removed the
// integration (no_person: an alert is resolved by a person).
type IntegrationCaseLeftOpen struct {
	CaseID uuid.UUID `json:"case_id"`
	Number int       `json:"number"`
	Why    string    `json:"why"`
}

// IntegrationArchive is what one removal archived.
type IntegrationArchive struct {
	ConnectorID      uuid.UUID               `json:"connector_id"`
	AccountID        string                  `json:"account_id"`
	RemovedAt        *time.Time              `json:"removed_at"`
	Graph            IntegrationArchiveGraph `json:"graph"`
	FindingsResolved int                     `json:"findings_resolved"`
	ExposuresClosed  int                     `json:"exposures_closed"`
	CasesClosed      int                     `json:"cases_closed"`
	AlertsResolved   int                     `json:"alerts_resolved"`
	// CasesLeftOpen are open cases with this integration's alerts that stay
	// open (never null).
	CasesLeftOpen              []IntegrationCaseLeftOpen `json:"cases_left_open"`
	EventStreamRevoked         bool                      `json:"event_stream_revoked"`
	EnforcementBindingRevoked  bool                      `json:"enforcement_binding_revoked"`
	RemediationBindingsRevoked int                       `json:"remediation_bindings_revoked"`
	// AgentsRetired are the W7 agents whose only source was this
	// integration, retired with reason integration_removed;
	// AgentAsksClosed the open "every source reports it gone" asks about
	// them the system withdrew.
	AgentsRetired   int `json:"agents_retired"`
	AgentAsksClosed int `json:"agent_asks_closed"`
}

// archiveAgents retires the agents whose only source was the removed
// connector and withdraws the deleted-at-source asks about them: the
// integration was removed, so nobody needs to be asked where they went.
// Removal and purge both run it (idempotent: a retired agent is not read
// again), so an agent the sweep marked between the two is settled too.
func archiveAgents(tx *gorm.DB, ws, id uuid.UUID, account string, now time.Time, out *IntegrationArchive) error {
	retired, err := retireAgentsOfRemovedConnector(tx, ws, id, account)
	if err != nil {
		return fmt.Errorf("retire agents: %w", err)
	}
	why := AgentEndedIntegrationRemoved + ": the AWS integration (account " + account + ") was removed and the agent retired with it."
	for _, a := range retired {
		n, err := closeAgentAsksOfReasonTx(tx, ws, a.ID, AskReasonDeletedAtSource, why, now)
		if err != nil {
			return fmt.Errorf("close asks of agent %s: %w", a.ID, err)
		}
		out.AgentAsksClosed += n
	}
	out.AgentsRetired += len(retired)
	return nil
}

// SecretDeleter removes a secret by path (the Vault client).
type SecretDeleter interface {
	DeleteSecret(path string) error
}

// removedAWSConnector is the connector row the lifecycle reads.
type removedAWSConnector struct {
	ID        uuid.UUID  `gorm:"column:id"`
	ScopeID   string     `gorm:"column:scope_id"`
	Status    string     `gorm:"column:status"`
	RevokedAt *time.Time `gorm:"column:revoked_at"`
	PurgedAt  *time.Time `gorm:"column:purged_at"`
}

// loadRemovedAWSConnector reads an AWS connector of ws, refusing one that is
// not removed (409) or not there (404, also another workspace's).
func loadRemovedAWSConnector(tx *gorm.DB, ws, id uuid.UUID) (*removedAWSConnector, error) {
	var rows []removedAWSConnector
	if err := tx.Raw(`SELECT id, scope_id, status, revoked_at, purged_at FROM cloud_connector
	                   WHERE workspace_id = ? AND id = ? AND provider = ? FOR UPDATE`, ws, id, models.CloudProviderAWS).
		Scan(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, repositories.ErrCloudConnectorNotFound
	}
	if rows[0].Status != models.CloudConnectorRevoked {
		return nil, govErr(http.StatusConflict, IntegrationCodeNotRemoved,
			"Remove the integration first: its data is purged only after collection has stopped.", nil)
	}
	return &rows[0], nil
}

// graphSchemaFor says whether the graph tables a removal writes exist: an
// absent schema has no graph to retire (SPEC-iga-phase2-graph.md §2.8). A
// catalog error is an error, never "absent".
func graphSchemaFor(db *gorm.DB) (bool, error) {
	for _, rel := range []string{"iga_pipeline_lease", "iga_object_support", "iga_lifecycle_event", "iga_publication"} {
		ok, err := repositories.HasRelation(db, rel)
		if err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

// ArchiveAWSIntegration archives a removed AWS connector's data (the header
// above), in one transaction under ws's row-level security. removedBy is the
// person who removed it (nil for an automation client: then cases and alerts
// are left as they are, named in CasesLeftOpen). secrets, when set, deletes
// the revoked enforcement binding's ExternalId after the commit, as the
// enforcement revoke does.
func ArchiveAWSIntegration(ctx context.Context, db *gorm.DB, ws, id uuid.UUID, removedBy *uuid.UUID, secrets SecretDeleter) (*IntegrationArchive, error) {
	graph, err := graphSchemaFor(db) // TENANT-EXEMPT: Postgres catalog only (to_regclass), no workspace rows.
	if err != nil {
		return nil, err
	}
	out := &IntegrationArchive{ConnectorID: id, CasesLeftOpen: []IntegrationCaseLeftOpen{}}
	var enforcementRefs []string
	err = tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		c, err := loadRemovedAWSConnector(tx, ws, id)
		if err != nil {
			return err
		}
		enforcementRefs, err = archiveAWSIntegrationTx(tx, ws, id, c, removedBy, graph, out)
		return err
	})
	if err != nil {
		return nil, err
	}
	if secrets != nil {
		for _, ref := range enforcementRefs {
			if derr := secrets.DeleteSecret(ref); derr != nil {
				log.Printf("[integration] connector %s removed; deleting its enforcement external id failed: %v", id, derr)
			}
		}
	}
	return out, nil
}

// archiveAWSIntegrationTx is the archive of a removed connector c on the
// caller's workspace transaction: the removal runs it, and the purge runs it
// first so that whatever it closes is closed by the same rules before it is
// deleted. It returns the enforcement ExternalId paths to delete after the
// commit.
func archiveAWSIntegrationTx(tx *gorm.DB, ws, id uuid.UUID, c *removedAWSConnector, removedBy *uuid.UUID, graph bool, out *IntegrationArchive) ([]string, error) {
	var err error
	out.AccountID, out.RemovedAt = c.ScopeID, c.RevokedAt
	now := time.Now().UTC()
	if out.Graph, err = archiveGraph(tx, ws, id, graph, now); err != nil {
		return nil, err
	}
	if out.FindingsResolved, err = archiveFindings(tx, ws, id, now); err != nil {
		return nil, err
	}
	if out.ExposuresClosed, err = archiveExposures(tx, ws, id, now); err != nil {
		return nil, err
	}
	if err := archiveCasesAndAlerts(tx, ws, id, c.ScopeID, removedBy, now, out); err != nil {
		return nil, err
	}
	enforcementRefs, err := archiveBindings(tx, ws, id, removedBy, out)
	if err != nil {
		return nil, err
	}
	if err := archiveAgents(tx, ws, id, c.ScopeID, now, out); err != nil {
		return nil, err
	}
	kind, actor := models.GovActorSystem, "integration_removal"
	if removedBy != nil {
		kind, actor = models.GovActorUser, removedBy.String()
	}
	return enforcementRefs, appendGovEvent(tx, ws, GovEventIntegrationRemoved, kind, actor, govEventRefs{}, map[string]any{
		"connector_id": id, "account_id": c.ScopeID, "graph": out.Graph,
		"findings_resolved": out.FindingsResolved, "exposures_closed": out.ExposuresClosed,
		"cases_closed": out.CasesClosed, "alerts_resolved": out.AlertsResolved, "cases_left_open": out.CasesLeftOpen,
		"event_stream_revoked": out.EventStreamRevoked, "enforcement_binding_revoked": out.EnforcementBindingRevoked,
		"remediation_bindings_revoked": out.RemediationBindingsRevoked, "agents_retired": out.AgentsRetired,
		"agent_asks_closed": out.AgentAsksClosed,
	})
}

// archiveGraph retires the connector's graph (igagraph.RetireConnector).
func archiveGraph(tx *gorm.DB, ws, id uuid.UUID, available bool, now time.Time) (IntegrationArchiveGraph, error) {
	if !available {
		reason := "The graph schema is not installed on this server: there is no graph to retire."
		return IntegrationArchiveGraph{Reason: &reason}, nil
	}
	res, err := igagraph.RetireConnector(tx, ws, id, now)
	if err != nil {
		return IntegrationArchiveGraph{}, fmt.Errorf("retire the graph: %w", err)
	}
	return IntegrationArchiveGraph{Available: true, RetireConnectorResult: res}, nil
}

// archiveFindings resolves the connector's open agent findings.
func archiveFindings(tx *gorm.DB, ws, id uuid.UUID, now time.Time) (int, error) {
	res := tx.Exec(`UPDATE agent_finding SET state = 'resolved', resolved_at = ?, resolved_reason = ?, updated_at = ?
	                 WHERE workspace_id = ? AND connector_id = ? AND state = 'open'`,
		now, IntegrationRemovedReason, now, ws, id)
	return int(res.RowsAffected), res.Error
}

// archiveExposures closes the connector's open and accepted exposures: they
// leave the open list unfixed (status closed), each logged.
func archiveExposures(tx *gorm.DB, ws, id uuid.UUID, now time.Time) (int, error) {
	var ids []uuid.UUID
	if err := tx.Raw(`UPDATE exposure SET status = ?, status_reason = 'integration removed', accepted_at = NULL,
	                         accepted_by = NULL, accepted_until = NULL, updated_at = ?
	                   WHERE workspace_id = ? AND connector_id = ? AND status IN ?
	               RETURNING id`, ExposureClosed, now, ws, id, []string{ExposureOpen, ExposureAccepted}).
		Scan(&ids).Error; err != nil {
		return 0, err
	}
	for _, eid := range ids {
		if err := appendGovEvent(tx, ws, GovEventExposureClosed, models.GovActorSystem, "integration_removal", govEventRefs{},
			map[string]any{"exposure_id": eid, "connector_id": id, "reason": IntegrationRemovedReason}); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}

// archiveCasesAndAlerts closes, by the case close rule, every open case whose
// every alert is this connector's (system actor, outcome
// integration_removed; its alerts resolve naming removedBy), then resolves
// the connector's alerts that are in no open case (outcome not_recorded).
// Open cases that also hold another integration's alerts, or have something
// pending, stay open and are listed.
func archiveCasesAndAlerts(tx *gorm.DB, ws, id uuid.UUID, account string, removedBy *uuid.UUID, now time.Time, out *IntegrationArchive) error {
	if err := lockAgentCases(tx, ws); err != nil {
		return err
	}
	var cases []struct {
		ID     uuid.UUID
		Number int
		Mixed  bool
	}
	if err := tx.Raw(`SELECT c.id, c.number,
	                         EXISTS (SELECT 1 FROM agent_case_alert ca JOIN agent_alert a ON a.workspace_id = ca.workspace_id AND a.id = ca.alert_id
	                                  WHERE ca.workspace_id = c.workspace_id AND ca.case_id = c.id AND a.connector_id <> ?) AS mixed
	                    FROM agent_case c
	                   WHERE c.workspace_id = ? AND c.state = 'open'
	                     AND EXISTS (SELECT 1 FROM agent_case_alert ca JOIN agent_alert a ON a.workspace_id = ca.workspace_id AND a.id = ca.alert_id
	                                  WHERE ca.workspace_id = c.workspace_id AND ca.case_id = c.id AND a.connector_id = ?)
	                   ORDER BY c.number`, id, ws, id).Scan(&cases).Error; err != nil {
		return err
	}
	reason := fmt.Sprintf("Its alerts came from AWS account %s, whose integration was removed.", account)
	for _, k := range cases {
		switch {
		case k.Mixed:
			out.CasesLeftOpen = append(out.CasesLeftOpen, IntegrationCaseLeftOpen{CaseID: k.ID, Number: k.Number, Why: "other_integrations"})
			continue
		case removedBy == nil:
			out.CasesLeftOpen = append(out.CasesLeftOpen, IntegrationCaseLeftOpen{CaseID: k.ID, Number: k.Number, Why: "no_person"})
			continue
		}
		c, err := getAgentCase(tx, ws, k.ID)
		if err != nil {
			return err
		}
		ch, err := closeAgentCaseTx(tx, ws, c, agentCaseCloseSpec{outcome: AgentCaseOutcomeIntegrationRemoved, reason: reason,
			system: true, alertActor: removedBy}, integrationSystemActor, now)
		var ge *GovError
		if errors.As(err, &ge) && ge.Code == GovCodeCaseHasPending {
			out.CasesLeftOpen = append(out.CasesLeftOpen, IntegrationCaseLeftOpen{CaseID: k.ID, Number: k.Number, Why: "pending"})
			continue
		}
		if err != nil {
			return err
		}
		out.CasesClosed++
		out.AlertsResolved += len(ch.AlertIDs)
	}
	if removedBy == nil {
		return nil
	}
	var alerts []uuid.UUID
	if err := tx.Raw(`SELECT a.id FROM agent_alert a
	                   WHERE a.workspace_id = ? AND a.connector_id = ? AND a.state IN ?
	                     AND NOT EXISTS (SELECT 1 FROM agent_case_alert ca
	                                       JOIN agent_case c ON c.workspace_id = ca.workspace_id AND c.id = ca.case_id
	                                      WHERE ca.workspace_id = a.workspace_id AND ca.alert_id = a.id AND c.state = 'open')
	                   ORDER BY a.id`, ws, id, []string{AgentAlertOpen, AgentAlertAcknowledged, AgentAlertReopened}).
		Scan(&alerts).Error; err != nil {
		return err
	}
	why := clipReason("Integration removed: "+reason, 1000)
	for _, aid := range alerts {
		if _, err := transitionAgentAlertTx(tx, ws, aid, agentCaseUserActor(*removedBy), AgentAlertResolved, AgentAlertOutcomeNotRecorded, why, now,
			map[string]any{"connector_id": id, "via": IntegrationRemovedReason}); err != nil {
			return err
		}
		out.AlertsResolved++
	}
	return nil
}

// archiveBindings marks the connector's event stream, enforcement binding
// and remediation bindings revoked in AuthSec's records (no AWS call; the
// roles may already be gone). It returns the enforcement ExternalId paths to
// delete after the commit.
func archiveBindings(tx *gorm.DB, ws, id uuid.UUID, removedBy *uuid.UUID, out *IntegrationArchive) ([]string, error) {
	res := tx.Exec(`UPDATE agent_event_stream SET revoked_at = now()
	                 WHERE workspace_id = ? AND connector_id = ? AND revoked_at IS NULL`, ws, id)
	if res.Error != nil {
		return nil, res.Error
	}
	out.EventStreamRevoked = res.RowsAffected > 0

	kind, actor := models.GovActorSystem, "integration_removal"
	if removedBy != nil {
		kind, actor = models.GovActorUser, removedBy.String()
	}
	var enf []struct {
		ID        uuid.UUID
		AccountID string
		AuthRef   string
	}
	if err := tx.Raw(`UPDATE cloud_enforcement_binding SET state = 'revoked', updated_at = now()
	                   WHERE workspace_id = ? AND connector_id = ? AND state <> 'revoked'
	               RETURNING id, account_id, auth_ref`, ws, id).Scan(&enf).Error; err != nil {
		return nil, err
	}
	refs := make([]string, 0, len(enf))
	for _, b := range enf {
		if b.AuthRef != "" {
			refs = append(refs, b.AuthRef)
		}
		if err := appendGovEvent(tx, ws, EventEnforcementRevoked, kind, actor, govEventRefs{},
			map[string]any{"binding_id": b.ID, "connector_id": id, "account_id": b.AccountID, "reason": IntegrationRemovedReason}); err != nil {
			return nil, err
		}
	}
	out.EnforcementBindingRevoked = len(enf) > 0

	var rem []struct {
		ID         uuid.UUID
		AccountRef string
	}
	if err := tx.Raw(`UPDATE cloud_remediation_binding SET state = 'revoked', revoked_at = now(), updated_at = now()
	                   WHERE workspace_id = ? AND connector_id = ? AND state <> 'revoked'
	               RETURNING id, account_ref`, ws, id).Scan(&rem).Error; err != nil {
		return nil, err
	}
	for _, b := range rem {
		if err := appendGovEvent(tx, ws, GovEventRemediationBindingRevoked, kind, actor, govEventRefs{},
			map[string]any{"binding_id": b.ID, "connector_id": id, "account_id": b.AccountRef, "reason": IntegrationRemovedReason}); err != nil {
			return nil, err
		}
	}
	out.RemediationBindingsRevoked = len(rem)
	return refs, nil
}

// removedIntegrations is the set of the workspace's removed (revoked)
// connectors, read on tx (RLS for ws).
func removedIntegrations(tx *gorm.DB, ws uuid.UUID) (map[uuid.UUID]bool, error) {
	var ids []uuid.UUID
	if err := tx.Raw(`SELECT id FROM cloud_connector WHERE workspace_id = ? AND status = ?`, ws, models.CloudConnectorRevoked).
		Scan(&ids).Error; err != nil {
		return nil, err
	}
	out := make(map[uuid.UUID]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}
