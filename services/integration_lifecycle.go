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
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/igagraph"
	"github.com/authsec-ai/authsec/internal/integrationlifecycle"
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
	// Closed is everything else the removal closed (integration_removal.go).
	Closed IntegrationClosed `json:"closed"`
	// ArchivedAt is when this archive committed (the connector reads
	// removed from then on).
	ArchivedAt *time.Time `json:"archived_at"`
}

// archiveAgents retires the agents whose sources went away because their
// integrations were removed (retireAgentsOfRemovedIntegrations: every removed
// integration of ws, so an agent of two removed accounts retires too) and
// withdraws every live ask about them, whatever its reason: the
// integration was removed, so nobody needs to be asked where they went.
// Removal and purge both run it (idempotent: a retired agent is not read
// again), so an agent the sweep marked between the two is settled too.
func archiveAgents(tx *gorm.DB, ws, id uuid.UUID, account string, now time.Time, out *IntegrationArchive) ([]uuid.UUID, error) {
	retired, err := retireAgentsOfRemovedIntegrations(tx, ws)
	if err != nil {
		return nil, fmt.Errorf("retire agents: %w", err)
	}
	why := AgentEndedIntegrationRemoved + ": the AWS integration (account " + account + ") was removed and the agent retired with it."
	ids := make([]uuid.UUID, 0, len(retired))
	for _, a := range retired {
		n, err := closeAllAgentAsksTx(tx, ws, a.ID, why, now)
		if err != nil {
			return nil, fmt.Errorf("close asks of agent %s: %w", a.ID, err)
		}
		out.AgentAsksClosed += n
		ids = append(ids, a.ID)
	}
	out.AgentsRetired += len(retired)
	return ids, nil
}

// SecretDeleter removes a secret by path (the Vault client).
type SecretDeleter interface {
	DeleteSecret(path string) error
}

// removedAWSConnector is the connector row the lifecycle reads.
type removedAWSConnector struct {
	ID             uuid.UUID  `gorm:"column:id"`
	ScopeID        string     `gorm:"column:scope_id"`
	Status         string     `gorm:"column:status"`
	RevokedAt      *time.Time `gorm:"column:revoked_at"`
	ArchivedAt     *time.Time `gorm:"column:archived_at"`
	PurgedAt       *time.Time `gorm:"column:purged_at"`
	PurgeStartedAt *time.Time `gorm:"column:purge_started_at"`
}

// lifecycle is the row's lifecycle (internal/integrationlifecycle).
func (c *removedAWSConnector) lifecycle() integrationlifecycle.Lifecycle {
	return integrationlifecycle.Of(integrationlifecycle.Input{Status: c.Status, RevokedAt: c.RevokedAt,
		ArchivedAt: c.ArchivedAt, PurgedAt: c.PurgedAt, PurgeStartedAt: c.PurgeStartedAt})
}

// loadRemovedAWSConnector reads an AWS connector of ws, refusing one that is
// not removed (409) or not there (404, also another workspace's).
func loadRemovedAWSConnector(tx *gorm.DB, ws, id uuid.UUID) (*removedAWSConnector, error) {
	var rows []removedAWSConnector
	if err := tx.Raw(`SELECT id, scope_id, status, revoked_at, archived_at, purged_at, purge_started_at FROM cloud_connector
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

// ArchiveAWSIntegration archives a removed AWS connector's data and closes
// everything pending about it (the headers above and in
// integration_removal.go), in one transaction under ws's row-level
// security, as the system whoever removed it: removedBy is the person who
// removed it (nil for an automation client or the removal worker), recorded
// on the governance entry only. The transaction ends by stamping
// cloud_connector.archived_at, so a connector reads "removing" until it
// commits; a repeat removal or the removal worker finishes it. secrets,
// when set, destroys the account's ExternalIds (discovery, enforcement,
// remediation) after the commit; one that fails stays owed
// (integration_secret_deletion) and the removal worker retries it.
func ArchiveAWSIntegration(ctx context.Context, db *gorm.DB, ws, id uuid.UUID, removedBy *uuid.UUID, secrets SecretDeleter) (*IntegrationArchive, error) {
	graph, err := graphSchemaFor(db) // TENANT-EXEMPT: Postgres catalog only (to_regclass), no workspace rows.
	if err != nil {
		return nil, err
	}
	out := &IntegrationArchive{ConnectorID: id, CasesLeftOpen: []IntegrationCaseLeftOpen{}}
	err = tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		c, err := loadRemovedAWSConnector(tx, ws, id)
		if err != nil {
			return err
		}
		_, err = archiveAWSIntegrationTx(tx, ws, id, c, removedBy, graph, out)
		return err
	})
	if err != nil {
		return nil, err
	}
	d, owed, derr := destroySecretDeletions(ctx, db, ws, &id, secrets)
	if derr != nil {
		log.Printf("[integration] connector %s removed; deleting its secrets failed (retried by the removal worker): %v", id, derr)
	}
	out.Closed.SecretsDestroyed, out.Closed.SecretsPending = d, owed
	return out, nil
}

// archiveAWSIntegrationTx is the archive of a removed connector c on the
// caller's workspace transaction (ArchiveAWSIntegration, above): the removal
// runs it, and the purge (integration_purge.go) runs it first, so whatever
// it closes is closed by the same rules before it is deleted. It records the
// account's ExternalIds as owed secret deletions (integration_secret_deletion)
// and returns them (path -> kind), stamps archived_at and appends the
// integration.removed governance entry; it is idempotent.
func archiveAWSIntegrationTx(tx *gorm.DB, ws, id uuid.UUID, c *removedAWSConnector, removedBy *uuid.UUID, graph bool, out *IntegrationArchive) (map[string]string, error) {
	var err error
	out.AccountID, out.RemovedAt = c.ScopeID, c.RevokedAt
	now := time.Now().UTC()
	why := integrationRemovedWhy(c.ScopeID)
	if out.Graph, err = archiveGraph(tx, ws, id, graph, now); err != nil {
		return nil, err
	}
	if out.Closed.AgentMirrorsGone, err = archiveAgentMirrors(tx, ws, id, c.ScopeID, now); err != nil {
		return nil, err
	}
	if out.Closed.AgentInstancesEnded, err = archiveAgentInstances(tx, ws, id, graph); err != nil {
		return nil, err
	}
	agents, err := archiveAgents(tx, ws, id, c.ScopeID, now, out)
	if err != nil {
		return nil, err
	}
	if out.FindingsResolved, err = archiveFindings(tx, ws, id, now); err != nil {
		return nil, err
	}
	if out.Closed.HygieneFindingsResolved, err = archiveHygiene(tx, ws, id); err != nil {
		return nil, err
	}
	var exposures []uuid.UUID
	if out.ExposuresClosed, exposures, err = archiveExposures(tx, ws, id, now); err != nil {
		return nil, err
	}
	stops, err := archiveStops(tx, ws, id, why, now, &out.Closed)
	if err != nil {
		return nil, err
	}
	fixes, err := archiveFixes(tx, ws, id, why, now, &out.Closed)
	if err != nil {
		return nil, err
	}
	if err := archivePendingChanges(tx, ws, id, fixes, exposures, agents, graph, why, now, &out.Closed); err != nil {
		return nil, err
	}
	closedCases, alerts, err := archiveAlertsAndCases(tx, ws, id, c.ScopeID, removedBy, now, out)
	if err != nil {
		return nil, err
	}
	n, err := archiveAsks(tx, ws, id, alerts, closedCases, stops, fixes, agents, why, now)
	if err != nil {
		return nil, err
	}
	out.Closed.AsksWithdrawn += n
	if out.Closed.OperationsAbandoned, err = archiveOperations(tx, ws, id, append(append([]uuid.UUID{}, stops...), fixes...)); err != nil {
		return nil, err
	}
	if err := archiveCollection(tx, ws, id, why, now, &out.Closed); err != nil {
		return nil, err
	}
	secretPaths, err := archiveBindings(tx, ws, id, removedBy, out)
	if err != nil {
		return nil, err
	}
	secretPaths[awsExternalIDPath(ws, c.ScopeID)] = secretKindDiscovery
	if err := recordSecretDeletions(tx, ws, id, secretPaths); err != nil {
		return nil, err
	}
	if err := tx.Exec(`UPDATE cloud_connector SET archived_at = ? WHERE workspace_id = ? AND id = ?`, now, ws, id).Error; err != nil {
		return nil, err
	}
	out.ArchivedAt = &now
	kind, actor := models.GovActorSystem, "integration_removal"
	if removedBy != nil {
		kind, actor = models.GovActorUser, removedBy.String()
	}
	return secretPaths, appendGovEvent(tx, ws, GovEventIntegrationRemoved, kind, actor, govEventRefs{}, map[string]any{
		"connector_id": id, "account_id": c.ScopeID, "graph": out.Graph,
		"findings_resolved": out.FindingsResolved, "exposures_closed": out.ExposuresClosed,
		"cases_closed": out.CasesClosed, "alerts_resolved": out.AlertsResolved, "cases_left_open": out.CasesLeftOpen,
		"event_stream_revoked": out.EventStreamRevoked, "enforcement_binding_revoked": out.EnforcementBindingRevoked,
		"remediation_bindings_revoked": out.RemediationBindingsRevoked, "agents_retired": out.AgentsRetired,
		"agent_asks_closed": out.AgentAsksClosed, "closed": out.Closed,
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
func archiveExposures(tx *gorm.DB, ws, id uuid.UUID, now time.Time) (int, []uuid.UUID, error) {
	var ids []uuid.UUID
	if err := tx.Raw(`UPDATE exposure SET status = ?, status_reason = 'integration removed', accepted_at = NULL,
	                         accepted_by = NULL, accepted_until = NULL, updated_at = ?
	                   WHERE workspace_id = ? AND connector_id = ? AND status IN ?
	               RETURNING id`, ExposureClosed, now, ws, id, []string{ExposureOpen, ExposureAccepted}).
		Scan(&ids).Error; err != nil {
		return 0, nil, err
	}
	for _, eid := range ids {
		if err := appendGovEvent(tx, ws, GovEventExposureClosed, models.GovActorSystem, "integration_removal", govEventRefs{},
			map[string]any{"exposure_id": eid, "connector_id": id, "reason": IntegrationRemovedReason}); err != nil {
			return 0, nil, err
		}
	}
	// Every exposure of the connector (closed now or before): a pending
	// accept of one is about the account.
	var all []uuid.UUID
	if err := tx.Raw(`SELECT id FROM exposure WHERE workspace_id = ? AND connector_id = ?`, ws, id).Scan(&all).Error; err != nil {
		return 0, nil, err
	}
	return len(ids), all, nil
}

// archiveBindings marks the connector's event stream, enforcement binding
// and remediation bindings revoked in AuthSec's records (no AWS call; the
// roles may already be gone). It returns the ExternalId paths to destroy
// after the commit (enforcement and remediation, by kind), also those of
// bindings an earlier removal revoked.
func archiveBindings(tx *gorm.DB, ws, id uuid.UUID, removedBy *uuid.UUID, out *IntegrationArchive) (map[string]string, error) {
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
	refs := map[string]string{}
	for _, b := range enf {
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
	var paths []struct {
		AuthRef string
		Kind    string
	}
	if err := tx.Raw(`SELECT auth_ref, 'enforcement_external_id' AS kind FROM cloud_enforcement_binding
	                   WHERE workspace_id = ? AND connector_id = ? AND auth_ref <> ''
	                  UNION
	                  SELECT auth_ref, 'remediation_external_id' AS kind FROM cloud_remediation_binding
	                   WHERE workspace_id = ? AND connector_id = ? AND auth_ref <> ''`, ws, id, ws, id).Scan(&paths).Error; err != nil {
		return nil, err
	}
	for _, p := range paths {
		refs[p.AuthRef] = p.Kind
	}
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
