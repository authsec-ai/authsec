package igagraph

import (
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/models"
)

// PurgeInput is what the purge of one removed AWS integration hands the IGA
// side (services/integration_purge.go). The caller runs it inside its one
// workspace transaction, with authsec.connector_purge on (migration 425).
type PurgeInput struct {
	ConnectorID uuid.UUID
	AccountID   string
	// Agents are the W7 agent ids the purge deletes (their only sources were
	// this integration): their history snapshots go too.
	Agents []uuid.UUID
	// DiscoveredAgents are the integration's discovered_agents mirror rows:
	// the iga_agents linked only to them go, with the links.
	DiscoveredAgents []uuid.UUID
}

// PurgeResult is what PurgeConnector deleted, per table, and the ids of the
// graph and governance rows it deleted (the caller deletes records that name
// them: pending changes, operations, notices, the governance log's payloads).
type PurgeResult struct {
	Deleted  map[string]int64
	Redacted map[string]int64
	IDs      []uuid.UUID
}

// PurgeConnector HARD-deletes everything of the IGA graph and governance that
// one removed AWS integration collected or derived (AS-231; P2-DECISIONS D-89
// as revised 2026-12-14), in the caller's workspace transaction:
//
//   - the graph objects it supported that no other source still supports
//     (identities, workloads, resources, entitlements, policies -- and what
//     cascades from them: credentials, entitlement targets, classifications,
//     owners, findings of them), its support rows, its own relationships,
//     policy assignments and access grants with their evidence, the
//     lifecycle events, statement revisions and projection state of its runs;
//   - the history snapshots of the deleted objects and of its cloud_* rows
//     (the days they were in are marked purged, as retention does);
//   - its governance: enforcement controls with their plans, deployments,
//     artifacts, targets and postures; temporary grants, session revocations,
//     IaC sources, broker roles, findings and evidence of its runs; access
//     policies whose resource is one of its objects;
//   - the iga_agents linked only to its discovered agents, its agent
//     instances, and its account's estate scope once nothing names it.
//
// The workspace's revisions stay (iga_publication is gap-free): a revision
// its runs published keeps its number and loses its run (scan_run_id NULL,
// migration 426) and every manifest loses its partitions.
//
// It deletes no cloud_* row: the caller deletes the collected model after
// this, when nothing here cites its runs or observations any more.
func PurgeConnector(tx *gorm.DB, ws uuid.UUID, in PurgeInput) (*PurgeResult, error) {
	u := newPurger(tx, ws, in)
	all, err := u.own()
	if err != nil {
		return nil, err
	}
	if err := u.snapshots(); err != nil {
		return nil, err
	}
	gov, err := u.governance()
	if err != nil {
		return nil, err
	}
	all = append(all, gov...)
	if err := u.graph(); err != nil {
		return nil, err
	}
	u.out.IDs = all
	return u.out, nil
}

// newPurger binds the purge's parameters for one integration.
func newPurger(tx *gorm.DB, ws uuid.UUID, in PurgeInput) *purger {
	u := &purger{tx: tx, out: &PurgeResult{Deleted: map[string]int64{}, Redacted: map[string]int64{}}}
	u.p = map[string]any{"ws": ws, "conn": in.ConnectorID, "acct": in.AccountID,
		"agents": uuidArray(in.Agents), "dagents": uuidArray(in.DiscoveredAgents),
		"scope": ScopeKey(models.CloudProviderAWS, "account", in.AccountID)}
	return u
}

// own binds what is the integration's -- its runs, the objects only it
// supports (@n_<class>) and the iga_agents linked only to its discovered
// agents (@iagents) -- and returns the object ids.
func (u *purger) own() ([]uuid.UUID, error) {
	runs, err := u.ids(`SELECT id FROM cloud_scan_run WHERE workspace_id = @ws AND connector_id = @conn`)
	if err != nil {
		return nil, err
	}
	u.p["runs"] = uuidArray(runs)
	var all []uuid.UUID
	for _, class := range models.NodeClasses {
		col, table := models.SupportColumn(class), models.NodeTable(class)
		if col == "" || table == "" {
			return nil, fmt.Errorf("unmapped node class %q", class)
		}
		ids, err := u.ids(fmt.Sprintf(`SELECT n.id FROM %[1]s n
			 WHERE n.workspace_id = @ws
			   AND EXISTS (SELECT 1 FROM iga_object_support s WHERE s.workspace_id = n.workspace_id AND s.%[2]s = n.id
			                  AND s.connector_id = @conn)
			   AND NOT EXISTS (SELECT 1 FROM iga_object_support s WHERE s.workspace_id = n.workspace_id AND s.%[2]s = n.id
			                      AND s.state <> 'ended' AND s.connector_id IS DISTINCT FROM @conn)`, table, col))
		if err != nil {
			return nil, err
		}
		u.p["n_"+class] = uuidArray(ids)
		all = append(all, ids...)
	}
	// iga_agents linked only to the integration's discovered agents.
	iagents, err := u.ids(`SELECT g.id FROM iga_agents g
		 WHERE g.workspace_id = @ws
		   AND EXISTS (SELECT 1 FROM discovered_agent_iga_links l WHERE l.workspace_id = g.workspace_id AND l.iga_agent_id = g.id
		                  AND l.discovered_agent_id = ANY(CAST(@dagents AS uuid[])))
		   AND NOT EXISTS (SELECT 1 FROM discovered_agent_iga_links l WHERE l.workspace_id = g.workspace_id AND l.iga_agent_id = g.id
		                      AND l.state <> 'rejected' AND NOT (l.discovered_agent_id = ANY(CAST(@dagents AS uuid[]))))`)
	if err != nil {
		return nil, err
	}
	u.p["iagents"] = uuidArray(iagents)
	return append(all, iagents...), nil
}

// Node id parameters, by class.
var (
	nIdentity    = "CAST(@n_" + models.ObjectIdentity + " AS uuid[])"
	nWorkload    = "CAST(@n_" + models.ObjectWorkload + " AS uuid[])"
	nResource    = "CAST(@n_" + models.ObjectResource + " AS uuid[])"
	nEntitlement = "CAST(@n_" + models.ObjectEntitlement + " AS uuid[])"
	nPolicy      = "CAST(@n_" + models.ObjectPolicy + " AS uuid[])"
)

// snapshots deletes W9's history rows of the objects the purge deletes and
// of the integration's cloud_* rows, and marks the days they were in purged
// (their content hash then no longer covers them, as after retention; every
// remaining row's own chain still verifies).
func (u *purger) snapshots() error {
	var gone []struct {
		Day string
		N   int64
	}
	if err := u.tx.Raw(`WITH gone AS (
		DELETE FROM iga_snapshot s
		 WHERE s.workspace_id = @ws
		   AND (s.stable_id IN (SELECT 'iga_workload:' || x::text FROM unnest(`+nWorkload+`) x
		                  UNION ALL SELECT 'iga_identity_account:' || x::text FROM unnest(`+nIdentity+`) x
		                  UNION ALL SELECT 'identity:' || x::text FROM unnest(`+nIdentity+`) x
		                  UNION ALL SELECT 'iga_resource:' || x::text FROM unnest(`+nResource+`) x
		                  UNION ALL SELECT 'iga_agent:' || x::text FROM unnest(CAST(@iagents AS uuid[])) x
		                  UNION ALL SELECT 'agent:' || x::text FROM unnest(CAST(@agents AS uuid[])) x)
		        OR (s.body->>'connector_id' = CAST(@conn AS text)))
		RETURNING s.snapshot_date)
		SELECT to_char(snapshot_date, 'YYYY-MM-DD') AS day, count(*) AS n FROM gone GROUP BY 1`, u.p).Scan(&gone).Error; err != nil {
		return fmt.Errorf("purge iga_snapshot: %w", err)
	}
	days := make([]string, 0, len(gone))
	for _, g := range gone {
		days = append(days, g.Day)
		u.out.Deleted["iga_snapshot"] += g.N
	}
	if len(days) > 0 {
		u.p["days"] = pq.Array(days)
		if err := u.exec("iga_snapshot_day", `UPDATE iga_snapshot_day SET purged = true
			WHERE workspace_id = @ws AND to_char(snapshot_date, 'YYYY-MM-DD') = ANY(CAST(@days AS text[])) AND NOT purged`); err != nil {
			return err
		}
		u.out.Redacted["iga_snapshot_day"] = u.out.Deleted["iga_snapshot_day"]
		delete(u.out.Deleted, "iga_snapshot_day")
	}
	return nil
}

// governance deletes the integration's governance rows, children first
// (most keys between them are NO ACTION). It returns the ids it deleted.
func (u *purger) governance() ([]uuid.UUID, error) {
	var ids []uuid.UUID
	collect := func(key, sql string) error {
		got, err := u.ids(sql)
		if err != nil {
			return err
		}
		u.p[key] = uuidArray(got)
		ids = append(ids, got...)
		return nil
	}
	steps := []struct{ key, sql string }{
		{"ctl", `SELECT id FROM iga_gov_control WHERE workspace_id = @ws
		          AND (connector_id = @conn OR identity_account_id = ANY(` + nIdentity + `))`},
		{"plans", `SELECT id FROM iga_gov_plan WHERE workspace_id = @ws AND control_id = ANY(CAST(@ctl AS uuid[]))`},
		{"deps", `SELECT id FROM iga_gov_deployment WHERE workspace_id = @ws AND control_id = ANY(CAST(@ctl AS uuid[]))`},
		{"recapprovals", `SELECT id FROM iga_gov_approval WHERE workspace_id = @ws AND recovery_plan_id = ANY(CAST(@plans AS uuid[]))`},
		{"grants", `SELECT id FROM iga_gov_temp_grant WHERE workspace_id = @ws
		            AND (connector_id = @conn OR identity_account_id = ANY(` + nIdentity + `))`},
		{"revocations", `SELECT id FROM iga_gov_session_revocation WHERE workspace_id = @ws
		                 AND (connector_id = @conn OR identity_account_id = ANY(` + nIdentity + `))`},
		{"iacsrc", `SELECT id FROM iga_gov_iac_source WHERE workspace_id = @ws AND connector_id = @conn`},
		{"brokers", `SELECT id FROM iga_gov_runtime_broker_role WHERE workspace_id = @ws AND connector_id = @conn`},
		{"findings", `SELECT id FROM iga_gov_finding WHERE workspace_id = @ws
		              AND (connector_id = @conn OR identity_account_id = ANY(` + nIdentity + `) OR workload_id = ANY(` + nWorkload + `))`},
		// Access policies whose resource is one of the integration's objects.
		{"policies", `SELECT DISTINCT v.policy_id FROM iga_gov_access_policy_version v
		              WHERE v.workspace_id = @ws
		                AND v.intent->'resource'->>'resource_id' IN (
		                    SELECT x::text FROM unnest(` + nResource + `) x UNION ALL SELECT x::text FROM unnest(` + nWorkload + `) x
		                    UNION ALL SELECT x::text FROM unnest(` + nIdentity + `) x)`},
	}
	for _, s := range steps {
		if err := collect(s.key, s.sql); err != nil {
			return nil, err
		}
	}
	// The content-addressed documents and evidence bundles the deleted rows
	// name, deleted afterwards when nothing else names them.
	docs, err := u.strings(`SELECT h FROM (
		SELECT baseline_document_hash AS h FROM iga_gov_control WHERE workspace_id = @ws AND id = ANY(CAST(@ctl AS uuid[]))
		UNION SELECT before_document_hash FROM iga_gov_plan WHERE workspace_id = @ws AND id = ANY(CAST(@plans AS uuid[]))
		UNION SELECT desired_document_hash FROM iga_gov_plan WHERE workspace_id = @ws AND id = ANY(CAST(@plans AS uuid[]))
		UNION SELECT document_hash FROM iga_gov_artifact WHERE workspace_id = @ws AND control_id = ANY(CAST(@ctl AS uuid[]))
		UNION SELECT document_hash FROM iga_gov_attempt WHERE workspace_id = @ws AND deployment_id = ANY(CAST(@deps AS uuid[]))
		UNION SELECT boundary_document_hash FROM iga_gov_service_posture WHERE workspace_id = @ws AND (control_id = ANY(CAST(@ctl AS uuid[])) OR account_id = @acct)
		UNION SELECT document_hash FROM iga_gov_temp_grant WHERE workspace_id = @ws AND id = ANY(CAST(@grants AS uuid[]))
		UNION SELECT document_hash FROM iga_gov_session_revocation WHERE workspace_id = @ws AND id = ANY(CAST(@revocations AS uuid[]))) d
		WHERE h IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	u.p["docs"] = pq.Array(docs)
	bundles, err := u.ids(`SELECT evidence_bundle_id FROM iga_gov_plan WHERE workspace_id = @ws AND id = ANY(CAST(@plans AS uuid[]))
		UNION SELECT evidence_bundle_id FROM iga_gov_revalidation WHERE workspace_id = @ws AND plan_id = ANY(CAST(@plans AS uuid[]))
		UNION SELECT evidence_bundle_id FROM iga_gov_acceptance WHERE workspace_id = @ws AND plan_id = ANY(CAST(@plans AS uuid[])) AND evidence_bundle_id IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	u.p["bundles"] = uuidArray(bundles)

	dels := []struct{ table, sql string }{
		{"iga_gov_service_posture", `DELETE FROM iga_gov_service_posture WHERE workspace_id = @ws
			AND (control_id = ANY(CAST(@ctl AS uuid[])) OR account_id = @acct OR evidence_scan_run_id = ANY(CAST(@runs AS uuid[]))
			     OR current_deployment_id = ANY(CAST(@deps AS uuid[])))`},
		{"iga_gov_workload_migration", `DELETE FROM iga_gov_workload_migration WHERE workspace_id = @ws
			AND (control_id = ANY(CAST(@ctl AS uuid[])) OR plan_id = ANY(CAST(@plans AS uuid[])))`},
		{"iga_gov_artifact", `DELETE FROM iga_gov_artifact WHERE workspace_id = @ws
			AND (control_id = ANY(CAST(@ctl AS uuid[])) OR last_deployment_id = ANY(CAST(@deps AS uuid[])))`},
		{"iga_gov_iac_change", `DELETE FROM iga_gov_iac_change WHERE workspace_id = @ws
			AND (deployment_id = ANY(CAST(@deps AS uuid[])) OR source_id = ANY(CAST(@iacsrc AS uuid[])))`},
		// A validation of another deployment that dedicated one of the
		// deleted workloads.
		{"iga_gov_validation", `DELETE FROM iga_gov_validation WHERE workspace_id = @ws
			AND (deployment_id = ANY(CAST(@deps AS uuid[])) OR dedicated_workload_id = ANY(` + nWorkload + `))`},
		// Attempts, health reports, service outcomes and verifications cascade.
		{"iga_gov_deployment", `DELETE FROM iga_gov_deployment WHERE workspace_id = @ws AND id = ANY(CAST(@deps AS uuid[]))`},
		{"iga_gov_acceptance", `DELETE FROM iga_gov_acceptance WHERE workspace_id = @ws
			AND (plan_id = ANY(CAST(@plans AS uuid[])) OR approval_id = ANY(CAST(@recapprovals AS uuid[])))`},
		{"iga_gov_approval", `DELETE FROM iga_gov_approval WHERE workspace_id = @ws AND id = ANY(CAST(@recapprovals AS uuid[]))`},
		{"iga_gov_revalidation", `DELETE FROM iga_gov_revalidation WHERE workspace_id = @ws
			AND (plan_id = ANY(CAST(@plans AS uuid[]))
			     OR (resource_policy_scan_run_id = ANY(CAST(@runs AS uuid[]))
			         AND NOT EXISTS (SELECT 1 FROM iga_gov_deployment d WHERE d.workspace_id = iga_gov_revalidation.workspace_id
			                           AND d.revalidation_id = iga_gov_revalidation.id)))`},
		// Another account's plan that read one of the integration's runs for
		// a resource policy keeps its plan, without the run.
		{"iga_gov_plan", `DELETE FROM iga_gov_plan WHERE workspace_id = @ws AND id = ANY(CAST(@plans AS uuid[]))`},
		{"iga_gov_plan_run_cleared", `UPDATE iga_gov_plan SET resource_policy_scan_run_id = NULL
			WHERE workspace_id = @ws AND resource_policy_scan_run_id = ANY(CAST(@runs AS uuid[]))`},
		{"iga_gov_target", `DELETE FROM iga_gov_target WHERE workspace_id = @ws AND control_id = ANY(CAST(@ctl AS uuid[]))`},
		{"iga_gov_control", `DELETE FROM iga_gov_control WHERE workspace_id = @ws AND id = ANY(CAST(@ctl AS uuid[]))`},
		{"iga_gov_temp_grant", `DELETE FROM iga_gov_temp_grant WHERE workspace_id = @ws
			AND (id = ANY(CAST(@grants AS uuid[])) OR policy_id = ANY(CAST(@policies AS uuid[])))`},
		{"iga_gov_session_revocation", `DELETE FROM iga_gov_session_revocation WHERE workspace_id = @ws AND id = ANY(CAST(@revocations AS uuid[]))`},
		{"iga_gov_azure_access", `DELETE FROM iga_gov_azure_access WHERE workspace_id = @ws
			AND (connector_id = @conn OR policy_id = ANY(CAST(@policies AS uuid[])))`},
		{"iga_gov_k8s_access", `DELETE FROM iga_gov_k8s_access WHERE workspace_id = @ws
			AND (connector_id = @conn OR policy_id = ANY(CAST(@policies AS uuid[])))`},
		// Versions, approvals, owner reviews, rollouts and runtime rows cascade.
		{"iga_gov_policy", `DELETE FROM iga_gov_policy WHERE workspace_id = @ws AND id = ANY(CAST(@policies AS uuid[]))`},
		{"iga_gov_iac_source", `DELETE FROM iga_gov_iac_source WHERE workspace_id = @ws AND id = ANY(CAST(@iacsrc AS uuid[]))`},
		{"iga_gov_runtime_broker_session", `DELETE FROM iga_gov_runtime_broker_session WHERE workspace_id = @ws
			AND broker_role_id = ANY(CAST(@brokers AS uuid[]))`},
		{"iga_gov_runtime_broker_role", `DELETE FROM iga_gov_runtime_broker_role WHERE workspace_id = @ws AND id = ANY(CAST(@brokers AS uuid[]))`},
		{"iga_gov_runtime_routing_proof", `DELETE FROM iga_gov_runtime_routing_proof WHERE workspace_id = @ws AND account_id = @acct`},
		{"iga_gov_finding_result", `DELETE FROM iga_gov_finding_result WHERE workspace_id = @ws
			AND (finding_id = ANY(CAST(@findings AS uuid[])) OR evidence_scan_run_id = ANY(CAST(@runs AS uuid[])))`},
		{"iga_gov_finding", `DELETE FROM iga_gov_finding WHERE workspace_id = @ws AND id = ANY(CAST(@findings AS uuid[]))`},
		{"iga_gov_action_evidence", `DELETE FROM iga_gov_action_evidence WHERE workspace_id = @ws
			AND (scan_run_id = ANY(CAST(@runs AS uuid[])) OR identity_account_id = ANY(` + nIdentity + `))`},
		{"iga_gov_activity_evidence", `DELETE FROM iga_gov_activity_evidence WHERE workspace_id = @ws
			AND (scan_run_id = ANY(CAST(@runs AS uuid[])) OR identity_account_id = ANY(` + nIdentity + `))`},
		{"iga_gov_owner", `DELETE FROM iga_gov_owner WHERE workspace_id = @ws
			AND (identity_account_id = ANY(` + nIdentity + `) OR workload_id = ANY(` + nWorkload + `))`},
		{"iga_gov_evidence_bundle", `DELETE FROM iga_gov_evidence_bundle b WHERE b.workspace_id = @ws AND b.id = ANY(CAST(@bundles AS uuid[]))
			AND NOT EXISTS (SELECT 1 FROM iga_gov_plan x WHERE x.workspace_id = b.workspace_id AND x.evidence_bundle_id = b.id)
			AND NOT EXISTS (SELECT 1 FROM iga_gov_revalidation x WHERE x.workspace_id = b.workspace_id AND x.evidence_bundle_id = b.id)
			AND NOT EXISTS (SELECT 1 FROM iga_gov_acceptance x WHERE x.workspace_id = b.workspace_id AND x.evidence_bundle_id = b.id)`},
		{"iga_gov_document", `DELETE FROM iga_gov_document d WHERE d.workspace_id = @ws AND d.document_hash = ANY(CAST(@docs AS text[]))
			AND NOT EXISTS (SELECT 1 FROM iga_gov_control x WHERE x.workspace_id = d.workspace_id AND x.baseline_document_hash = d.document_hash)
			AND NOT EXISTS (SELECT 1 FROM iga_gov_plan x WHERE x.workspace_id = d.workspace_id
			                  AND (x.before_document_hash = d.document_hash OR x.desired_document_hash = d.document_hash))
			AND NOT EXISTS (SELECT 1 FROM iga_gov_artifact x WHERE x.workspace_id = d.workspace_id AND x.document_hash = d.document_hash)
			AND NOT EXISTS (SELECT 1 FROM iga_gov_attempt x WHERE x.workspace_id = d.workspace_id AND x.document_hash = d.document_hash)
			AND NOT EXISTS (SELECT 1 FROM iga_gov_service_posture x WHERE x.workspace_id = d.workspace_id AND x.boundary_document_hash = d.document_hash)
			AND NOT EXISTS (SELECT 1 FROM iga_gov_temp_grant x WHERE x.workspace_id = d.workspace_id AND x.document_hash = d.document_hash)
			AND NOT EXISTS (SELECT 1 FROM iga_gov_session_revocation x WHERE x.workspace_id = d.workspace_id AND x.document_hash = d.document_hash)`},
	}
	for _, d := range dels {
		if err := u.exec(d.table, d.sql); err != nil {
			return nil, err
		}
	}
	if n := u.out.Deleted["iga_gov_plan_run_cleared"]; n >= 0 {
		delete(u.out.Deleted, "iga_gov_plan_run_cleared")
		if n > 0 {
			u.out.Redacted["iga_gov_plan"] = n
		}
	}
	return ids, nil
}

// graph deletes the integration's graph rows, evidence first (it holds the
// integration's observations by RESTRICT keys), then its claims, history,
// projection state and support, then the objects only it supported.
func (u *purger) graph() error {
	ofObs := `(SELECT id FROM cloud_observation WHERE workspace_id = @ws AND connector_id = @conn)`
	dels := []struct{ table, sql string }{
		{"iga_access_edge_evidence", `DELETE FROM iga_access_edge_evidence WHERE workspace_id = @ws AND observation_id IN ` + ofObs},
		{"iga_relationship_evidence", `DELETE FROM iga_relationship_evidence WHERE workspace_id = @ws AND observation_id IN ` + ofObs},
		{"iga_assignment_evidence", `DELETE FROM iga_assignment_evidence WHERE workspace_id = @ws AND observation_id IN ` + ofObs},
		// Their own evidence rows cascade.
		{"iga_access_edges", `DELETE FROM iga_access_edges WHERE workspace_id = @ws AND connector_id = @conn`},
		{"iga_relationship", `DELETE FROM iga_relationship WHERE workspace_id = @ws AND connector_id = @conn`},
		{"iga_policy_assignment", `DELETE FROM iga_policy_assignment WHERE workspace_id = @ws AND connector_id = @conn`},
		{"iga_lifecycle_event", `DELETE FROM iga_lifecycle_event WHERE workspace_id = @ws
			AND (scan_run_id = ANY(CAST(@runs AS uuid[])) OR identity_account_id = ANY(` + nIdentity + `)
			     OR workload_id = ANY(` + nWorkload + `) OR resource_id = ANY(` + nResource + `)
			     OR entitlement_id = ANY(` + nEntitlement + `) OR policy_id = ANY(` + nPolicy + `))`},
		{"iga_statement_revision", `DELETE FROM iga_statement_revision WHERE workspace_id = @ws
			AND (first_seen_run_id = ANY(CAST(@runs AS uuid[])) OR entitlement_id = ANY(` + nEntitlement + `))`},
		{"iga_projection_job", `DELETE FROM iga_projection_job WHERE workspace_id = @ws
			AND (connector_id = @conn OR scan_run_id = ANY(CAST(@runs AS uuid[])))`},
		{"iga_projection_state", `DELETE FROM iga_projection_state WHERE workspace_id = @ws
			AND (connector_id = @conn OR last_run_id = ANY(CAST(@runs AS uuid[])))`},
		{"iga_object_support", `DELETE FROM iga_object_support WHERE workspace_id = @ws AND connector_id = @conn`},
		// An instance another live source still supports (its workload is
		// still an active graph object, or its sighting is not gone) stays,
		// detached from the purged account; the rest go.
		{"iga_agent_instances_detached", `UPDATE iga_agent_instances i SET connector_id = NULL, cloud_identity_id = NULL
			WHERE i.workspace_id = @ws AND i.connector_id = @conn
			  AND NOT (COALESCE(i.agent_id = ANY(CAST(@iagents AS uuid[])), false) OR COALESCE(i.agent_ref = ANY(CAST(@agents AS uuid[])), false))
			  AND ` + InstanceSupportedElsewhereSQL + ``},
		{"iga_agent_instances", `DELETE FROM iga_agent_instances WHERE workspace_id = @ws
			AND (connector_id = @conn OR agent_id = ANY(CAST(@iagents AS uuid[])) OR agent_ref = ANY(CAST(@agents AS uuid[])))`},
		{"discovered_agent_iga_links", `DELETE FROM discovered_agent_iga_links WHERE workspace_id = @ws
			AND (discovered_agent_id = ANY(CAST(@dagents AS uuid[])) OR iga_agent_id = ANY(CAST(@iagents AS uuid[])))`},
		{"iga_agents", `DELETE FROM iga_agents WHERE workspace_id = @ws AND id = ANY(CAST(@iagents AS uuid[]))`},
		// Credentials, entitlement targets, classifications, owners and the
		// rest of what hangs off a node cascade with it.
		{"iga_entitlements", `DELETE FROM iga_entitlements WHERE workspace_id = @ws AND id = ANY(` + nEntitlement + `)`},
		{"iga_policy", `DELETE FROM iga_policy WHERE workspace_id = @ws AND id = ANY(` + nPolicy + `)`},
		{"iga_credentials", `DELETE FROM iga_credentials WHERE workspace_id = @ws AND identity_account_id = ANY(` + nIdentity + `)`},
		{"iga_identity_accounts", `DELETE FROM iga_identity_accounts WHERE workspace_id = @ws AND id = ANY(` + nIdentity + `)`},
		{"iga_workload", `DELETE FROM iga_workload WHERE workspace_id = @ws AND id = ANY(` + nWorkload + `)`},
		{"iga_resources", `DELETE FROM iga_resources WHERE workspace_id = @ws AND id = ANY(` + nResource + `)`},
	}
	for _, d := range dels {
		if err := u.exec(d.table, d.sql); err != nil {
			return err
		}
	}
	// The revisions stay; their link to the purged runs and the purged
	// partitions in every manifest go (migration 426).
	if err := u.exec("iga_publication", `UPDATE iga_publication SET scan_run_id = NULL
		WHERE workspace_id = @ws AND scan_run_id = ANY(CAST(@runs AS uuid[]))`); err != nil {
		return err
	}
	if err := u.exec("iga_publication_manifest", `UPDATE iga_publication p
		   SET manifest = COALESCE((SELECT jsonb_object_agg(e.key, e.value) FROM jsonb_each(p.manifest) e
		                             WHERE position(CAST(@conn AS text) in e.key) = 0
		                               AND NOT (e.value #>> '{}') = ANY(CAST(CAST(@runs AS uuid[]) AS text[]))), '{}'::jsonb)
		 WHERE p.workspace_id = @ws AND jsonb_typeof(p.manifest) = 'object'
		   AND EXISTS (SELECT 1 FROM jsonb_each(p.manifest) e
		                WHERE position(CAST(@conn AS text) in e.key) > 0
		                   OR (e.value #>> '{}') = ANY(CAST(CAST(@runs AS uuid[]) AS text[])))`); err != nil {
		return err
	}
	if n := u.out.Deleted["iga_agent_instances_detached"]; n > 0 {
		u.out.Redacted["iga_agent_instances"] = n
	}
	delete(u.out.Deleted, "iga_agent_instances_detached")
	u.out.Redacted["iga_publication"] = u.out.Deleted["iga_publication"] + u.out.Deleted["iga_publication_manifest"]
	delete(u.out.Deleted, "iga_publication")
	delete(u.out.Deleted, "iga_publication_manifest")
	if u.out.Redacted["iga_publication"] == 0 {
		delete(u.out.Redacted, "iga_publication")
	}
	// The account's estate scope, once no live integration of the account
	// and no graph row names it.
	return u.exec("iga_estate_scopes", `DELETE FROM iga_estate_scopes s
		 WHERE s.workspace_id = @ws AND s.source_key = @scope
		   AND NOT EXISTS (SELECT 1 FROM cloud_connector c WHERE c.workspace_id = s.workspace_id AND c.provider = 'aws'
		                     AND c.scope_id = @acct AND c.id <> @conn AND c.status <> 'revoked')
		   AND NOT EXISTS (SELECT 1 FROM iga_identity_accounts x WHERE x.workspace_id = s.workspace_id AND x.estate_scope_id = s.id)
		   AND NOT EXISTS (SELECT 1 FROM iga_workload x WHERE x.workspace_id = s.workspace_id AND x.estate_scope_id = s.id)
		   AND NOT EXISTS (SELECT 1 FROM iga_resources x WHERE x.workspace_id = s.workspace_id AND x.estate_scope_id = s.id)
		   AND NOT EXISTS (SELECT 1 FROM iga_agents x WHERE x.workspace_id = s.workspace_id AND x.estate_scope_id = s.id)
		   AND NOT EXISTS (SELECT 1 FROM iga_agent_instances x WHERE x.workspace_id = s.workspace_id AND x.estate_scope_id = s.id)
		   AND NOT EXISTS (SELECT 1 FROM iga_integration_scopes x WHERE x.workspace_id = s.workspace_id AND x.estate_scope_id = s.id)
		   AND NOT EXISTS (SELECT 1 FROM iga_estate_scopes x WHERE x.workspace_id = s.workspace_id AND x.parent_scope_id = s.id)`)
}

// PurgeRecordsMentioning deletes the IGA records that name a purged
// integration's rows -- idempotency records of operations about them (their
// stored answers hold the account's data), governance jobs and notices about
// them -- and REDACTS the governance log entries that name them (iga_gov_event
// is append-only: the payload becomes {"purged": true, "connector_id": ...},
// migration 425). ids are every row id the purge deleted; a record names the
// integration when its text carries one of those ids, the connector id, or
// the account id in an ARN or as a JSON string. Runs last in the purge's
// transaction, with authsec.connector_purge on.
func PurgeRecordsMentioning(tx *gorm.DB, ws, connectorID uuid.UUID, accountID string, ids []uuid.UUID) (deleted, redacted map[string]int64, err error) {
	strs := make([]string, 0, len(ids)+1)
	strs = append(strs, connectorID.String())
	for _, id := range ids {
		strs = append(strs, id.String())
	}
	u := &purger{tx: tx, out: &PurgeResult{Deleted: map[string]int64{}, Redacted: map[string]int64{}}}
	u.p = map[string]any{"ws": ws, "conn": connectorID, "ids": pq.Array(strs), "arn": ":" + accountID + ":",
		"qacct": `"` + accountID + `"`, "acct": accountID}
	steps := []struct{ table, sql string }{
		{"iga_operation", `DELETE FROM iga_operation o WHERE o.workspace_id = @ws AND (` +
			MentionsSQL(`o.path || ' ' || o.route || ' ' || COALESCE(encode(o.response_body, 'escape'), '')`) + `)`},
		{"iga_idempotency_keys", `DELETE FROM iga_idempotency_keys k WHERE k.workspace_id = @ws AND (` +
			MentionsSQL(`k.route || ' ' || COALESCE(k.response_body::text, '')`) + `)`},
		{"iga_gov_job", `DELETE FROM iga_gov_job j WHERE j.workspace_id = @ws AND (CAST(j.subject_id AS text) = ANY(CAST(@ids AS text[])) OR ` +
			MentionsSQL(`j.dedupe_key`) + `)`},
		{"iga_gov_notification", `DELETE FROM iga_gov_notification n WHERE n.workspace_id = @ws
			AND CAST(n.subject_id AS text) = ANY(CAST(@ids AS text[]))`},
		{"iga_history_approval", `DELETE FROM iga_history_approval h WHERE h.workspace_id = @ws AND (CAST(h.subject_id AS text) = ANY(CAST(@ids AS text[])) OR ` +
			MentionsSQL(`h.params::text || ' ' || COALESCE(h.result::text, '')`) + `)`},
	}
	for _, s := range steps {
		if err := u.exec(s.table, s.sql); err != nil {
			return nil, nil, err
		}
	}
	res := tx.Exec(`UPDATE iga_gov_event e
		   SET payload = jsonb_build_object('purged', true, 'connector_id', CAST(@conn AS text)),
		       actor_id = CASE WHEN e.actor_kind = 'aws' THEN '' ELSE e.actor_id END
		 WHERE e.workspace_id = @ws AND COALESCE(e.payload->>'purged', '') <> 'true'
		   AND (CAST(e.finding_id AS text) = ANY(CAST(@ids AS text[])) OR CAST(e.deployment_id AS text) = ANY(CAST(@ids AS text[]))
		        OR `+MentionsSQL(`e.payload::text || ' ' || CASE WHEN e.actor_kind = 'aws' THEN e.actor_id ELSE '' END`)+`)`, u.p)
	if res.Error != nil {
		return nil, nil, fmt.Errorf("redact iga_gov_event: %w", res.Error)
	}
	if res.RowsAffected > 0 {
		u.out.Redacted["iga_gov_event"] = res.RowsAffected
	}
	return u.out.Deleted, u.out.Redacted, nil
}

// uuidRe is a uuid in text.
const uuidRe = `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`

// MentionsSQL is the predicate "text names the purged integration": one of
// the purged row ids (@ids, text[]) as a uuid in it, or the account id in an
// ARN (@arn, ":<account>:") or as a JSON string (@qacct). Shared with the
// SecOps side of the purge so both match alike.
func MentionsSQL(text string) string {
	return `(EXISTS (SELECT 1 FROM regexp_matches(lower(` + text + `), '` + uuidRe + `', 'g') m
	                 WHERE m[1] IN (SELECT unnest(CAST(@ids AS text[]))))
	      OR position(@arn in ` + text + `) > 0 OR position(@qacct in ` + text + `) > 0)`
}

// purger runs the purge's statements with one set of named parameters and
// counts what each changed, per table.
type purger struct {
	tx  *gorm.DB
	p   map[string]any
	out *PurgeResult
}

func (u *purger) exec(table, sql string) error {
	res := u.tx.Exec(sql, u.p)
	if res.Error != nil {
		return fmt.Errorf("purge %s: %w", table, res.Error)
	}
	if res.RowsAffected > 0 || strings.HasPrefix(table, "iga_") {
		u.out.Deleted[table] += res.RowsAffected
	}
	return nil
}

func (u *purger) ids(sql string) ([]uuid.UUID, error) {
	var out []uuid.UUID
	if err := u.tx.Raw(sql, u.p).Scan(&out).Error; err != nil {
		return nil, err
	}
	return out, nil
}

func (u *purger) strings(sql string) ([]string, error) {
	var out []string
	if err := u.tx.Raw(sql, u.p).Scan(&out).Error; err != nil {
		return nil, err
	}
	return out, nil
}

// uuidArray is ids as a Postgres uuid[] parameter (empty, never NULL).
func uuidArray(ids []uuid.UUID) any {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id.String()
	}
	return pq.Array(out)
}

// InstanceSupportedElsewhereSQL is the predicate "agent instance i is still
// supported by a live source": its source row is a graph workload that is
// still active (the removal retires a workload only its integration
// supported), or a discovered-agent sighting that is not gone. Removal ends
// the instances an integration alone supported; purge detaches the others.
const InstanceSupportedElsewhereSQL = `(
	(i.source_table = 'iga_workload' AND EXISTS (SELECT 1 FROM iga_workload w
	   WHERE w.workspace_id = i.workspace_id AND w.id::text = i.source_id AND w.lifecycle = 'active'))
	OR (i.source_table = 'discovered_agents' AND EXISTS (SELECT 1 FROM discovered_agents d
	   WHERE d.workspace_id = i.workspace_id AND d.id::text = i.source_id AND d.runtime_status <> 'gone')))`

// EndConnectorAgentInstances retires (lifecycle retired) the agent instances
// of a removed integration that no other live source supports
// (InstanceSupportedElsewhereSQL), on the caller's workspace transaction
// (services/integration_removal.go archiveAgentInstances). It returns how
// many it ended.
func EndConnectorAgentInstances(tx *gorm.DB, ws, connectorID uuid.UUID) (int64, error) {
	res := tx.Exec(`UPDATE iga_agent_instances i SET lifecycle = 'retired'
		 WHERE i.workspace_id = ? AND i.connector_id = ? AND i.lifecycle = 'active'
		   AND NOT `+InstanceSupportedElsewhereSQL, ws, connectorID)
	return res.RowsAffected, res.Error
}
