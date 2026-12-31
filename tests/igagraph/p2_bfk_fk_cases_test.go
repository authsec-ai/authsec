package igagraph_test

// One entry per foreign key in scope (bfkForeignKeys): every key on an iga_*
// or cloud_* table, Phase 1's included, and every key from any other table
// that points into one. TestB9ForeignKeyCatalogGuard fails if the catalog holds
// such a key with no entry here, if an entry names none, or if an entry's kind
// does not match the key's shape. So this list cannot drift from the schema
// without a test going red.
//
// build(w, p) returns the child row in workspace A. The reference under test
// names p's row and every other reference names A's rows. p is A for the
// control, B for foreign_workspace, A2 for foreign_integration and absent for
// the negatives that name no row at all (see bfkKind).

// bfkKind is what a foreign key protects. It decides which subtests a key gets.
type bfkKind int

const (
	// bfkWorkspace: a composite (workspace_id, ...) reference. It must reject a
	// parent that exists only in workspace B.
	bfkWorkspace bfkKind = iota
	// bfkIntegration: an integration-qualified (workspace_id, connector_id, ...)
	// reference to a collection fact (035). It must also reject a parent in the
	// SAME workspace under ANOTHER integration (B20).
	bfkIntegration
	// bfkAnchor: the single-column reference to workspaces(id). workspaces is
	// the tenant root, not a workspace-scoped table, so no parent can belong to
	// another workspace. The negative names a workspace that does not exist.
	bfkAnchor
	// bfkLegacy: a single-column reference to a workspace-scoped table,
	// written before §2.9's rule and not converted by 027-036. Listed in
	// bfkLegacySingleColumn with its origin. Its subtests show what it enforces
	// (existence) and pin the gap it leaves (another workspace's parent is
	// ADMITTED), so the exemption cannot outlive the gap unnoticed.
	bfkLegacy
)

func (k bfkKind) String() string {
	return [...]string{"workspace", "integration", "anchor", "legacy"}[k]
}

type bfkCase struct {
	fk   string
	kind bfkKind
	// deferred: the constraint is DEFERRABLE INITIALLY DEFERRED, so its
	// negative is asserted at COMMIT. Checked against the catalog.
	deferred bool
	build    func(w *bfkWorld, p *bfkSide) bfkRow
}

// bfkAnchorCase is the workspaces anchor of table: the child row names p's
// workspace.
func bfkAnchorCase(fk string, row func(a *bfkSide, set ...any) bfkRow) bfkCase {
	return bfkCase{fk: fk, kind: bfkAnchor, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return row(w.A, "workspace_id", p.ws)
	}}
}

var bfkCases = []bfkCase{
	// ---------------- 027: provenance converted to (workspace_id, id) --------
	{fk: "cloud_scan_run_connector_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.scanRun("connector_id", p.conn)
	}},
	{fk: "cloud_observation_connector_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.observation("connector_id", p.conn)
	}},
	{fk: "cloud_observation_run_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.observation("scan_run_id", p.id("run"))
	}},
	{fk: "cloud_observation_last_confirmed_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.observation("last_confirmed_run_id", p.id("run"))
	}},
	bfkAnchorCase("iga_pipeline_lease_workspace_fkey", (*bfkSide).pipelineLease),

	// ---------------- pre-027 single-column references (bfkLegacy) ----------
	{fk: "cloud_identity_connector_id_fkey", kind: bfkLegacy, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.cloudIdentity("connector_id", p.conn)
	}},
	{fk: "cloud_observation_identity_id_fkey", kind: bfkLegacy, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.observation("identity_id", p.id("cuser"))
	}},
	{fk: "cloud_observation_permission_id_fkey", kind: bfkLegacy, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.observation("permission_id", p.id("cperm"))
	}},
	{fk: "cloud_observation_resource_id_fkey", kind: bfkLegacy, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.observation("resource_id", p.id("cres"))
	}},
	{fk: "cloud_observation_workload_id_fkey", kind: bfkLegacy, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.observation("workload_id", p.id("cwl"))
	}},
	{fk: "iga_observations_delivery_fkey", kind: bfkLegacy, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.igaObservation("delivery_id", p.id("delivery"))
	}},

	// ---------------- Phase 1's cloud_* tables (011-017), bfkLegacy ----------
	// Written before §2.9 and converted by none of 027-036. Five of them are
	// single-column references to cloud_identity: B20's "Catches" class, on
	// the tables Phase 1 still writes.
	{fk: "cloud_secret_connector_id_fkey", kind: bfkLegacy, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.cloudSecret("connector_id", p.conn)
	}},
	{fk: "cloud_secret_identity_id_fkey", kind: bfkLegacy, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.cloudSecret("identity_id", p.id("cuser"))
	}},
	{fk: "cloud_assume_edge_connector_id_fkey", kind: bfkLegacy, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.cloudAssumeEdge("connector_id", p.conn)
	}},
	{fk: "cloud_assume_edge_identity_id_fkey", kind: bfkLegacy, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.cloudAssumeEdge("identity_id", p.id("cuser"))
	}},
	{fk: "cloud_permission_connector_id_fkey", kind: bfkLegacy, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.cloudPermission("connector_id", p.conn)
	}},
	{fk: "cloud_permission_identity_id_fkey", kind: bfkLegacy, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.cloudPermission("identity_id", p.id("cuser"))
	}},
	// cloud_permission_scope_resource_chk: a resource exactly when scoped to one.
	{fk: "cloud_permission_resource_id_fkey", kind: bfkLegacy, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.cloudPermission("scope_kind", "resource", "resource_id", p.id("cres"))
	}},
	{fk: "cloud_resource_connector_id_fkey", kind: bfkLegacy, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.cloudResource("connector_id", p.conn)
	}},
	{fk: "cloud_workload_connector_id_fkey", kind: bfkLegacy, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.cloudWorkload("connector_id", p.conn)
	}},
	{fk: "cloud_workload_identity_id_fkey", kind: bfkLegacy, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.cloudWorkload("identity_id", p.id("cuser"))
	}},
	{fk: "cloud_usage_connector_id_fkey", kind: bfkLegacy, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.cloudUsage("connector_id", p.conn)
	}},
	{fk: "cloud_usage_identity_id_fkey", kind: bfkLegacy, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.cloudUsage("identity_id", p.id("cuser"))
	}},
	{fk: "cloud_scan_checkpoint_connector_id_fkey", kind: bfkLegacy, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.cloudScanCheckpoint("connector_id", p.conn)
	}},

	// ---------------- references INTO the graph from outside it -------------
	// discovered_agent_iga_links is Discovery's table (001), not the graph's,
	// but its key names an iga_agents row, so it is held to §2.9 too. Its
	// other keys point at Discovery's own tables and are out of scope.
	{fk: "discovered_agent_iga_links_iga_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.discoveredLink("iga_agent_id", p.id("agent"))
	}},

	// ---------------- 004: the estate and the GitHub path --------------------
	bfkAnchorCase("iga_integrations_workspace_fkey", (*bfkSide).integration),
	{fk: "iga_integration_scopes_integration_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.integrationScope("integration_id", p.id("integ"))
	}},
	{fk: "iga_integration_scopes_estate_scope_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.integrationScope("estate_scope_id", p.id("scope"))
	}},
	{fk: "iga_scan_runs_integration_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.igaScanRun("integration_id", p.id("integ"))
	}},
	{fk: "iga_scan_checkpoints_run_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.scanCheckpoint("scan_run_id", p.id("iscan"))
	}},
	{fk: "iga_coverage_states_integration_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.coverageState("integration_id", p.id("integ"))
	}},
	{fk: "iga_coverage_states_scope_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.coverageState("integration_scope_id", p.id("iscope"))
	}},
	bfkAnchorCase("iga_webhook_deliveries_workspace_fkey", (*bfkSide).delivery),
	{fk: "iga_durable_jobs_integration_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.durableJob("integration_id", p.id("integ"))
	}},
	{fk: "iga_source_objects_integration_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.sourceObject("integration_id", p.id("integ"))
	}},
	{fk: "iga_observations_scan_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.igaObservation("scan_run_id", p.id("iscan"))
	}},
	{fk: "iga_observations_source_object_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.igaObservation("source_object_id", p.id("srcobj"))
	}},
	{fk: "iga_classification_candidates_source_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.candidate("source_object_id", p.id("srcobj"))
	}},
	{fk: "iga_correlations_source_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.correlation("source_object_id", p.id("srcobj"))
	}},
	bfkAnchorCase("iga_estate_scopes_workspace_fkey", (*bfkSide).estateScope),
	{fk: "iga_estate_scopes_parent_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.estateScope("parent_scope_id", p.id("scope"))
	}},
	bfkAnchorCase("iga_agents_workspace_fkey", (*bfkSide).agent),
	{fk: "iga_agents_scope_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.agent("estate_scope_id", p.id("scope"))
	}},
	{fk: "iga_agent_instances_agent_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.agentInstance("agent_id", p.id("agent"))
	}},
	{fk: "iga_agent_instances_scope_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.agentInstance("estate_scope_id", p.id("scope"))
	}},
	bfkAnchorCase("iga_identity_accounts_workspace_fkey", (*bfkSide).identity),
	{fk: "iga_identity_accounts_scope_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.identity("estate_scope_id", p.id("scope"))
	}},
	{fk: "iga_credentials_identity_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.credential("identity_account_id", p.id("ident"))
	}},
	bfkAnchorCase("iga_resources_workspace_fkey", (*bfkSide).resource),
	{fk: "iga_resources_scope_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.resource("estate_scope_id", p.id("scope"))
	}},
	bfkAnchorCase("iga_entitlements_workspace_fkey", (*bfkSide).statement),
	// The grant's own 004 references (gap notes: "the 004 FKs the grant
	// depends on"). A resource-typed entitlement is the GitHub shape.
	{fk: "iga_entitlements_resource_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.statement("provider", "github", "policy_id", nil, "native_grant_kind", "repo_permission",
			"resource_id", p.id("res"))
	}},
	bfkAnchorCase("iga_access_edges_workspace_fkey", (*bfkSide).grant),
	{fk: "iga_access_edges_entitlement_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.grant("entitlement_id", p.id("ent"))
	}},
	// iga_access_edges_aws_grant_chk forbids a resource on an AWS grant, so
	// the resource-typed edge is the GitHub shape (no typed subject).
	{fk: "iga_access_edges_resource_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.grant("provider", "github", "subject_kind", "agent", "subject_id", w.A.id("agent"),
			"subject_identity_account_id", nil, "entitlement_id", nil, "assignment_id", nil,
			"resource_id", p.id("res"))
	}},
	bfkAnchorCase("iga_canonical_attribute_values_workspace_fkey", (*bfkSide).canonicalValue),
	{fk: "iga_canonical_attribute_values_observation_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.canonicalValue("observation_id", p.id("iobs"))
	}},
	bfkAnchorCase("iga_attribute_authority_policies_workspace_fkey", (*bfkSide).authorityPolicy),
	{fk: "iga_observation_links_observation_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.observationLink("observation_id", p.id("iobs"))
	}},
	bfkAnchorCase("iga_ownership_candidates_workspace_fkey", (*bfkSide).ownershipCandidate),
	{fk: "iga_operational_issues_integration_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.operationalIssue("integration_id", p.id("integ"))
	}},
	bfkAnchorCase("iga_idempotency_keys_workspace_fkey", (*bfkSide).idempotencyKey),

	// ---------------- 029: workloads and classification ----------------------
	bfkAnchorCase("iga_workload_workspace_fkey", (*bfkSide).workload),
	{fk: "iga_workload_scope_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.workload("estate_scope_id", p.id("scope"))
	}},
	{fk: "iga_wc_workload_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.classification("workload_id", p.id("wl"))
	}},
	{fk: "iga_wc_undoes_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.classification("undoes_decision_id", p.id("wc"))
	}},
	bfkAnchorCase("iga_classification_clock_workspace_fkey", (*bfkSide).classificationClock),

	// ---------------- 030: the grant's typed subject and provenance ----------
	{fk: "iga_access_edges_subject_identity_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		// subject_id moves with it: iga_access_edges_subject_agree_chk.
		return w.A.grant("subject_id", p.id("ident"), "subject_identity_account_id", p.id("ident"))
	}},
	{fk: "iga_access_edges_connector_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.grant("connector_id", p.conn)
	}},
	{fk: "iga_access_edges_run_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.grant("last_confirmed_by", p.id("run"))
	}},

	// ---------------- 031 and 034: relationships -----------------------------
	bfkAnchorCase("iga_relationship_workspace_fkey", (*bfkSide).relationship),
	{fk: "iga_relationship_connector_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.relationship("connector_id", p.conn)
	}},
	{fk: "iga_rel_src_identity_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.relationship("relationship_type", "member_of", "source_workload_id", nil,
			"source_identity_account_id", p.id("ident"))
	}},
	{fk: "iga_rel_src_workload_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.relationship("source_workload_id", p.id("wl"))
	}},
	{fk: "iga_rel_tgt_identity_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.relationship("target_identity_account_id", p.id("ident"))
	}},
	{fk: "iga_relationship_run_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.relationship("last_confirmed_by", p.id("run"))
	}},
	{fk: "iga_rel_src_external_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.relationship("relationship_type", "can_assume", "mechanism", "oidc_federation",
			"source_workload_id", nil, "source_external_principal_id", p.id("ep"))
	}},
	bfkAnchorCase("iga_external_principal_workspace_fkey", (*bfkSide).externalPrincipal),
	{fk: "iga_ep_resolved_identity_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.externalPrincipal("resolved_identity_account_id", p.id("ident"),
			"resolution_basis", "derived", "resolution_rule", "bfk")
	}},
	{fk: "iga_ep_resolved_workload_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.externalPrincipal("resolved_workload_id", p.id("wl"),
			"resolution_basis", "derived", "resolution_rule", "bfk")
	}},

	// ---------------- 032: evidence junctions and per-source support ---------
	{fk: "iga_access_edge_evidence_edge_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.edgeEvidence("access_edge_id", p.id("edge"))
	}},
	{fk: "iga_access_edge_evidence_obs_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.edgeEvidence("observation_id", p.id("obs"))
	}},
	{fk: "iga_relationship_evidence_rel_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.relationshipEvidence("relationship_id", p.id("rel"))
	}},
	{fk: "iga_relationship_evidence_obs_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.relationshipEvidence("observation_id", p.id("obs"))
	}},
	bfkAnchorCase("iga_object_support_workspace_fkey", (*bfkSide).support),
	{fk: "iga_object_support_connector_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.support("connector_id", p.conn)
	}},
	{fk: "iga_os_identity_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.support("identity_account_id", p.id("ident"))
	}},
	{fk: "iga_os_workload_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.support("identity_account_id", nil, "workload_id", p.id("wl"))
	}},
	{fk: "iga_os_resource_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.support("identity_account_id", nil, "resource_id", p.id("res"))
	}},
	{fk: "iga_os_entitlement_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.support("identity_account_id", nil, "entitlement_id", p.id("ent"))
	}},
	{fk: "iga_os_run_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.support("last_confirmed_run_id", p.id("run"))
	}},

	// ---------------- 033: projection job, watermark, publication ------------
	bfkAnchorCase("iga_projection_job_workspace_fkey", (*bfkSide).projectionJob),
	{fk: "iga_projection_job_run_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.projectionJob("scan_run_id", p.id("run"))
	}},
	{fk: "iga_projection_job_connector_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.projectionJob("connector_id", p.conn)
	}},
	bfkAnchorCase("iga_projection_state_workspace_fkey", (*bfkSide).projectionState),
	{fk: "iga_projection_state_scope_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.projectionState("estate_scope_id", p.id("scope"))
	}},
	{fk: "iga_projection_state_run_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.projectionState("last_run_id", p.id("run"))
	}},
	{fk: "iga_projection_state_connector_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.projectionState("connector_id", p.conn)
	}},
	bfkAnchorCase("iga_publication_workspace_fkey", (*bfkSide).publication),
	{fk: "iga_publication_run_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.publication("scan_run_id", p.id("run2"))
	}},

	// ---------------- 035: the collection model (B20) ------------------------
	// The connector references are workspace-qualified only: they point at
	// cloud_connector itself.
	{fk: "cloud_gm_connector_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.membership("connector_id", p.conn)
	}},
	{fk: "cloud_gm_user_fkey", kind: bfkIntegration, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.membership("user_identity_id", p.id("cuser"))
	}},
	{fk: "cloud_gm_group_fkey", kind: bfkIntegration, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.membership("group_identity_id", p.id("cgroup"))
	}},
	{fk: "cloud_policy_connector_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.cloudPolicy("connector_id", p.conn)
	}},
	{fk: "cloud_policy_holder_fkey", kind: bfkIntegration, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.cloudPolicy("policy_kind", "inline", "holder_identity_id", p.id("cuser"))
	}},
	{fk: "cloud_pa_connector_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.attachment("connector_id", p.conn)
	}},
	{fk: "cloud_pa_policy_fkey", kind: bfkIntegration, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.attachment("policy_row_id", p.id("cpol"))
	}},
	{fk: "cloud_pa_principal_fkey", kind: bfkIntegration, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.attachment("principal_identity_id", p.id("cuser"))
	}},
	{fk: "cloud_observation_policy_fkey", kind: bfkIntegration, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.observation("policy_id", p.id("cpol"))
	}},

	// ---------------- 036: the permission model ------------------------------
	bfkAnchorCase("iga_policy_workspace_fkey", (*bfkSide).policy),
	{fk: "iga_entitlements_policy_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.statement("policy_id", p.id("pol"))
	}},
	{fk: "iga_sr_entitlement_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.statementRevision("entitlement_id", p.id("ent"))
	}},
	{fk: "iga_sr_run_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.statementRevision("first_seen_run_id", p.id("run"))
	}},
	{fk: "iga_et_entitlement_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.target("entitlement_id", p.id("ent"))
	}},
	{fk: "iga_et_resource_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.target("resource_id", p.id("res"))
	}},
	{fk: "iga_pa_policy_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.assignment("policy_id", p.id("pol"))
	}},
	{fk: "iga_pa_holder_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.assignment("holder_identity_account_id", p.id("ident"))
	}},
	{fk: "iga_pa_connector_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.assignment("connector_id", p.conn)
	}},
	{fk: "iga_pa_run_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.assignment("last_confirmed_by", p.id("run"))
	}},
	{fk: "iga_ae_assignment_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.assignmentEvidence("assignment_id", p.id("assign"))
	}},
	{fk: "iga_ae_obs_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.assignmentEvidence("observation_id", p.id("obs"))
	}},
	{fk: "iga_access_edges_assignment_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.grant("assignment_id", p.id("assign"))
	}},
	{fk: "iga_os_policy_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.support("identity_account_id", nil, "policy_id", p.id("pol"))
	}},
	// The event names p's revision. B's rev 7 exists only in B; the absent
	// side's 999 exists nowhere. DEFERRED: 036 writes the publication at the
	// end of the same transaction as its events.
	{fk: "iga_le_publication_fkey", deferred: true, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.lifecycleEvent("rev", p.rev)
	}},
	{fk: "iga_le_run_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.lifecycleEvent("scan_run_id", p.id("run"))
	}},
	{fk: "iga_le_identity_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.lifecycleEvent("identity_account_id", p.id("ident"))
	}},
	{fk: "iga_le_workload_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.lifecycleEvent("identity_account_id", nil, "workload_id", p.id("wl"))
	}},
	{fk: "iga_le_resource_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.lifecycleEvent("identity_account_id", nil, "resource_id", p.id("res"))
	}},
	{fk: "iga_le_entitlement_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.lifecycleEvent("identity_account_id", nil, "entitlement_id", p.id("ent"))
	}},
	{fk: "iga_le_policy_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.lifecycleEvent("identity_account_id", nil, "policy_id", p.id("pol"))
	}},

	// ---------------- master 047: every cloud_* workspace_id keyed to workspaces
	bfkAnchorCase("fk_cloud_connector_tenancy_ws", (*bfkSide).cloudConnector),
	bfkAnchorCase("fk_cloud_identity_tenancy_ws", (*bfkSide).cloudIdentity),
	bfkAnchorCase("fk_cloud_secret_tenancy_ws", (*bfkSide).cloudSecret),
	bfkAnchorCase("fk_cloud_assume_edge_tenancy_ws", (*bfkSide).cloudAssumeEdge),
	bfkAnchorCase("fk_cloud_permission_tenancy_ws", (*bfkSide).cloudPermission),
	bfkAnchorCase("fk_cloud_resource_tenancy_ws", (*bfkSide).cloudResource),
	bfkAnchorCase("fk_cloud_workload_tenancy_ws", (*bfkSide).cloudWorkload),
	bfkAnchorCase("fk_cloud_usage_tenancy_ws", (*bfkSide).cloudUsage),
	bfkAnchorCase("fk_cloud_scan_checkpoint_tenancy_ws", (*bfkSide).cloudScanCheckpoint),

	// ---------------- 041: Kubernetes provenance -----------------------------
	// The source is a discovery_sources row, the reading an iga_k8s_sweep.
	bfkAnchorCase("iga_k8s_sweep_workspace_fkey", (*bfkSide).k8sSweep),
	{fk: "iga_k8s_sweep_source_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.k8sSweep("discovery_source_id", p.id("dsrc"))
	}},
	// iga_object_support_source_chk: exactly one source, so the connector goes;
	// iga_object_support_confirm_chk: a sweep only with its own source.
	{fk: "iga_os_discovery_source_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.support("connector_id", nil, "discovery_source_id", p.id("dsrc"))
	}},
	{fk: "iga_os_sweep_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.support("connector_id", nil, "discovery_source_id", w.A.id("dsrc"),
			"last_confirmed_sweep_id", p.id("sweep"))
	}},
	// A binding assignment: iga_pa_confirm_provider_chk keeps last_confirmed_by
	// NULL on it, as the builder leaves it.
	{fk: "iga_pa_discovery_source_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.assignment("assignment_kind", "k8s_role_binding", "discovery_source_id", p.id("dsrc"))
	}},
	{fk: "iga_pa_sweep_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.assignment("assignment_kind", "k8s_role_binding", "discovery_source_id", w.A.id("dsrc"),
			"last_confirmed_sweep_id", p.id("sweep"))
	}},
	// A Kubernetes grant: iga_access_edges_k8s_grant_chk demands the typed
	// subject and no resource, iga_access_edges_confirm_provider_chk no AWS run.
	{fk: "iga_access_edges_discovery_source_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.grant("provider", "k8s", "discovery_source_id", p.id("dsrc"))
	}},
	{fk: "iga_access_edges_sweep_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.grant("provider", "k8s", "discovery_source_id", w.A.id("dsrc"),
			"last_confirmed_sweep_id", p.id("sweep"))
	}},

	// ---------------- 042: GitHub provenance ---------------------------------
	// The source is an iga_integrations row, the reading an iga_scan_runs row.
	{fk: "iga_os_integration_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.support("connector_id", nil, "integration_id", p.id("integ"))
	}},
	{fk: "iga_os_scan_run_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.support("connector_id", nil, "integration_id", w.A.id("integ"),
			"last_confirmed_scan_run_id", p.id("iscan"))
	}},
	// The GitHub grant shape (as iga_access_edges_resource_fkey's), with no AWS
	// run (iga_access_edges_github_confirm_chk); a scan run only with its
	// integration (iga_access_edges_scan_run_source_chk).
	{fk: "iga_access_edges_integration_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.grant("provider", "github", "subject_kind", "agent", "subject_id", w.A.id("agent"),
			"subject_identity_account_id", nil, "entitlement_id", nil, "assignment_id", nil,
			"resource_id", w.A.id("res"), "integration_id", p.id("integ"))
	}},
	{fk: "iga_access_edges_scan_run_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.grant("provider", "github", "subject_kind", "agent", "subject_id", w.A.id("agent"),
			"subject_identity_account_id", nil, "entitlement_id", nil, "assignment_id", nil,
			"resource_id", w.A.id("res"), "integration_id", w.A.id("integ"),
			"last_confirmed_scan_run_id", p.id("iscan"))
	}},
	// ---------------- PR #110 (SecOps) -------------------------------------
	// Tables new in PR #110 get cases; the agent runtime's tables already on
	// authsec-staging are in b9_staging_exemptions.txt instead (AS-199).
	// 170 (W1)
	{fk: "agent_ingest_secret_connector_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.ingestSecret("connector_id", p.conn)
	}},
	// 200-201 (W9)
	bfkAnchorCase("iga_snapshot_workspace_id_fkey", (*bfkSide).snapshot),
	bfkAnchorCase("iga_snapshot_day_workspace_id_fkey", (*bfkSide).snapshotDay),
	bfkAnchorCase("iga_snapshot_hold_workspace_id_fkey", (*bfkSide).snapshotHold),
	bfkAnchorCase("iga_snapshot_setting_workspace_id_fkey", (*bfkSide).snapshotSetting),
	bfkAnchorCase("iga_history_approval_workspace_id_fkey", (*bfkSide).historyApproval),
	bfkAnchorCase("iga_export_workspace_id_fkey", (*bfkSide).export),
	{fk: "iga_export_approval_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.export("approval_id", p.id("happr"))
	}},
	// 178 (W7) and 245
	{fk: "iga_agent_instances_agent_ref_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.agentInstance("agent_ref", p.id("w7agent"))
	}},
	// 245: the identity an instance acts as is a collection fact (B20).
	{fk: "iga_agent_instances_cloud_identity_fkey", kind: bfkIntegration, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.agentInstance("connector_id", w.A.conn, "cloud_identity_id", p.id("cuser"))
	}},
	// 245: a released hold names the approval that released it.
	{fk: "iga_snapshot_hold_release_approval_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.snapshotHold("release_approval_id", p.id("happr"))
	}},
	// 230 (W8)
	bfkAnchorCase("cloud_remediation_binding_workspace_id_fkey", (*bfkSide).remediationBinding),
	{fk: "cloud_remediation_binding_connector_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.remediationBinding("connector_id", p.conn)
	}},
	// ---------------- SecOps batch 3 ---------------------------------------
	// 265 (C6): Cognito inventory
	bfkAnchorCase("cloud_cognito_user_pool_workspace_id_fkey", (*bfkSide).cognitoUserPool),
	{fk: "cloud_cognito_user_pool_connector_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.cognitoUserPool("connector_id", p.conn)
	}},
	bfkAnchorCase("cloud_cognito_identity_pool_workspace_id_fkey", (*bfkSide).cognitoIdentityPool),
	{fk: "cloud_cognito_identity_pool_connector_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.cognitoIdentityPool("connector_id", p.conn)
	}},
	bfkAnchorCase("cloud_cognito_identity_pool_role_workspace_id_fkey", (*bfkSide).cognitoPoolRole),
	{fk: "cloud_cognito_identity_pool_role_connector_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.cognitoPoolRole("connector_id", p.conn)
	}},
	{fk: "cloud_cognito_identity_pool_role_pool_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.cognitoPoolRole("identity_pool_row_id", p.id("cip"))
	}},
	// 296: the role's identity is a collection fact (B20).
	{fk: "cloud_cognito_identity_pool_role_identity_fkey", kind: bfkIntegration, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.cognitoPoolRole("identity_id", p.id("cuser"))
	}},
	// 266 (C6): S3 public posture and the exposure scan's state
	bfkAnchorCase("cloud_s3_public_access_workspace_id_fkey", (*bfkSide).s3PublicAccess),
	{fk: "cloud_s3_public_access_connector_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.s3PublicAccess("connector_id", p.conn)
	}},
	{fk: "exposure_scan_state_connector_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.exposureScanState("connector_id", p.conn)
	}},
	// 570 (B2): a per-object policy read names its connector and its run.
	bfkAnchorCase("cloud_resource_policy_read_workspace_id_fkey", (*bfkSide).policyRead),
	{fk: "cloud_resource_policy_read_connector_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.policyRead("connector_id", p.conn)
	}},
	{fk: "cloud_resource_policy_read_run_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.policyRead("scan_run_id", p.id("run"))
	}},
	// 390: an AI-label correction names its account's connector.
	{fk: "agent_label_override_connector_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.labelOverride("connector_id", p.conn)
	}},
	// 420: a removed integration's Vault secret still to delete names its
	// connector (SET NULL (connector_id) when the connector row is purged).
	{fk: "integration_secret_deletion_connector_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.secretDeletion("connector_id", p.conn)
	}},
	// 451 (AS-260): the provenance of AuthSec's own event-stream resources
	// names its connector.
	{fk: "aws_managed_resource_connector_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.managedResource("connector_id", p.conn)
	}},
	// 450 (P2 core, AS-275): an AWS unified onboarding request names the
	// connector it created (SET NULL (connector_id) when the row is purged).
	{fk: "aws_onboarding_request_connector_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.onboardingRequest("connector_id", p.conn)
	}},
	// 455 (P3 health, AS-291): a test-connection run names its connector.
	{fk: "aws_connection_test_connector_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.connectionTest("connector_id", p.conn)
	}},
	// 572 (AS-482): an event the CloudTrail poll still owes names the connector
	// whose scan read it.
	{fk: "agent_poll_pending_event_connector_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.pollPendingEvent("connector_id", p.conn)
	}},
	// 300 (a4-console): write recovery. Its only reference is the workspace
	// anchor: the actor is text (a user id or an automation subject, kept
	// after the user is gone, as bfkActor), and the operation names no row.
	bfkAnchorCase("iga_operation_workspace_id_fkey", (*bfkSide).operation),
	// 310 (fix F1): a leaked-key workflow names its account's connector and
	// the key's owner, a collection fact of that account (B20). Its other
	// references (alert, case, remediation, the stop table) point at agent_*
	// tables, outside B9's scope; they are composite too.
	{fk: "agent_leaked_key_connector_fkey", build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.leakedKey("connector_id", p.conn)
	}},
	{fk: "agent_leaked_key_identity_fkey", kind: bfkIntegration, build: func(w *bfkWorld, p *bfkSide) bfkRow {
		return w.A.leakedKey("identity_id", p.id("cuser"))
	}},
}
