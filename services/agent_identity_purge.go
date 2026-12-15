package services

import (
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// agentOfConnectorSQL is true when alias x is a row of the AWS connector
// @conn (connector id, text) in account @acct (the ARN's account field,
// ':<account>:'): its graph workload (iga_workload keyed by the workload's
// ARN), its mirrored Agents-list row (discovered_agents of source aws,
// metadata.connector_id), or an IGA agent every live link of which is such a
// mirrored row. A source row that is missing is not known to be the
// connector's (COALESCE false). The purge's per-connector match; the removal
// (agent_hygiene.go, aliasOfRemovedSQL) matches every removed integration.
const agentOfConnectorSQL = `COALESCE(
	   (x.source_table = 'iga_workload' AND w.provider = 'aws' AND position(@acct in w.source_key) > 0
	    -- a workload another source still supports is not this integration's
	    -- alone (shared ownership: review of PR #124, P1 #9)
	    AND NOT EXISTS (SELECT 1 FROM iga_object_support s WHERE s.workspace_id = w.workspace_id AND s.workload_id = w.id
	                      AND s.state <> 'ended' AND (s.connector_id IS NULL OR s.connector_id::text <> @conn)))
	OR (x.source_table = 'discovered_agents' AND d.source = 'aws' AND d.metadata->>'connector_id' = @conn)
	OR (x.source_table = 'iga_agents'
	    AND EXISTS (SELECT 1 FROM discovered_agent_iga_links l WHERE l.workspace_id = x.workspace_id
	                  AND l.iga_agent_id::text = x.source_id AND l.state <> 'rejected')
	    AND NOT EXISTS (SELECT 1 FROM discovered_agent_iga_links l
	                      LEFT JOIN discovered_agents d2 ON d2.workspace_id = l.workspace_id AND d2.id = l.discovered_agent_id
	                     WHERE l.workspace_id = x.workspace_id AND l.iga_agent_id::text = x.source_id AND l.state <> 'rejected'
	                       AND NOT COALESCE(d2.source = 'aws' AND d2.metadata->>'connector_id' = @conn, false))),
	false)`

// purgeAgentPlan is what the purge of a removed AWS integration does to W7's
// agent records (AS-231): Only are the agents whose every source was the
// integration (deleted, with their aliases, purposes, risk classes,
// deployers, hygiene findings and instances); Aliases are the aliases of the
// other agents that point at the integration's rows (deleted; the agent
// stays with its other sources).
type purgeAgentPlan struct {
	Only    []uuid.UUID
	Aliases []uuid.UUID
}

// planAgentPurge reads the plan on tx BEFORE the graph rows it matches by are
// deleted (an alias names an iga_workload by its source key, which carries
// the account). Any state: a retired agent of the integration goes too.
func planAgentPurge(tx *gorm.DB, ws, connectorID uuid.UUID, account string) (*purgeAgentPlan, error) {
	out := &purgeAgentPlan{}
	if !agentIdentityReady(tx) || account == "" {
		return out, nil
	}
	named := map[string]any{"ws": ws, "conn": connectorID.String(), "acct": ":" + account + ":"}
	aliasJoin := `FROM agent_alias x
	   LEFT JOIN iga_workload w ON x.source_table = 'iga_workload' AND w.workspace_id = x.workspace_id AND w.id::text = x.source_id
	   LEFT JOIN discovered_agents d ON x.source_table = 'discovered_agents' AND d.workspace_id = x.workspace_id AND d.id::text = x.source_id`
	if err := tx.Raw(`SELECT a.id FROM agent a
	                   WHERE a.workspace_id = @ws
	                     AND EXISTS (SELECT 1 `+aliasJoin+` WHERE x.workspace_id = a.workspace_id AND x.agent_id = a.id AND `+agentOfConnectorSQL+`)
	                     AND NOT EXISTS (SELECT 1 `+aliasJoin+` WHERE x.workspace_id = a.workspace_id AND x.agent_id = a.id AND NOT `+agentOfConnectorSQL+`)
	                   ORDER BY a.id FOR UPDATE OF a`, named).Scan(&out.Only).Error; err != nil {
		return nil, err
	}
	named["only"] = uuidArrayParam(out.Only)
	if err := tx.Raw(`SELECT x.id `+aliasJoin+`
	                   WHERE x.workspace_id = @ws AND NOT (x.agent_id = ANY(CAST(@only AS uuid[]))) AND `+agentOfConnectorSQL,
		named).Scan(&out.Aliases).Error; err != nil {
		return nil, err
	}
	return out, nil
}

// applyAgentPurge deletes what planAgentPurge chose, counting per table.
// An agent merged into a deleted one loses only that pointer.
func applyAgentPurge(tx *gorm.DB, ws uuid.UUID, plan *purgeAgentPlan, count func(table string, n int64)) error {
	if len(plan.Only) == 0 && len(plan.Aliases) == 0 {
		return nil
	}
	named := map[string]any{"ws": ws, "only": uuidArrayParam(plan.Only), "aliases": uuidArrayParam(plan.Aliases)}
	steps := []struct{ table, sql string }{
		{"agent_alias", `DELETE FROM agent_alias WHERE workspace_id = @ws
		                 AND (id = ANY(CAST(@aliases AS uuid[])) OR agent_id = ANY(CAST(@only AS uuid[])))`},
		{"agent_purpose_version", `DELETE FROM agent_purpose_version WHERE workspace_id = @ws AND agent_id = ANY(CAST(@only AS uuid[]))`},
		{"agent_risk_class", `DELETE FROM agent_risk_class WHERE workspace_id = @ws AND agent_id = ANY(CAST(@only AS uuid[]))`},
		{"agent_deployer", `DELETE FROM agent_deployer WHERE workspace_id = @ws AND agent_id = ANY(CAST(@only AS uuid[]))`},
		{"agent_hygiene_finding", `DELETE FROM agent_hygiene_finding WHERE workspace_id = @ws AND agent_id = ANY(CAST(@only AS uuid[]))`},
		{"agent_pending_change", `DELETE FROM agent_pending_change WHERE workspace_id = @ws AND subject_id = ANY(CAST(@only AS uuid[]))`},
		{"responder_group_scope", `DELETE FROM responder_group_scope WHERE workspace_id = @ws AND scope_kind = 'agent'
		                           AND scope_ref IN (SELECT x::text FROM unnest(CAST(@only AS uuid[])) x)`},
		{"agent_merged_into_cleared", `UPDATE agent SET merged_into = NULL WHERE workspace_id = @ws
		                               AND merged_into = ANY(CAST(@only AS uuid[])) AND NOT (id = ANY(CAST(@only AS uuid[])))`},
		{"agent", `DELETE FROM agent WHERE workspace_id = @ws AND id = ANY(CAST(@only AS uuid[]))`},
	}
	for _, s := range steps {
		res := tx.Exec(s.sql, named)
		if res.Error != nil {
			return res.Error
		}
		count(s.table, res.RowsAffected)
	}
	return nil
}
