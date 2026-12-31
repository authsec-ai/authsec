package services

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// The agent identity sweep (SPEC-secops-backend-upgrade.md W7): one pass per
// workspace, every AgentIdentitySweepInterval, in one transaction under that
// workspace's row-level security. It
//
//  1. links every unlinked source row to an agent (agent_identity_link) --
//     the safety net under the projection hooks (IGA promotion has none);
//  2. creates the default responder group with the workspace admins;
//  3. marks an active agent deleted_at_source when every source it has
//     reports it gone, writing agent.deleted_at_source and agent.ask_needed
//     (and an ask, W4); an agent seen again is active once more;
//  4. hygiene, stale agents: an active agent whose instances act as cloud
//     identities with recorded calls (cloud_usage), and whose last call is
//     more than 30 days old, gets a stale_agent finding and its iga_agents
//     aliases rollup_state 'stale' (the agent's state stays active); a call
//     again resolves it and restores the rollup state;
//  5. hygiene, overdue keys: an active IAM access key whose creation (its
//     last rotation: AWS rotates by creating a new key; the credential
//     report's access_key_N_last_rotated is the same date) is more than 90
//     days ago gets an overdue_key finding and credential.rotation_overdue.
//
// AUTHSEC_DISABLE_AGENT_IDENTITY_SWEEP=true stops the worker.

// Sweep thresholds.
const (
	AgentStaleAfter            = 30 * 24 * time.Hour
	AccessKeyRotationOverdue   = 90 * 24 * time.Hour
	AgentIdentitySweepInterval = 15 * time.Minute
)

// AgentSweepResult counts what one sweep did.
type AgentSweepResult struct {
	Linked          int `json:"linked"`
	DeletedAtSource int `json:"deleted_at_source"`
	// RetiredByAWS are agents whose every source AWS ended (deleted in the
	// account, or its integration removed), retired without an ask.
	RetiredByAWS    int `json:"retired_by_aws"`
	Reappeared      int `json:"reappeared"`
	StaleOpened     int `json:"stale_opened"`
	StaleResolved   int `json:"stale_resolved"`
	OverdueOpened   int `json:"overdue_opened"`
	OverdueResolved int `json:"overdue_resolved"`
	// RetiredIntegrationRemoved counts agents retired because the
	// integrations that were their sources were removed.
	RetiredIntegrationRemoved int `json:"retired_integration_removed"`
}

// integrationRemovedAgentWhy is the reason recorded on the asks withdrawn
// when an agent retires with its removed integrations.
const integrationRemovedAgentWhy = AgentEndedIntegrationRemoved + ": the AWS integrations that were the agent's sources were removed; the agent retired with them."

// RunAgentIdentitySweep runs the sweep for one workspace at now.
func RunAgentIdentitySweep(ctx context.Context, db *gorm.DB, ws uuid.UUID, now time.Time) (AgentSweepResult, error) {
	var res AgentSweepResult
	err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		if !agentIdentityReady(tx) {
			return nil
		}
		var err error
		if res.Linked, err = LinkAgentSources(tx, ws, "", ""); err != nil {
			return err
		}
		if err := ensureDefaultResponderGroup(tx, ws); err != nil {
			return err
		}
		// Agents whose sources went away because their integrations were
		// removed retire silently first, so the next step never asks about
		// them.
		retired, err := retireAgentsOfRemovedIntegrations(tx, ws)
		if err != nil {
			return err
		}
		for _, a := range retired {
			if _, err := closeAllAgentAsksTx(tx, ws, a.ID, integrationRemovedAgentWhy, now); err != nil {
				return err
			}
		}
		res.RetiredIntegrationRemoved = len(retired)
		if err := sweepDeletedAtSource(tx, ws, now, &res); err != nil {
			return err
		}
		if err := sweepStaleAgents(tx, ws, now, &res); err != nil {
			return err
		}
		if err := sweepOverdueKeys(tx, ws, now, &res); err != nil {
			return err
		}
		return sweepEndedAgentFindings(tx, ws)
	})
	return res, err
}

// aliveAliasSQL is true when an alias's source row still reports the agent.
const aliveAliasSQL = `EXISTS (SELECT 1 FROM agent_alias x
	   LEFT JOIN iga_workload w ON x.source_table = 'iga_workload' AND w.workspace_id = x.workspace_id AND w.id::text = x.source_id
	   LEFT JOIN discovered_agents d ON x.source_table = 'discovered_agents' AND d.workspace_id = x.workspace_id AND d.id::text = x.source_id
	   LEFT JOIN iga_agents g ON x.source_table = 'iga_agents' AND g.workspace_id = x.workspace_id AND g.id::text = x.source_id
	  WHERE x.workspace_id = a.workspace_id AND x.agent_id = a.id
	    AND ((x.source_table = 'iga_workload' AND w.lifecycle = 'active')
	      OR (x.source_table = 'discovered_agents' AND d.runtime_status <> 'gone')
	      OR (x.source_table = 'iga_agents' AND g.lifecycle = 'active')))`

func sweepDeletedAtSource(tx *gorm.DB, ws uuid.UUID, now time.Time, res *AgentSweepResult) error {
	// A person kept an agent every source of which reported it gone ("keep:
	// it will come back", agentAskAnswered): it is not asked about again
	// until a source changes -- one reports it again, or a new one is linked.
	if err := tx.Exec(`UPDATE agent a SET gone_kept_at = NULL WHERE a.workspace_id = ? AND a.gone_kept_at IS NOT NULL
	      AND (`+aliveAliasSQL+` OR EXISTS (SELECT 1 FROM agent_alias x WHERE x.workspace_id = a.workspace_id AND x.agent_id = a.id
	                                        AND x.linked_at > a.gone_kept_at))`, ws).Error; err != nil {
		return err
	}
	var gone []struct {
		ID          uuid.UUID
		DisplayName string
		Kind        string
	}
	if err := tx.Raw(`SELECT a.id, a.display_name, a.kind FROM agent a WHERE a.workspace_id = ? AND a.state = 'active'
	      AND a.gone_kept_at IS NULL
	      -- A source of a removed integration is not "gone": the operator
	      -- removed the account. Only a source of a live integration (or of
	      -- no integration) reporting it gone counts.
	      AND EXISTS (SELECT 1 FROM agent_alias x`+aliasSourceJoins+`
	                   WHERE x.workspace_id = a.workspace_id AND x.agent_id = a.id
	                     AND x.source_table IN ('iga_workload', 'discovered_agents', 'iga_agents') AND NOT `+aliasOfRemovedSQL+`)
	      AND NOT `+aliveAliasSQL+` ORDER BY a.id`, ws).Scan(&gone).Error; err != nil {
		return err
	}
	for _, g := range gone {
		id := g.ID
		// An AWS agent whose every source the account itself ended is no
		// question for a person (DECISION PV-5): deleted in AWS while the
		// integration is live, it retires as deleted_in_aws; its integration
		// removed, as integration_removed. Either is recorded (governance
		// log, the graph's lifecycle events) and asks no one.
		if why, ok, err := agentEndedByAWS(tx, ws, id); err != nil {
			return err
		} else if ok {
			if err := tx.Exec(`UPDATE agent SET state = 'retired', ended_reason = ?, ended_by = NULL, ended_at = now(),
			        version = version + 1, updated_at = now() WHERE workspace_id = ? AND id = ? AND state = 'active'`,
				why+": every source of the agent is gone from AWS.", ws, id).Error; err != nil {
				return err
			}
			if err := appendGovEvent(tx, ws, GovEventAgentRetired, models.GovActorSystem, "agent_sweep", govEventRefs{},
				map[string]any{"agent_id": id, "reason": why, "previous_state": AgentStateActive}); err != nil {
				return err
			}
			// Nothing about it is left to ask (the stale or deployer asks of
			// an agent that ended); its findings resolve at the sweep's end.
			if _, err := closeAllAgentAsksTx(tx, ws, id, why+": every source of the agent is gone from AWS; it retired.", now); err != nil {
				return err
			}
			res.RetiredByAWS++
			continue
		}
		subject := map[string]any{"agent_name": g.DisplayName, "agent_kind": g.Kind}
		if err := tx.Exec(`UPDATE agent SET state = 'deleted_at_source', ended_reason = 'Every source of the agent reports it gone.',
		        ended_by = NULL, ended_at = now(), version = version + 1, updated_at = now()
		        WHERE workspace_id = ? AND id = ? AND state = 'active'`, ws, id).Error; err != nil {
			return err
		}
		if err := appendGovEvent(tx, ws, GovEventAgentDeletedAtSource, models.GovActorSystem, "", govEventRefs{},
			map[string]any{"agent_id": id}); err != nil {
			return err
		}
		if err := appendGovEvent(tx, ws, GovEventAgentAskNeeded, models.GovActorSystem, "", govEventRefs{},
			map[string]any{"agent_id": id, "reason": AskReasonDeletedAtSource,
				"subject": map[string]any{"question": "The agent is gone from every source: retire it, or say where it went.",
					"agent_name": g.DisplayName, "agent_kind": g.Kind}}); err != nil {
			return err
		}
		raiseAgentAskNeeded(tx, ws, id, AskReasonDeletedAtSource, subject)
		res.DeletedAtSource++
	}
	var back []uuid.UUID
	if err := tx.Raw(`SELECT a.id FROM agent a WHERE a.workspace_id = ? AND a.state = 'deleted_at_source' AND `+aliveAliasSQL+` ORDER BY a.id`,
		ws).Scan(&back).Error; err != nil {
		return err
	}
	for _, id := range back {
		if err := tx.Exec(`UPDATE agent SET state = 'active', ended_reason = '', ended_by = NULL, ended_at = NULL,
		        version = version + 1, updated_at = now() WHERE workspace_id = ? AND id = ? AND state = 'deleted_at_source'`, ws, id).Error; err != nil {
			return err
		}
		if err := appendGovEvent(tx, ws, GovEventAgentReappeared, models.GovActorSystem, "", govEventRefs{},
			map[string]any{"agent_id": id}); err != nil {
			return err
		}
		// Nobody needs to say where it went any more.
		if _, err := closeAgentAsksOfReasonTx(tx, ws, id, AskReasonDeletedAtSource,
			"A source reports the agent again: it is active once more.", now); err != nil {
			return err
		}
		res.Reappeared++
	}
	return nil
}

func sweepStaleAgents(tx *gorm.DB, ws uuid.UUID, now time.Time, res *AgentSweepResult) error {
	// Agents on a source that sees calls: their instances' cloud identities
	// have cloud_usage rows. last_call is the latest of them.
	var rows []struct {
		ID       uuid.UUID
		LastCall *time.Time
	}
	if err := tx.Raw(`SELECT a.id, max(u.last_used_at) AS last_call
	      FROM agent a
	      JOIN iga_agent_instances i ON i.workspace_id = a.workspace_id AND i.agent_ref = a.id AND i.cloud_identity_id IS NOT NULL
	      JOIN cloud_usage u ON u.workspace_id = a.workspace_id AND u.identity_id = i.cloud_identity_id
	     WHERE a.workspace_id = ? AND a.state = 'active'
	     GROUP BY a.id ORDER BY a.id`, ws).Scan(&rows).Error; err != nil {
		return err
	}
	cutoff := now.Add(-AgentStaleAfter)
	for _, r := range rows {
		stale := r.LastCall == nil || r.LastCall.Before(cutoff)
		key := r.ID.String()
		var open []struct {
			ID       uuid.UUID
			Evidence json.RawMessage
		}
		if err := tx.Raw(`SELECT id, evidence FROM agent_hygiene_finding WHERE workspace_id = ? AND kind = 'stale_agent'
		        AND subject_key = ? AND state = 'open'`, ws, key).Scan(&open).Error; err != nil {
			return err
		}
		if stale {
			if len(open) > 0 {
				if err := tx.Exec(`UPDATE agent_hygiene_finding SET last_seen = now() WHERE workspace_id = ? AND id = ?`, ws, open[0].ID).Error; err != nil {
					return err
				}
				continue
			}
			var prev []struct {
				ID          uuid.UUID
				RollupState string
			}
			if err := tx.Raw(`SELECT g.id, g.rollup_state FROM agent_alias x JOIN iga_agents g ON g.workspace_id = x.workspace_id
			        AND g.id::text = x.source_id WHERE x.workspace_id = ? AND x.agent_id = ? AND x.source_table = 'iga_agents'`,
				ws, r.ID).Scan(&prev).Error; err != nil {
				return err
			}
			previous := map[string]string{}
			for _, p := range prev {
				previous[p.ID.String()] = p.RollupState
				if err := tx.Exec(`UPDATE iga_agents SET rollup_state = 'stale', updated_at = now() WHERE workspace_id = ? AND id = ?`,
					ws, p.ID).Error; err != nil {
					return err
				}
			}
			ev, _ := json.Marshal(map[string]any{"last_call_at": r.LastCall, "threshold_days": int(AgentStaleAfter.Hours() / 24),
				"previous_rollup_states": previous})
			subj, _ := json.Marshal(map[string]any{"agent_id": r.ID})
			if err := tx.Exec(`INSERT INTO agent_hygiene_finding (workspace_id, kind, subject_key, agent_id, subject, evidence)
			        VALUES (?, 'stale_agent', ?, ?, ?::jsonb, ?::jsonb)
			        ON CONFLICT (workspace_id, kind, subject_key) DO UPDATE SET state = 'open', resolved_at = NULL,
			          last_seen = now(), evidence = EXCLUDED.evidence`, ws, key, r.ID, string(subj), string(ev)).Error; err != nil {
				return err
			}
			if err := appendGovEvent(tx, ws, GovEventAgentStale, models.GovActorSystem, "", govEventRefs{},
				map[string]any{"agent_id": r.ID, "last_call_at": r.LastCall}); err != nil {
				return err
			}
			res.StaleOpened++
			continue
		}
		if len(open) == 0 {
			continue
		}
		if err := restoreStaleRollupTx(tx, ws, open[0].Evidence); err != nil {
			return err
		}
		if err := tx.Exec(`UPDATE agent_hygiene_finding SET state = 'resolved', resolved_at = now() WHERE workspace_id = ? AND id = ?`,
			ws, open[0].ID).Error; err != nil {
			return err
		}
		res.StaleResolved++
	}
	return nil
}

func sweepOverdueKeys(tx *gorm.DB, ws uuid.UUID, now time.Time, res *AgentSweepResult) error {
	cutoff := now.Add(-AccessKeyRotationOverdue)
	var keys []struct {
		NativeID    string
		IdentityID  uuid.UUID
		ConnectorID uuid.UUID
		CreatedAt   time.Time
		Arn         string
	}
	// Keys of a removed integration are not watched: AuthSec no longer
	// looks at the account, so their open findings resolve below.
	if err := tx.Raw(`SELECT s.native_id, s.identity_id, s.connector_id, s.created_at, COALESCE(i.native_id, '') AS arn
	      FROM cloud_secret s LEFT JOIN cloud_identity i ON i.id = s.identity_id AND i.workspace_id = s.workspace_id
	      JOIN cloud_connector c ON c.workspace_id = s.workspace_id AND c.id = s.connector_id AND c.status <> 'revoked'
	     WHERE s.workspace_id = ? AND s.kind = 'access_key' AND s.status = 'active'
	       AND s.created_at IS NOT NULL AND s.created_at < ?
	     ORDER BY s.native_id`, ws, cutoff).Scan(&keys).Error; err != nil {
		return err
	}
	overdue := map[string]bool{}
	for _, k := range keys {
		overdue[k.NativeID] = true
		subj, _ := json.Marshal(map[string]any{"access_key_id": k.NativeID, "identity_id": k.IdentityID,
			"identity_arn": k.Arn, "connector_id": k.ConnectorID})
		ev, _ := json.Marshal(map[string]any{"last_rotated_at": k.CreatedAt,
			"age_days": int(now.Sub(k.CreatedAt).Hours() / 24), "threshold_days": int(AccessKeyRotationOverdue.Hours() / 24)})
		var prior []string
		if err := tx.Raw(`SELECT state FROM agent_hygiene_finding WHERE workspace_id = ? AND kind = 'overdue_key' AND subject_key = ?`,
			ws, k.NativeID).Scan(&prior).Error; err != nil {
			return err
		}
		if err := tx.Exec(`INSERT INTO agent_hygiene_finding (workspace_id, kind, subject_key, subject, evidence)
		        VALUES (?, 'overdue_key', ?, ?::jsonb, ?::jsonb)
		        ON CONFLICT (workspace_id, kind, subject_key) DO UPDATE SET last_seen = now(), evidence = EXCLUDED.evidence,
		          state = 'open', resolved_at = NULL`, ws, k.NativeID, string(subj), string(ev)).Error; err != nil {
			return err
		}
		if len(prior) == 0 || prior[0] == "resolved" {
			if err := appendGovEvent(tx, ws, GovEventCredentialOverdue, models.GovActorSystem, "", govEventRefs{},
				map[string]any{"access_key_id": k.NativeID, "identity_id": k.IdentityID, "last_rotated_at": k.CreatedAt}); err != nil {
				return err
			}
			res.OverdueOpened++
		}
	}
	var open []struct {
		ID         uuid.UUID
		SubjectKey string
	}
	if err := tx.Raw(`SELECT id, subject_key FROM agent_hygiene_finding WHERE workspace_id = ? AND kind = 'overdue_key' AND state = 'open'`,
		ws).Scan(&open).Error; err != nil {
		return err
	}
	for _, f := range open {
		if overdue[f.SubjectKey] {
			continue
		}
		if err := tx.Exec(`UPDATE agent_hygiene_finding SET state = 'resolved', resolved_at = now() WHERE workspace_id = ? AND id = ?`,
			ws, f.ID).Error; err != nil {
			return err
		}
		res.OverdueResolved++
	}
	return nil
}

// AgentHygieneFinding is one agent_hygiene_finding row.
type AgentHygieneFinding struct {
	ID         uuid.UUID       `json:"id" gorm:"column:id"`
	Kind       string          `json:"kind" gorm:"column:kind"`
	SubjectKey string          `json:"subject_key" gorm:"column:subject_key"`
	AgentID    *uuid.UUID      `json:"agent_id" gorm:"column:agent_id"`
	Subject    json.RawMessage `json:"subject" gorm:"column:subject"`
	Evidence   json.RawMessage `json:"evidence" gorm:"column:evidence"`
	State      string          `json:"state" gorm:"column:state"`
	FirstSeen  time.Time       `json:"first_seen" gorm:"column:first_seen"`
	LastSeen   time.Time       `json:"last_seen" gorm:"column:last_seen"`
	ResolvedAt *time.Time      `json:"resolved_at" gorm:"column:resolved_at"`
}

// ListHygieneFindings lists ws's hygiene findings (kind and state optional).
func (s *AgentIdentityService) ListHygieneFindings(ctx context.Context, ws uuid.UUID, kind, state string) ([]AgentHygieneFinding, error) {
	switch kind {
	case "", "stale_agent", "overdue_key", "unknown_deployer":
	default:
		return nil, GovBadParam("kind", "kind must be one of stale_agent, overdue_key, unknown_deployer.")
	}
	switch state {
	case "", "open", "resolved", "all":
	default:
		return nil, GovBadParam("state", "state must be open, resolved or all.")
	}
	var out []AgentHygieneFinding
	err := s.readWS(ctx, ws, func(tx *gorm.DB) error {
		q := `SELECT * FROM agent_hygiene_finding WHERE workspace_id = ?`
		args := []any{ws}
		if kind != "" {
			q += ` AND kind = ?`
			args = append(args, kind)
		}
		// No state is the open findings about current subjects (DECISION
		// PV-3): never an ended agent's, nor a key of a removed integration.
		switch state {
		case "", "open":
			q += ` AND state = 'open' AND ` + notEndedAgentSQL("agent_hygiene_finding", "agent_id") + `
			       AND ` + notRemovedConnectorTextSQL("agent_hygiene_finding", "agent_hygiene_finding.subject->>'connector_id'")
		case "resolved":
			q += ` AND state = ?`
			args = append(args, state)
		}
		return tx.Raw(q+` ORDER BY last_seen DESC, id LIMIT 500`, args...).Scan(&out).Error
	})
	if out == nil {
		out = []AgentHygieneFinding{}
	}
	return out, err
}

// RunAgentIdentityWorker sweeps every workspace each interval until ctx ends.
func RunAgentIdentityWorker(ctx context.Context, db *gorm.DB) {
	if os.Getenv("AUTHSEC_DISABLE_AGENT_IDENTITY_SWEEP") == "true" {
		log.Printf("[agent-identity] sweep worker not started: AUTHSEC_DISABLE_AGENT_IDENTITY_SWEEP=true")
		return
	}
	for {
		// Each workspace is swept in its own workspace-bound transaction (tenancy.InWorkspace).
		wss, err := listWorkspaceIDs(ctx, db)
		if err != nil && ctx.Err() == nil {
			log.Printf("[agent-identity] list workspaces: %v", err)
		}
		for _, ws := range wss {
			if ctx.Err() != nil {
				return
			}
			if _, err := RunAgentIdentitySweep(ctx, db, ws, time.Now()); err != nil {
				log.Printf("[agent-identity] sweep workspace %s: %v", ws, err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(AgentIdentitySweepInterval):
		}
	}
}

// AgentEndedIntegrationRemoved is the reason code an agent is retired with
// when the integrations that were its sources are removed or purged.
const AgentEndedIntegrationRemoved = "integration_removed"

// aliasSourceJoins joins alias x to its source row (w, d, g; NULL for
// another source table).
const aliasSourceJoins = `
	   LEFT JOIN iga_workload w ON x.source_table = 'iga_workload' AND w.workspace_id = x.workspace_id AND w.id::text = x.source_id
	   LEFT JOIN discovered_agents d ON x.source_table = 'discovered_agents' AND d.workspace_id = x.workspace_id AND d.id::text = x.source_id
	   LEFT JOIN iga_agents g ON x.source_table = 'iga_agents' AND g.workspace_id = x.workspace_id AND g.id::text = x.source_id`

// aliasAliveSQL is true when alias x's source row still reports the agent
// (aliveAliasSQL, per alias).
const aliasAliveSQL = `COALESCE((x.source_table = 'iga_workload' AND w.lifecycle = 'active')
	 OR (x.source_table = 'discovered_agents' AND d.runtime_status <> 'gone')
	 OR (x.source_table = 'iga_agents' AND g.lifecycle = 'active'), false)`

// removedConnectorOfDiscovered is true when discovered agent row %s is the
// mirror of a REMOVED (revoked) AWS connector of its workspace.
const removedConnectorOfDiscovered = `EXISTS (SELECT 1 FROM cloud_connector c WHERE c.workspace_id = %[1]s.workspace_id
	   AND c.provider = 'aws' AND c.status = 'revoked' AND c.id::text = %[1]s.metadata->>'connector_id')`

// aliasOfRemovedSQL is true when alias x (joined by aliasSourceJoins) is a
// row of an AWS integration of the workspace that was REMOVED (connector
// revoked), whichever one (DECISION PR-1):
//
//   - a graph workload every support row of which is a removed connector's
//     (iga_object_support keeps the connector of an ended support); one with
//     no support row at all falls back to its ARN naming a removed account;
//   - an Agents-list mirror row (discovered_agents of source aws) whose
//     metadata.connector_id is a removed connector;
//   - an IGA agent every live link of which is such a mirror row.
//
// A missing source row is not known to be a removed integration's.
var aliasOfRemovedSQL = `COALESCE(
	   (x.source_table = 'iga_workload' AND w.provider = 'aws'
	    AND ((EXISTS (SELECT 1 FROM iga_object_support s JOIN cloud_connector c ON c.workspace_id = s.workspace_id AND c.id = s.connector_id
	                   WHERE s.workspace_id = w.workspace_id AND s.workload_id = w.id AND c.status = 'revoked')
	          AND NOT EXISTS (SELECT 1 FROM iga_object_support s LEFT JOIN cloud_connector c ON c.workspace_id = s.workspace_id AND c.id = s.connector_id
	                   WHERE s.workspace_id = w.workspace_id AND s.workload_id = w.id AND COALESCE(c.status, '') <> 'revoked'))
	      OR (NOT EXISTS (SELECT 1 FROM iga_object_support s WHERE s.workspace_id = w.workspace_id AND s.workload_id = w.id)
	          AND EXISTS (SELECT 1 FROM cloud_connector c WHERE c.workspace_id = w.workspace_id AND c.provider = 'aws'
	                        AND c.status = 'revoked' AND position(':' || c.scope_id || ':' in w.source_key) > 0))))
	OR (x.source_table = 'discovered_agents' AND d.source = 'aws' AND ` + fmt.Sprintf(removedConnectorOfDiscovered, "d") + `)
	OR (x.source_table = 'iga_agents'
	    AND EXISTS (SELECT 1 FROM discovered_agent_iga_links l WHERE l.workspace_id = x.workspace_id
	                  AND l.iga_agent_id::text = x.source_id AND l.state <> 'rejected')
	    AND NOT EXISTS (SELECT 1 FROM discovered_agent_iga_links l
	                      LEFT JOIN discovered_agents d2 ON d2.workspace_id = l.workspace_id AND d2.id = l.discovered_agent_id
	                     WHERE l.workspace_id = x.workspace_id AND l.iga_agent_id::text = x.source_id AND l.state <> 'rejected'
	                       AND NOT COALESCE(d2.source = 'aws' AND ` + fmt.Sprintf(removedConnectorOfDiscovered, "d2") + `, false))),
	false)`

// agentsOfRemovedIntegrationsSQL selects (id, display_name, kind, state) of
// the agents of ws (?) still active or deleted at source that a removed
// integration is a source of, and whose every other source is gone or of a
// removed integration too: the agent's sources went away because their
// integrations were removed.
var agentsOfRemovedIntegrationsSQL = `SELECT a.id, a.display_name, a.kind, a.state FROM agent a
	 WHERE a.workspace_id = ? AND a.state IN ('active', 'deleted_at_source')
	   AND EXISTS (SELECT 1 FROM agent_alias x` + aliasSourceJoins + `
	                WHERE x.workspace_id = a.workspace_id AND x.agent_id = a.id AND ` + aliasOfRemovedSQL + `)
	   AND NOT EXISTS (SELECT 1 FROM agent_alias x` + aliasSourceJoins + `
	                WHERE x.workspace_id = a.workspace_id AND x.agent_id = a.id AND NOT ` + aliasOfRemovedSQL + `
	                  AND (x.source_table NOT IN ('iga_workload', 'discovered_agents', 'iga_agents') OR ` + aliasAliveSQL + `))`

// AgentEndedDeletedInAWS is the ended reason of an agent whose every
// source was deleted in AWS while its integration was live (DECISION PV-5).
const AgentEndedDeletedInAWS = "deleted_in_aws"

// agentEndedByAWS says whether every source of agent id is an AWS source
// that AWS ended: a graph workload retired by a scan (unsupported or
// recreated: gone from a complete read) or by its integration's removal,
// or an AWS mirror row observed gone or of a removed integration. why is
// integration_removed when every source ended with the integration, else
// deleted_in_aws. An agent with any other source (Kubernetes, Agent Kit,
// an IGA agent, or an alias of a source table the sweep does not read) is
// left to the ask: every alias counts, so only an agent whose sources are
// all AWS ones retires here.
func agentEndedByAWS(tx *gorm.DB, ws, id uuid.UUID) (string, bool, error) {
	var r struct {
		N         int64
		AWSEnded  int64
		ByRemoval int64
	}
	if err := tx.Raw(`SELECT count(*) AS n,
	        count(*) FILTER (WHERE (x.source_table = 'iga_workload' AND w.provider = 'aws' AND w.lifecycle <> 'active')
	                            OR (x.source_table = 'discovered_agents' AND d.source = 'aws'
	                                AND (d.runtime_status = 'gone' OR rc.id IS NOT NULL))) AS aws_ended,
	        count(*) FILTER (WHERE (x.source_table = 'iga_workload' AND w.provider = 'aws' AND w.lifecycle <> 'active'
	                                AND w.retired_reason = ?)
	                            OR (x.source_table = 'discovered_agents' AND d.source = 'aws' AND rc.id IS NOT NULL)) AS by_removal
	      FROM agent_alias x
	      LEFT JOIN iga_workload w ON x.source_table = 'iga_workload' AND w.workspace_id = x.workspace_id AND w.id::text = x.source_id
	      LEFT JOIN discovered_agents d ON x.source_table = 'discovered_agents' AND d.workspace_id = x.workspace_id AND d.id::text = x.source_id
	      LEFT JOIN cloud_connector rc ON rc.workspace_id = d.workspace_id AND rc.id::text = d.metadata->>'connector_id'
	                                  AND (rc.status = 'revoked' OR rc.purged_at IS NOT NULL)
	     WHERE x.workspace_id = ? AND x.agent_id = ?`,
		models.RetiredIntegrationRemoved, ws, id).Scan(&r).Error; err != nil {
		return "", false, err
	}
	if r.N == 0 || r.AWSEnded != r.N {
		return "", false, nil
	}
	if r.ByRemoval == r.N {
		return AgentEndedIntegrationRemoved, true, nil
	}
	return AgentEndedDeletedInAWS, true, nil
}

// RetiredAgent is an agent the removal of its integrations retired.
type RetiredAgent struct {
	ID          uuid.UUID `gorm:"column:id"`
	DisplayName string    `gorm:"column:display_name"`
	Kind        string    `gorm:"column:kind"`
	State       string    `gorm:"column:state"`
}

// agentOnlyOfRemovedIntegrations reports whether agent id of ws is one the
// removal of its integrations retires (agentsOfRemovedIntegrationsSQL): no
// ask is raised about such an agent.
func agentOnlyOfRemovedIntegrations(tx *gorm.DB, ws, id uuid.UUID) (bool, error) {
	if !agentIdentityReady(tx) {
		return false, nil
	}
	var n int64
	err := tx.Raw(`SELECT count(*) FROM (`+agentsOfRemovedIntegrationsSQL+` AND a.id = ?) q`, ws, id).Scan(&n).Error
	return n > 0, err
}

// retireAgentsOfRemovedIntegrations retires, with reason
// integration_removed and no ask, every agent of ws whose sources went away
// because their AWS integrations were removed (agentsOfRemovedIntegrationsSQL;
// every removed integration of ws, not only one): "every source reports it
// gone" is no question for a person when the operator removed the account.
// An agent with a live source elsewhere (another account, Kubernetes, Agent
// Kit, an OAuth client) is left as it is. Each retirement ends the agent's
// hygiene findings (endAgentFindingsTx) and is a governance event; the
// caller withdraws its asks. tx is under RLS for ws.
func retireAgentsOfRemovedIntegrations(tx *gorm.DB, ws uuid.UUID) ([]RetiredAgent, error) {
	if !agentIdentityReady(tx) {
		return nil, nil
	}
	var rows []RetiredAgent
	if err := tx.Raw(agentsOfRemovedIntegrationsSQL+` ORDER BY a.id FOR UPDATE OF a`, ws).Scan(&rows).Error; err != nil {
		return nil, err
	}
	why := AgentEndedIntegrationRemoved + ": the AWS integrations that were its sources were removed."
	for _, r := range rows {
		if err := tx.Exec(`UPDATE agent SET state = 'retired', ended_reason = ?, ended_by = NULL, ended_at = now(),
		        gone_kept_at = NULL, version = version + 1, updated_at = now()
		        WHERE workspace_id = ? AND id = ? AND state IN ('active', 'deleted_at_source')`,
			why, ws, r.ID).Error; err != nil {
			return nil, err
		}
		if err := endAgentFindingsTx(tx, ws, r.ID); err != nil {
			return nil, err
		}
		if err := appendGovEvent(tx, ws, GovEventAgentRetired, models.GovActorSystem, "integration_removal", govEventRefs{},
			map[string]any{"agent_id": r.ID, "reason": AgentEndedIntegrationRemoved, "previous_state": r.State}); err != nil {
			return nil, err
		}
	}
	return rows, nil
}

// endAgentFindingsTx resolves every open hygiene finding of an agent that
// ended (stale, unknown deployer, ...): there is nothing left to act on. An
// open stale finding gives its iga_agents aliases back the rollup state
// they had before it (as a call again does, sweepStaleAgents).
func endAgentFindingsTx(tx *gorm.DB, ws, agentID uuid.UUID) error {
	var open []struct {
		ID       uuid.UUID
		Evidence json.RawMessage
	}
	if err := tx.Raw(`SELECT id, evidence FROM agent_hygiene_finding WHERE workspace_id = ? AND kind = 'stale_agent'
	        AND agent_id = ? AND state = 'open'`, ws, agentID).Scan(&open).Error; err != nil {
		return err
	}
	for _, f := range open {
		if err := restoreStaleRollupTx(tx, ws, f.Evidence); err != nil {
			return err
		}
	}
	return tx.Exec(`UPDATE agent_hygiene_finding SET state = 'resolved', resolved_at = now()
	        WHERE workspace_id = ? AND agent_id = ? AND state = 'open'`, ws, agentID).Error
}

// restoreStaleRollupTx gives the iga_agents rows a stale finding marked the
// rollup state they had before it ("unknown" when none was recorded).
func restoreStaleRollupTx(tx *gorm.DB, ws uuid.UUID, evidence json.RawMessage) error {
	var ev struct {
		Previous map[string]string `json:"previous_rollup_states"`
	}
	_ = json.Unmarshal(evidence, &ev)
	for id, st := range ev.Previous {
		if st == "" || st == "stale" {
			st = "unknown"
		}
		if err := tx.Exec(`UPDATE iga_agents SET rollup_state = ?, updated_at = now() WHERE workspace_id = ? AND id::text = ? AND rollup_state = 'stale'`,
			st, ws, id).Error; err != nil {
			return err
		}
	}
	return nil
}

// sweepEndedAgentFindings resolves the open findings of agents that are no
// longer active (an agent ended before endAgentFindingsTx existed, or by a
// path that did not end them): the stale pass only re-reads active agents.
func sweepEndedAgentFindings(tx *gorm.DB, ws uuid.UUID) error {
	var ids []uuid.UUID
	if err := tx.Raw(`SELECT DISTINCT f.agent_id FROM agent_hygiene_finding f JOIN agent a ON a.workspace_id = f.workspace_id AND a.id = f.agent_id
	        WHERE f.workspace_id = ? AND f.state = 'open' AND a.state <> 'active' ORDER BY f.agent_id`, ws).Scan(&ids).Error; err != nil {
		return err
	}
	for _, id := range ids {
		if err := endAgentFindingsTx(tx, ws, id); err != nil {
			return err
		}
	}
	return nil
}
