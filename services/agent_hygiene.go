package services

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"strings"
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
}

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
		if err := sweepDeletedAtSource(tx, ws, &res); err != nil {
			return err
		}
		if err := sweepStaleAgents(tx, ws, now, &res); err != nil {
			return err
		}
		return sweepOverdueKeys(tx, ws, now, &res)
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

func sweepDeletedAtSource(tx *gorm.DB, ws uuid.UUID, res *AgentSweepResult) error {
	var gone []struct {
		ID          uuid.UUID
		DisplayName string
		Kind        string
	}
	if err := tx.Raw(`SELECT a.id, a.display_name, a.kind FROM agent a WHERE a.workspace_id = ? AND a.state = 'active'
	      AND EXISTS (SELECT 1 FROM agent_alias x WHERE x.workspace_id = a.workspace_id AND x.agent_id = a.id
	                   AND x.source_table IN ('iga_workload', 'discovered_agents', 'iga_agents'))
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
		var ev struct {
			Previous map[string]string `json:"previous_rollup_states"`
		}
		_ = json.Unmarshal(open[0].Evidence, &ev)
		for id, st := range ev.Previous {
			if st == "" || st == "stale" {
				st = "unknown"
			}
			if err := tx.Exec(`UPDATE iga_agents SET rollup_state = ?, updated_at = now() WHERE workspace_id = ? AND id::text = ? AND rollup_state = 'stale'`,
				st, ws, id).Error; err != nil {
				return err
			}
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
	if err := tx.Raw(`SELECT s.native_id, s.identity_id, s.connector_id, s.created_at, COALESCE(i.native_id, '') AS arn
	      FROM cloud_secret s LEFT JOIN cloud_identity i ON i.id = s.identity_id AND i.workspace_id = s.workspace_id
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
// when the integration that was its only source is removed or purged.
const AgentEndedIntegrationRemoved = "integration_removed"

// agentOfConnectorSQL is true when alias x is a row of the AWS connector ?
// (connector id) in account ? (the ARN's account field, ':<account>:'):
// its graph workload (iga_workload keyed by the workload's ARN), its mirrored
// Agents-list row (discovered_agents of source aws, metadata.connector_id),
// or an IGA agent every live link of which is such a mirrored row. A source
// row that is missing is not known to be the connector's (COALESCE false).
const agentOfConnectorSQL = `COALESCE(
	   (x.source_table = 'iga_workload' AND w.provider = 'aws' AND position(@acct in w.source_key) > 0)
	OR (x.source_table = 'discovered_agents' AND d.source = 'aws' AND d.metadata->>'connector_id' = @conn)
	OR (x.source_table = 'iga_agents'
	    AND EXISTS (SELECT 1 FROM discovered_agent_iga_links l WHERE l.workspace_id = x.workspace_id
	                  AND l.iga_agent_id::text = x.source_id AND l.state <> 'rejected')
	    AND NOT EXISTS (SELECT 1 FROM discovered_agent_iga_links l
	                      LEFT JOIN discovered_agents d2 ON d2.workspace_id = l.workspace_id AND d2.id = l.discovered_agent_id
	                     WHERE l.workspace_id = x.workspace_id AND l.iga_agent_id::text = x.source_id AND l.state <> 'rejected'
	                       AND NOT COALESCE(d2.source = 'aws' AND d2.metadata->>'connector_id' = @conn, false))),
	false)`

// AgentEndedDeletedInAWS is the ended reason of an agent whose every
// source was deleted in AWS while its integration was live (DECISION PV-5).
const AgentEndedDeletedInAWS = "deleted_in_aws"

// agentEndedByAWS says whether every source of agent id is an AWS source
// that AWS ended: a graph workload retired by a scan (unsupported or
// recreated: gone from a complete read) or by its integration's removal,
// or an AWS mirror row observed gone or of a removed integration. why is
// integration_removed when every source ended with the integration, else
// deleted_in_aws. An agent with any other source (Kubernetes, Agent Kit,
// an IGA agent) is left to the ask.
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
	     WHERE x.workspace_id = ? AND x.agent_id = ? AND x.source_table IN ('iga_workload', 'discovered_agents', 'iga_agents')`,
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

// RetiredAgent is an agent the removal of its only integration retired.
type RetiredAgent struct {
	ID          uuid.UUID `gorm:"column:id"`
	DisplayName string    `gorm:"column:display_name"`
	Kind        string    `gorm:"column:kind"`
	State       string    `gorm:"column:state"`
}

// retireAgentsOfRemovedConnector retires, with reason integration_removed,
// every agent still active or deleted at source whose every source is a row
// of the removed AWS connector (agentOfConnectorSQL): the integration is
// gone, so "every source reports it gone" is no question for a person. An
// agent with any other source (another account, Kubernetes, Agent Kit, an
// OAuth client) is left to the sweep. Each retirement is a governance event.
// tx is under RLS for ws.
func retireAgentsOfRemovedConnector(tx *gorm.DB, ws, connectorID uuid.UUID, account string) ([]RetiredAgent, error) {
	if !agentIdentityReady(tx) || strings.TrimSpace(account) == "" {
		return nil, nil
	}
	named := map[string]any{"ws": ws, "conn": connectorID.String(), "acct": ":" + account + ":"}
	var rows []RetiredAgent
	if err := tx.Raw(`SELECT a.id, a.display_name, a.kind, a.state FROM agent a
	                   WHERE a.workspace_id = @ws AND a.state IN ('active', 'deleted_at_source')
	                     AND EXISTS (SELECT 1 FROM agent_alias x
	                                   LEFT JOIN iga_workload w ON x.source_table = 'iga_workload' AND w.workspace_id = x.workspace_id AND w.id::text = x.source_id
	                                   LEFT JOIN discovered_agents d ON x.source_table = 'discovered_agents' AND d.workspace_id = x.workspace_id AND d.id::text = x.source_id
	                                  WHERE x.workspace_id = a.workspace_id AND x.agent_id = a.id AND `+agentOfConnectorSQL+`)
	                     AND NOT EXISTS (SELECT 1 FROM agent_alias x
	                                   LEFT JOIN iga_workload w ON x.source_table = 'iga_workload' AND w.workspace_id = x.workspace_id AND w.id::text = x.source_id
	                                   LEFT JOIN discovered_agents d ON x.source_table = 'discovered_agents' AND d.workspace_id = x.workspace_id AND d.id::text = x.source_id
	                                  WHERE x.workspace_id = a.workspace_id AND x.agent_id = a.id AND NOT `+agentOfConnectorSQL+`)
	                   ORDER BY a.id FOR UPDATE OF a`, named).Scan(&rows).Error; err != nil {
		return nil, err
	}
	why := AgentEndedIntegrationRemoved + ": the AWS integration (account " + account + ") that was its only source was removed."
	for _, r := range rows {
		if err := tx.Exec(`UPDATE agent SET state = 'retired', ended_reason = ?, ended_by = NULL, ended_at = now(),
		        version = version + 1, updated_at = now() WHERE workspace_id = ? AND id = ? AND state IN ('active', 'deleted_at_source')`,
			why, ws, r.ID).Error; err != nil {
			return nil, err
		}
		if err := appendGovEvent(tx, ws, GovEventAgentRetired, models.GovActorSystem, "integration_removal", govEventRefs{},
			map[string]any{"agent_id": r.ID, "reason": AgentEndedIntegrationRemoved, "previous_state": r.State,
				"connector_id": connectorID, "account_id": account}); err != nil {
			return nil, err
		}
	}
	return rows, nil
}
