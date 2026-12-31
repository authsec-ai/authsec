package services

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/authsec-ai/authsec/internal/agentcontain"
	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// Behavioural verification (spec §5.8): the agentruntime.EventSink
// "agent_contain_verify". The CloudTrail poller and the event-stream ingest
// hand it every normalised event of a connector; for each containment of
// that connector that is in place, a successful call by the contained
// identity after contained_at + agentcontain.VerifyGrace marks it not
// effective (effective=false) with the events (agentcontain.Late, DECISION
// P3-6); a refused call after the same cutoff whose error message names the
// containment's own AuthSec policy verifies it (verified_at, effective=true,
// the proving event in verification.proof: agentcontain.Proof). Nothing else
// verifies a containment: silence is not proof. Idempotent by event id: the
// poller and the stream deliver the same event, and it is recorded once.
// Every statement runs under RLS for the events' workspace.

// AgentContainVerifySinkName is the sink's registered name.
const AgentContainVerifySinkName = "agent_contain_verify"

type agentContainVerifySink struct {
	db  *gorm.DB
	now func() time.Time
}

// NewAgentContainVerifySink builds the sink.
func NewAgentContainVerifySink(db *gorm.DB) agentruntime.EventSink {
	return &agentContainVerifySink{db: db, now: time.Now}
}

// RegisterAgentContainVerifySink registers the sink (cmd/main.go).
func RegisterAgentContainVerifySink(db *gorm.DB) {
	agentruntime.RegisterSink(NewAgentContainVerifySink(db))
}

func (s *agentContainVerifySink) Name() string { return AgentContainVerifySinkName }

// containVerification is agent_containment.verification.
type containVerification struct {
	LateEvents []agentcontain.LateEvent `json:"late_events,omitempty"`
}

// containedOf is the verifier's view of one containment.
func containedOf(r AgentContainment) agentcontain.Contained {
	c := agentcontain.Contained{ID: r.ID, Level: r.Level, IdentityARN: r.IdentityARN, UniqueID: r.UniqueID, Target: r.Target,
		TokenExpiry: r.TokenExpiryAt, IssuedBefore: r.CreatedAt.UTC().Truncate(time.Second)}
	if r.ContainedAt != nil {
		c.ContainedAt = *r.ContainedAt
	}
	if r.ProofCutoffAt != nil {
		c.CutoffAt = r.ProofCutoffAt.UTC()
	}
	if r.Level == agentcontain.LevelChain {
		var p agentcontain.Preview
		_ = json.Unmarshal(r.Preview, &p)
		for _, a := range p.Assumers {
			if a.Enforceable {
				c.Assumers = append(c.Assumers, a)
			}
		}
	}
	if r.Level == agentcontain.LevelWorkload {
		var p agentcontain.Preview
		_ = json.Unmarshal(r.Preview, &p)
		sel := map[uuid.UUID]bool{}
		for _, id := range p.Selected {
			sel[id] = true
		}
		all := len(p.Workloads) > 0
		for _, w := range p.Workloads {
			if !sel[w.ID] {
				all = false
				continue
			}
			if w.Kind == agentcontain.WorkloadLambda && w.Name != "" {
				c.SessionNames = append(c.SessionNames, w.Name)
			}
		}
		c.Dedicated = all
	}
	return c
}

// Process implements agentruntime.EventSink.
func (s *agentContainVerifySink) Process(ctx context.Context, ws, connectorID uuid.UUID, events []agentruntime.Event) error {
	if len(events) == 0 || ws == uuid.Nil {
		return nil
	}
	ok := false
	for _, e := range events {
		if e.IsAPICall() && (e.ErrorCode == "" || e.AuthorizationDenied) {
			ok = true
			break
		}
	}
	if !ok {
		return nil
	}
	// TENANT-EXEMPT: the 151 schema check reads the Postgres catalog only.
	if ready, _ := agentContainSchemaStatus(s.db); !ready {
		return nil
	}
	return tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		var rows []AgentContainment
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("workspace_id = ? AND connector_id = ? AND state IN ? AND contained_at IS NOT NULL", ws, connectorID,
				[]string{agentcontain.StateContained, agentcontain.StatePartial}).Find(&rows).Error; err != nil {
			return err
		}
		for _, r := range rows {
			c := containedOf(r)
			late := agentcontain.Late(c, events)
			if len(late) == 0 {
				if r.Effective != nil || r.VerifiedAt != nil {
					continue
				}
				// C7 (§7.1): only a refusal in the stop's scope, after the
				// cutoff, of an action the principal last performed
				// successfully, naming the stop's own policy, proves it.
				p, rejected := containProofFor(tx, ws, c, events)
				if p == nil {
					if err := recordSetAsideTx(tx, ws, r, rejected, s.now().UTC()); err != nil {
						return err
					}
					// Refused in scope but the policy is not named: evidence,
					// and the stop is inconclusive (C7-3 reverted).
					cur, err := loadContainment(tx, ws, r.ID, false)
					if err != nil {
						return err
					}
					if err := recordPolicyNotNamedTx(tx, ws, *cur, rejected, s.now().UTC()); err != nil {
						return err
					}
					continue
				}
				if err := s.prove(tx, ws, r, p); err != nil {
					return err
				}
				continue
			}
			var v containVerification
			_ = json.Unmarshal(r.Verification, &v)
			merged, changed := agentcontain.MergeLate(v.LateEvents, late)
			if !changed {
				continue
			}
			raw, err := json.Marshal(map[string]any{"late_events": merged})
			if err != nil {
				return err
			}
			first := r.Effective == nil || *r.Effective
			if err := tx.Model(&AgentContainment{}).Where("workspace_id = ? AND id = ?", ws, r.ID).
				Updates(map[string]any{"effective": false, "verification": gorm.Expr("verification || ?::jsonb", string(raw)),
					"updated_at": s.now().UTC()}).Error; err != nil {
				return err
			}
			weak := true
			for _, e := range late {
				weak = weak && e.Weak
			}
			if err := appendGovEvent(tx, ws, GovEventContainmentNotEffective, models.GovActorSystem, AgentContainVerifySinkName, govEventRefs{},
				map[string]any{"containment_id": r.ID, "level": r.Level, "identity_arn": r.IdentityARN, "events": late,
					"first": first, "weak_evidence_only": weak}); err != nil {
				return err
			}
			if err := refreshContainProofTx(tx, ws, r.ID, s.now().UTC()); err != nil {
				return err
			}
		}
		// C7: a released identity stop's rollback is verified by a permitted
		// call that succeeds after release.
		var released []AgentContainment
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("workspace_id = ? AND connector_id = ? AND rollback_state = ? AND released_at IS NOT NULL", ws, connectorID, RollbackPending).
			Find(&released).Error; err != nil {
			return err
		}
		for _, r := range released {
			if err := containRollbackTx(tx, ws, r, events, s.now().UTC()); err != nil {
				return err
			}
		}
		return nil
	})
}

// prove records the refusal that proves an undecided containment works:
// verified_at, effective=true and the proving event, removing the
// unverifiable note (for a level a refusal can prove, the only final one is
// scope_activity_not_observable, AS-405: late evidence of an earlier
// success, or data events now forwarded, can still make a qualifying refusal
// and it proves the stop). Fenced on effective IS NULL: a containment
// already found not effective, or already verified, is left alone.
func (s *agentContainVerifySink) prove(tx *gorm.DB, ws uuid.UUID, r AgentContainment, p *agentcontain.ProofEvent) error {
	if p == nil || r.Effective != nil || r.VerifiedAt != nil {
		return nil
	}
	now := s.now().UTC()
	raw, err := json.Marshal(map[string]any{"evidence": "refusal", "proof": p})
	if err != nil {
		return err
	}
	ids := p.EvidenceIDs
	if len(ids) == 0 {
		ids = []string{p.EventID}
	}
	basis := p.Basis
	if basis == "" {
		basis = agentcontain.BasisNamedPolicy
	}
	// skew: how late the proving event reached AuthSec (P4).
	skew := now.Sub(p.EventTime).Milliseconds()
	if skew < 0 {
		skew = 0
	}
	res := tx.Model(&AgentContainment{}).Where("workspace_id = ? AND id = ? AND effective IS NULL AND verified_at IS NULL", ws, r.ID).
		Updates(map[string]any{"verified_at": now, "effective": true, "updated_at": now, "proven_by_event_id": p.EventID, "skew_ms": skew,
			"proof_basis": basis, "proof_evidence_ids": pq.StringArray(ids),
			"verification": gorm.Expr("(verification - 'unverifiable') || ?::jsonb", string(raw))})
	if res.Error != nil || res.RowsAffected == 0 {
		return res.Error
	}
	if err := refreshContainProofTx(tx, ws, r.ID, now); err != nil {
		return err
	}
	return appendGovEvent(tx, ws, GovEventContainmentVerified, models.GovActorSystem, AgentContainVerifySinkName, govEventRefs{},
		map[string]any{"containment_id": r.ID, "level": r.Level, "identity_arn": r.IdentityARN, "evidence": "refusal", "proof": p,
			"basis": basis, "evidence_ids": ids,
			"note": "AWS refused a call in the stop's scope after the cutoff (the applied time plus the measured skew), for an action not already failing before; a later successful call can still mark it not effective."})
}
