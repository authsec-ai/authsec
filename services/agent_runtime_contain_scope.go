package services

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentcontain"
	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/models"
)

// Scoped proof of a stop (SPEC-authsec-iga-backend §7.1, SecOps C7;
// internal/agentcontain/scope.go says what proves each operation). This file
// is the database side, every statement on a transaction the caller opened
// under row-level security for the stop's workspace:
//
//   - the measured skew that sets a stop's cutoff when it is contained
//     (containScopeAtContainTx, DECISION C7-1);
//   - the prior-outcome lookup over the evidence store
//     (agent_evidence_event, migration 270's typed columns): whether the
//     identity or session last performed an action successfully before the
//     stop (containPriorLookup, DECISION C7-4);
//   - the key stop's read-back proof (containKeyReadbackTx);
//   - the identity stop's rollback verification: after release, a permitted
//     call that succeeds (containRollbackTx), inconclusive after a day.
//
// The verify sink (agent_runtime_contain_verify.go) and the agent_contain
// job (agent_runtime_contain_job.go) call these.

// Lookback bounds of the prior-outcome lookup: the evidence store's default
// retention. A session's own attempts are bounded by its issue time.
const containPriorLookback = 30 * 24 * time.Hour

// containSkewSample bounds the evidence rows the measured skew reads.
const containSkewSample = 2000

// containMeasuredSkewTx is the p95 of the connector's evidence skew
// (received_at - event_time, ms) over the day before at; 0 when there is no
// evidence (or the evidence store is not there).
func containMeasuredSkewTx(tx *gorm.DB, ws, connectorID uuid.UUID, at time.Time) (int64, error) {
	var out []struct{ P95 *float64 }
	if err := tx.Raw(`SELECT percentile_cont(0.95) WITHIN GROUP (ORDER BY skew_ms) AS p95 FROM (
		SELECT skew_ms FROM agent_evidence_event
		 WHERE workspace_id = ? AND connector_id = ? AND provider = 'aws' AND event_time > ? AND event_time <= ?
		 ORDER BY event_time DESC LIMIT ?) s`, ws, connectorID, at.Add(-24*time.Hour), at, containSkewSample).Scan(&out).Error; err != nil {
		return 0, err
	}
	if len(out) == 0 || out[0].P95 == nil || *out[0].P95 < 0 {
		return 0, nil
	}
	return int64(*out[0].P95), nil
}

// containScopeAtContainTx is what a stop records when it is contained at
// `at`: the cutoff (at plus the measured skew, at least the grace), the skew
// it took, the key read-back window's start and the inconclusive deadline.
func containScopeAtContainTx(tx *gorm.DB, ws uuid.UUID, row *AgentContainment, at time.Time) (map[string]any, error) {
	skew := int64(0)
	if ok, _ := AgentEvidenceStatus(tx); ok {
		var err error
		if skew, err = containMeasuredSkewTx(tx, ws, row.ConnectorID, at); err != nil {
			return nil, err
		}
	}
	cut := at.Add(agentcontain.ProofAllowance(skew)).UTC()
	c := agentcontain.Contained{Level: row.Level, ContainedAt: at, TokenExpiry: row.TokenExpiryAt, CutoffAt: cut}
	end := c.WindowEnd().UTC()
	return map[string]any{"proof_cutoff_at": cut, "proof_skew_ms": skew, "proof_window_from": cut, "proof_window_ends_at": end}, nil
}

// containPriorLookup answers agentcontain.PriorQuery from the evidence
// store: the latest attempt of the action by the subject (the identity, or
// one session: its temporary key, else issuer, name and issue time) before
// the stop. The stored record is redacted (§5.1), so the query values pass
// through the same redaction. Without the evidence store nothing is known
// (ok=false): the refusal does not count (fail closed).
func containPriorLookup(tx *gorm.DB, ws uuid.UUID) agentcontain.PriorLookup {
	ready, _ := AgentEvidenceStatus(tx)
	return func(q agentcontain.PriorQuery) (agentcontain.Prior, bool, error) {
		if !ready {
			return agentcontain.Prior{}, false, nil
		}
		from := q.Before.Add(-containPriorLookback)
		s := q.Subject
		db := tx.Table("agent_evidence_event").Select("event_id, event_time, outcome").
			Where("workspace_id = ? AND provider = ? AND event_source = ? AND event_name = ? AND event_time < ? AND event_time >= ?",
				ws, agentruntime.ProviderAWS, agentruntime.RedactMarkers(q.EventSource), agentruntime.RedactMarkers(q.EventName), q.Before, from).
			Where("principal = ?", agentruntime.RedactPrincipalARN(s.IdentityARN))
		switch {
		case s.AccessKeyID != "":
			db = db.Where("access_key_id = ?", agentruntime.RedactMarkers(s.AccessKeyID))
		case s.SessionCreatedAt != nil:
			db = db.Where("session_issuer = ? AND session_name = ? AND body->>'session_created_at' = ?",
				agentruntime.RedactMarkers(s.SessionIssuer), agentruntime.RedactFree(s.SessionName), s.SessionCreatedAt.UTC().Format(time.RFC3339))
		}
		var rows []struct {
			EventID   string
			EventTime time.Time
			Outcome   string
		}
		if err := db.Order("event_time DESC, id DESC").Limit(1).Find(&rows).Error; err != nil {
			return agentcontain.Prior{}, false, err
		}
		if len(rows) == 0 {
			return agentcontain.Prior{}, false, nil
		}
		return agentcontain.Prior{EventID: rows[0].EventID, At: rows[0].EventTime.UTC(), Outcome: rows[0].Outcome}, true, nil
	}
}

// containScopeObservabilityTx judges whether a refusal can ever prove the
// stop (AS-405, agentcontain.JudgeScopeObservability): whether the stopped
// scope last performed any action successfully before T, from the evidence
// store, over the prior lookup's window. A call an explicit deny cannot
// block (invoked by a service, sts:GetCallerIdentity) or that is not an API
// call never counts. ok=false when the evidence store is not there (nothing
// can be judged).
func containScopeObservabilityTx(tx *gorm.DB, ws uuid.UUID, row AgentContainment, c agentcontain.Contained, now time.Time) (agentcontain.ScopeObservability, bool, error) {
	if ready, _ := AgentEvidenceStatus(tx); !ready {
		return agentcontain.ScopeObservability{}, false, nil
	}
	before := c.IssuedBeforeT()
	from := before.Add(-containPriorLookback)
	principal := agentruntime.RedactPrincipalARN(row.IdentityARN)
	const scoped = `workspace_id = ? AND provider = ? AND principal = ? AND event_time < ? AND event_time >= ?
		AND COALESCE(body->>'invoked_by', '') = '' AND COALESCE(body->>'event_type', '') IN ('', 'AwsApiCall')
		AND NOT (event_source = 'sts.amazonaws.com' AND event_name = 'GetCallerIdentity')`
	var succeeded []struct {
		EventSource string
		EventName   string
	}
	if err := tx.Table("agent_evidence_event").Distinct("event_source", "event_name").
		Where(scoped+" AND outcome = 'success'", ws, agentruntime.ProviderAWS, principal, before, from).
		Limit(50).Find(&succeeded).Error; err != nil {
		return agentcontain.ScopeObservability{}, false, err
	}
	// C7-4: the action counts only when its LATEST attempt before T
	// succeeded (the proof's own lookup, for the identity).
	lookup := containPriorLookup(tx, ws)
	observable := 0
	for _, a := range succeeded {
		p, ok, err := lookup(agentcontain.PriorQuery{Subject: agentcontain.ProofSubject{IdentityARN: row.IdentityARN},
			EventSource: a.EventSource, EventName: a.EventName, Before: before})
		if err != nil {
			return agentcontain.ScopeObservability{}, false, err
		}
		if ok && p.Outcome == "success" {
			observable++
			break
		}
	}
	var actions []agentcontain.ScopeAction
	if observable == 0 {
		var last []struct {
			EventSource string
			EventName   string
			Outcome     string
			EventTime   time.Time
			Category    string
		}
		if err := tx.Raw(`SELECT DISTINCT ON (event_source, event_name) event_source, event_name, outcome, event_time, category FROM (
			SELECT event_source, event_name, outcome, event_time, id, COALESCE(body->>'event_category', '') AS category
			  FROM agent_evidence_event WHERE `+scoped+` ORDER BY event_time DESC, id DESC LIMIT 2000) s
			ORDER BY event_source, event_name, event_time DESC, id DESC`,
			ws, agentruntime.ProviderAWS, principal, before, from).Scan(&last).Error; err != nil {
			return agentcontain.ScopeObservability{}, false, err
		}
		for _, x := range last {
			at := x.EventTime.UTC()
			actions = append(actions, agentcontain.ScopeAction{EventSource: x.EventSource, EventName: x.EventName, Category: x.Category,
				LastOutcome: x.Outcome, LastAt: &at, Why: agentcontain.ActionLastNotSuccess})
		}
		// Refusals after the stop set aside because the action was never
		// seen succeeding before it.
		var v struct {
			SetAside []agentcontain.Rejected `json:"set_aside"`
		}
		_ = json.Unmarshal(row.Verification, &v)
		var ids []string
		for _, r := range v.SetAside {
			if r.Why == agentcontain.RejectNoPrior {
				ids = append(ids, r.EventID)
			}
		}
		if len(ids) > 0 {
			var refused []struct {
				EventSource string
				EventName   string
				Outcome     string
				EventTime   time.Time
				Category    string
			}
			if err := tx.Table("agent_evidence_event").
				Select("event_source, event_name, outcome, event_time, COALESCE(body->>'event_category', '') AS category").
				Where("workspace_id = ? AND provider = ? AND event_id IN ?", ws, agentruntime.ProviderAWS, ids).
				Order("event_time, id").Limit(agentcontain.MaxScopeActions).Find(&refused).Error; err != nil {
				return agentcontain.ScopeObservability{}, false, err
			}
			for _, x := range refused {
				at := x.EventTime.UTC()
				actions = append(actions, agentcontain.ScopeAction{EventSource: x.EventSource, EventName: x.EventName, Category: x.Category,
					LastOutcome: x.Outcome, LastAt: &at, Why: agentcontain.ActionRefusedNeverSucceeded})
			}
		}
	}
	return agentcontain.JudgeScopeObservability(observable, actions, before, from, now), true, nil
}

// containProofFor is the proof of one stop by a batch of events: a refusal
// in the stop's scope, after the cutoff, of an action the principal last did
// successfully, naming the stop's own policy (agentcontain.ScopedProof);
// nothing at the key level (its proof is the read-back).
func containProofFor(tx *gorm.DB, ws uuid.UUID, c agentcontain.Contained, events []agentruntime.Event) (*agentcontain.ProofEvent, []agentcontain.Rejected) {
	if !agentcontain.RefusalProvable(c.Level) {
		return nil, nil
	}
	p, rej, _ := agentcontain.ScopedProof(c, events, containPriorLookup(tx, ws))
	return p, rej
}

// containNotNamed is one entry of verification.refused_policy_not_named.
type containNotNamed struct {
	EventID string    `json:"event_id"`
	Class   string    `json:"class"`
	At      time.Time `json:"recorded_at"`
}

// recordPolicyNotNamedTx records the refusals in the stop's scope, of an
// action that succeeded before, whose message does not name the stop's
// policy (an unnamed explicit deny, or no reason; C7-3 reverted): they are
// evidence the stop is attached to ("refused, policy not named"), never
// proof. The stop becomes inconclusive (unverifiable, not final: a later
// refusal naming the policy still proves it) and cites the events.
func recordPolicyNotNamedTx(tx *gorm.DB, ws uuid.UUID, r AgentContainment, rej []agentcontain.Rejected, now time.Time) error {
	var add []containNotNamed
	for _, x := range rej {
		if strings.HasPrefix(x.Why, agentcontain.RejectPolicyNotNamed) {
			add = append(add, containNotNamed{EventID: x.EventID, Class: strings.TrimPrefix(strings.TrimPrefix(x.Why, agentcontain.RejectPolicyNotNamed), ":"), At: now})
		}
	}
	if len(add) == 0 || r.Effective != nil || r.VerifiedAt != nil {
		return nil
	}
	var v struct {
		NotNamed []containNotNamed `json:"refused_policy_not_named"`
	}
	_ = json.Unmarshal(r.Verification, &v)
	seen := map[string]bool{}
	for _, x := range v.NotNamed {
		seen[x.EventID] = true
	}
	ids := append([]string{}, r.ProofEvidenceIDs...)
	have := map[string]bool{}
	for _, id := range ids {
		have[id] = true
	}
	var fresh []containNotNamed
	for _, x := range add {
		if seen[x.EventID] {
			continue
		}
		seen[x.EventID] = true
		fresh = append(fresh, x)
		v.NotNamed = append(v.NotNamed, x)
		if !have[x.EventID] && len(ids) < maxSetAside {
			ids = append(ids, x.EventID)
			have[x.EventID] = true
		}
	}
	if len(fresh) == 0 {
		return nil
	}
	if len(v.NotNamed) > maxSetAside {
		v.NotNamed = v.NotNamed[len(v.NotNamed)-maxSetAside:]
	}
	why := "AWS refused a call in the stop's scope, after the cutoff, of an action that succeeded before, but the error message does not name the stop's policy (refused, policy not named): it cannot be tied to this stop, so the stop is inconclusive. A later refusal naming the policy still proves it."
	raw, err := json.Marshal(map[string]any{"refused_policy_not_named": v.NotNamed,
		"unverifiable": map[string]any{"reason": why, "at": now, "final": false}})
	if err != nil {
		return err
	}
	res := tx.Model(&AgentContainment{}).Where("workspace_id = ? AND id = ? AND effective IS NULL AND verified_at IS NULL", ws, r.ID).
		Updates(map[string]any{"verification": gorm.Expr("verification || ?::jsonb", string(raw)), "proof_evidence_ids": pq.StringArray(ids),
			"updated_at": now})
	if res.Error != nil || res.RowsAffected == 0 {
		return res.Error
	}
	evIDs := make([]string, 0, len(fresh))
	for _, x := range fresh {
		evIDs = append(evIDs, x.EventID)
	}
	if err := appendGovEvent(tx, ws, GovEventContainmentUnverifiable, models.GovActorSystem, AgentContainVerifySinkName, govEventRefs{},
		map[string]any{"containment_id": r.ID, "reason": why, "final": false, "refused_policy_not_named": evIDs}); err != nil {
		return err
	}
	return refreshContainProofTx(tx, ws, r.ID, now)
}

// maxSetAside bounds the refusals kept on a stop as "seen, did not prove it".
const maxSetAside = 20

// recordSetAsideTx keeps the latest refusals in the stop's identity that did
// not prove it, with why (verification.set_aside): the product says why a
// refusal it saw is not proof.
func recordSetAsideTx(tx *gorm.DB, ws uuid.UUID, r AgentContainment, rej []agentcontain.Rejected, now time.Time) error {
	if len(rej) == 0 {
		return nil
	}
	var v struct {
		SetAside []agentcontain.Rejected `json:"set_aside"`
	}
	_ = json.Unmarshal(r.Verification, &v)
	seen := map[string]bool{}
	for _, x := range v.SetAside {
		seen[x.EventID+"|"+x.Why] = true
	}
	changed := false
	for _, x := range rej {
		if !seen[x.EventID+"|"+x.Why] {
			v.SetAside = append(v.SetAside, x)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	if len(v.SetAside) > maxSetAside {
		v.SetAside = v.SetAside[len(v.SetAside)-maxSetAside:]
	}
	raw, err := json.Marshal(map[string]any{"set_aside": v.SetAside})
	if err != nil {
		return err
	}
	return tx.Model(&AgentContainment{}).Where("workspace_id = ? AND id = ?", ws, r.ID).
		Updates(map[string]any{"verification": gorm.Expr("verification || ?::jsonb", string(raw)), "updated_at": now}).Error
}

/* ------------------------------- key read-back ----------------------------- */

// containKeyHeld is verification.key_held: the latest read-back of a key
// stop that found the key Inactive (cleared when one finds it Active).
type containKeyHeld struct {
	At time.Time `json:"at"`
}

// containKeyReadbackTx decides a key stop after a read-back at `now` that
// found the key Inactive (§7.1 key row). The window is (proof_window_from,
// R], R the latest holding read-back CloudTrail has been received up to:
// this one, else the previous one. Proven when no call signed by the key
// succeeded in the window; the proof cites the read-back, the coverage and
// any refused call by the key it saw. Records this read-back as held.
func containKeyReadbackTx(tx *gorm.DB, ws uuid.UUID, row *AgentContainment, now time.Time) error {
	var v struct {
		KeyHeld *containKeyHeld `json:"key_held"`
	}
	_ = json.Unmarshal(row.Verification, &v)
	raw, _ := json.Marshal(map[string]any{"key_held": containKeyHeld{At: now}})
	if err := tx.Model(&AgentContainment{}).Where("workspace_id = ? AND id = ?", ws, row.ID).
		Updates(map[string]any{"verification": gorm.Expr("verification || ?::jsonb", string(raw)), "updated_at": now}).Error; err != nil {
		return err
	}
	if row.Level != agentcontain.LevelKey || row.VerifiedAt != nil || row.Effective != nil || row.Target == "" || row.ContainedAt == nil {
		return nil
	}
	c := containedOf(*row)
	from := c.CutOff()
	if row.ProofWindowFrom != nil && row.ProofWindowFrom.After(from) {
		from = *row.ProofWindowFrom
	}
	candidates := []time.Time{now}
	if v.KeyHeld != nil && v.KeyHeld.At.Before(now) {
		candidates = append(candidates, v.KeyHeld.At)
	}
	for _, at := range candidates {
		covered, src, err := containEvidenceCovers(tx, ws, row.ConnectorID, at)
		if err != nil {
			return err
		}
		successes, seen, err := containKeyCallsTx(tx, ws, row, from, at)
		if err != nil {
			return err
		}
		proven, _ := agentcontain.KeyReadbackProof(agentcontain.KeyReadback{At: at, Holds: true, From: from, Covered: covered,
			Successes: successes, Seen: seen})
		if !proven {
			continue
		}
		rb := "readback:" + at.UTC().Format(time.RFC3339)
		ids := append([]string{rb, "coverage:" + src + "@" + at.UTC().Format(time.RFC3339)}, seen...)
		if len(ids) > maxSetAside {
			ids = ids[:maxSetAside]
		}
		proof := map[string]any{"evidence": "readback", "basis": agentcontain.BasisReadback, "access_key_id": row.Target,
			"window_from": from, "readback_at": at, "coverage": src, "evidence_ids": ids,
			"note": "ListAccessKeys read the key Inactive and no call signed by it succeeded after the cutoff up to this read-back (CloudTrail received up to it). AWS may not log a call refused for an invalid key, so no refusal is required."}
		praw, _ := json.Marshal(map[string]any{"evidence": "readback", "proof": proof})
		res := tx.Model(&AgentContainment{}).Where("workspace_id = ? AND id = ? AND effective IS NULL AND verified_at IS NULL", ws, row.ID).
			Updates(map[string]any{"verified_at": now, "effective": true, "updated_at": now, "proven_by_event_id": rb, "skew_ms": int64(0),
				"proof_basis": agentcontain.BasisReadback, "proof_evidence_ids": pq.StringArray(ids),
				"verification": gorm.Expr("(verification - 'unverifiable') || ?::jsonb", string(praw))})
		if res.Error != nil || res.RowsAffected == 0 {
			return res.Error
		}
		if err := refreshContainProofTx(tx, ws, row.ID, now); err != nil {
			return err
		}
		return appendGovEvent(tx, ws, GovEventContainmentVerified, models.GovActorSystem, "policy-worker", govEventRefs{},
			map[string]any{"containment_id": row.ID, "level": row.Level, "identity_arn": row.IdentityARN, "evidence": "readback", "proof": proof})
	}
	return nil
}

// containKeyCallsTx counts the successful calls signed by the stop's key in
// (from, to] and lists the refused ones (evidence ids, at most 10), from the
// evidence store.
func containKeyCallsTx(tx *gorm.DB, ws uuid.UUID, row *AgentContainment, from, to time.Time) (int, []string, error) {
	if ok, _ := AgentEvidenceStatus(tx); !ok {
		// Nothing can say no call succeeded: never proven.
		return 1, nil, nil
	}
	var rows []struct {
		EventID string
		Outcome string
	}
	if err := tx.Table("agent_evidence_event").Select("event_id, outcome").
		Where("workspace_id = ? AND provider = ? AND access_key_id = ? AND event_time > ? AND event_time <= ?",
			ws, agentruntime.ProviderAWS, agentruntime.RedactMarkers(row.Target), from, to).
		Order("event_time, id").Limit(500).Find(&rows).Error; err != nil {
		return 0, nil, err
	}
	n := 0
	var seen []string
	for _, r := range rows {
		if r.Outcome == "success" {
			n++
		} else if len(seen) < 10 {
			seen = append(seen, r.EventID)
		}
	}
	return n, seen, nil
}

// containKeyReadbackFailedTx records a key stop's read-back that did not find
// the key Inactive (undone outside AuthSec, or the read failed): the stop is
// inconclusive until a later window proves it, which starts after the
// re-application plus the measured skew (proof_window_from), and the
// previous holding read-back no longer counts.
func containKeyReadbackFailedTx(tx *gorm.DB, ws uuid.UUID, row *AgentContainment, now time.Time, detail string) error {
	if row.Level != agentcontain.LevelKey {
		return nil
	}
	skew := int64(0)
	if row.ProofSkewMs != nil {
		skew = *row.ProofSkewMs
	}
	from := now.Add(agentcontain.ProofAllowance(skew)).UTC()
	raw, _ := json.Marshal(map[string]any{"key_held": nil, "key_readback_failed": map[string]any{"at": now, "detail": detail}})
	set := map[string]any{"verification": gorm.Expr("verification || ?::jsonb", string(raw)), "proof_window_from": from, "updated_at": now}
	if err := tx.Model(&AgentContainment{}).Where("workspace_id = ? AND id = ?", ws, row.ID).Updates(set).Error; err != nil {
		return err
	}
	if row.VerifiedAt != nil || row.Effective != nil {
		return nil
	}
	why := "The read-back did not find access key " + row.Target + " Inactive (" + detail + "): the stop is inconclusive. A later read-back window with no successful call signed by the key still proves it."
	uraw, _ := json.Marshal(map[string]any{"unverifiable": map[string]any{"reason": why, "at": now, "final": false}})
	res := tx.Model(&AgentContainment{}).Where("workspace_id = ? AND id = ? AND effective IS NULL AND verified_at IS NULL", ws, row.ID).
		Updates(map[string]any{"verification": gorm.Expr("verification || ?::jsonb", string(uraw)), "updated_at": now})
	if res.Error != nil || res.RowsAffected == 0 {
		return res.Error
	}
	if err := appendGovEvent(tx, ws, GovEventContainmentUnverifiable, models.GovActorSystem, "policy-worker", govEventRefs{},
		map[string]any{"containment_id": row.ID, "reason": why, "final": false}); err != nil {
		return err
	}
	return refreshContainProofTx(tx, ws, row.ID, now)
}

/* --------------------------------- rollback -------------------------------- */

// Rollback states (agent_containment.rollback_state).
const (
	RollbackPending      = "pending"
	RollbackVerified     = "verified"
	RollbackInconclusive = "inconclusive"
	RollbackFailed       = "failed"
)

// RollbackWindow is how long after release a permitted call is awaited.
const RollbackWindow = agentcontain.VerifyGiveUp

// rollbackVerifiedLevel reports a level whose release is verified by a
// permitted call (§7.1 identity row).
func rollbackVerifiedLevel(level string) bool { return level == agentcontain.LevelIdentity }

// containRollbackTx judges a released identity stop's rollback by a batch of
// events: a successful call by the identity after released_at plus the
// allowance verifies it (a permitted call succeeds); a refusal naming the
// stop's deny-all policy after it means the policy still applies (failed).
// The session revocation an identity stop keeps on a role after release is
// expected to refuse old sessions and decides nothing.
func containRollbackTx(tx *gorm.DB, ws uuid.UUID, r AgentContainment, events []agentruntime.Event, now time.Time) error {
	if r.RollbackState != RollbackPending || r.ReleasedAt == nil {
		return nil
	}
	c := containedOf(r)
	cut := containRollbackCutoff(r)
	deny := agentcontain.ContainPolicyName(r.UniqueID, r.ID)
	var ok, bad *agentruntime.Event
	for i := range events {
		e := events[i]
		if !e.IsAPICall() || !e.EventTime.After(cut) || agentcontain.DenyImmune(e) || !c.MatchesIdentity(e) {
			continue
		}
		switch {
		case e.ErrorCode == "" && !e.AuthorizationDenied:
			if ok == nil || e.EventTime.Before(ok.EventTime) {
				ok = &events[i]
			}
		case e.AuthorizationDenied:
			if cls, _ := agentcontain.ClassifyRefusal(e.ErrorMessage, []string{deny}); cls == agentcontain.RefusalNamedOurs {
				if bad == nil || e.EventTime.Before(bad.EventTime) {
					bad = &events[i]
				}
			}
		}
	}
	state, name := "", ""
	var hit *agentruntime.Event
	switch {
	case ok != nil:
		state, name, hit = RollbackVerified, GovEventContainmentRollbackVerified, ok
	case bad != nil:
		state, name, hit = RollbackFailed, GovEventContainmentRollbackFailed, bad
	default:
		return nil
	}
	res := tx.Model(&AgentContainment{}).Where("workspace_id = ? AND id = ? AND rollback_state = ?", ws, r.ID, RollbackPending).
		Updates(map[string]any{"rollback_state": state, "rollback_evidence_ids": pq.StringArray{hit.EventID}, "rollback_decided_at": now,
			"updated_at": now})
	if res.Error != nil || res.RowsAffected == 0 {
		return res.Error
	}
	note := "A call by the identity succeeded after the stop's policy was removed: the rollback is verified."
	if state == RollbackFailed {
		note = "A call by the identity was refused after release naming the stop's deny policy: the policy still applies."
	}
	return appendGovEvent(tx, ws, name, models.GovActorSystem, AgentContainVerifySinkName, govEventRefs{}, map[string]any{
		"containment_id": r.ID, "level": r.Level, "identity_arn": r.IdentityARN, "event_id": hit.EventID, "event_time": hit.EventTime,
		"event_source": hit.EventSource, "event_name": hit.EventName, "released_by": r.ReleasedBy, "release_reason": r.ReleaseReason, "note": note})
}

// containRollbackScope is verification.rollback_scope: the rollback's
// cutoff, fixed at release (F2).
type containRollbackScope struct {
	CutoffAt time.Time `json:"cutoff_at"`
	SkewMs   int64     `json:"skew_ms"`
}

// containRollbackScopeTx (DECISION F2-5) is what a released identity stop records for its
// rollback verification (F2, §7.1 "Rules for every stop" applied to the
// rollback): the cutoff = the release time (after the last restore) plus
// the connector's evidence skew measured at release (DECISION C7-1's rule),
// as a jsonb patch of verification.
func containRollbackScopeTx(tx *gorm.DB, ws uuid.UUID, row *AgentContainment, releasedAt time.Time) (string, error) {
	skew := int64(0)
	if ok, _ := AgentEvidenceStatus(tx); ok {
		var err error
		if skew, err = containMeasuredSkewTx(tx, ws, row.ConnectorID, releasedAt); err != nil {
			return "", err
		}
	}
	raw, err := json.Marshal(map[string]any{"rollback_scope": containRollbackScope{
		CutoffAt: releasedAt.Add(agentcontain.ProofAllowance(skew)).UTC(), SkewMs: skew}})
	return string(raw), err
}

// containRollbackCutoff is the time after which a call counts for or
// against a released stop's rollback: the cutoff recorded at release, else
// (a release before F2) released_at plus the stop's own allowance.
func containRollbackCutoff(r AgentContainment) time.Time {
	var v struct {
		Scope *containRollbackScope `json:"rollback_scope"`
	}
	if json.Unmarshal(r.Verification, &v) == nil && v.Scope != nil && !v.Scope.CutoffAt.IsZero() {
		return v.Scope.CutoffAt
	}
	skew := int64(0)
	if r.ProofSkewMs != nil {
		skew = *r.ProofSkewMs
	}
	return r.ReleasedAt.Add(agentcontain.ProofAllowance(skew))
}

// containRollbackWindowTx declares a pending rollback inconclusive once its
// window has passed without a call by the identity; next is when to look
// again (nil when decided).
func containRollbackWindowTx(tx *gorm.DB, ws uuid.UUID, r *AgentContainment, now time.Time) (*time.Time, error) {
	if r.RollbackState != RollbackPending || r.ReleasedAt == nil {
		return nil, nil
	}
	end := r.ReleasedAt.Add(RollbackWindow)
	if now.Before(end) {
		return &end, nil
	}
	res := tx.Model(&AgentContainment{}).Where("workspace_id = ? AND id = ? AND rollback_state = ?", ws, r.ID, RollbackPending).
		Updates(map[string]any{"rollback_state": RollbackInconclusive, "rollback_decided_at": now, "updated_at": now})
	if res.Error != nil || res.RowsAffected == 0 {
		return nil, res.Error
	}
	return nil, appendGovEvent(tx, ws, GovEventContainmentRollbackInconclusive, models.GovActorSystem, "policy-worker", govEventRefs{},
		map[string]any{"containment_id": r.ID, "level": r.Level, "identity_arn": r.IdentityARN, "window_ends_at": end,
			"note": "No call by the identity was seen within a day of release: nothing shows a permitted call succeeds again."})
}

// C7 events.
const (
	GovEventContainmentRollbackVerified     = "containment.rollback_verified"
	GovEventContainmentRollbackFailed       = "containment.rollback_failed"
	GovEventContainmentRollbackInconclusive = "containment.rollback_inconclusive"
)

func init() {
	GovEventVocabulary = append(GovEventVocabulary,
		GovEventKind{GovEventContainmentRollbackVerified, GovCatAgentContainment, GovObjContainment, "After an identity stop was released, a call by the identity succeeded: the rollback is verified (the event is cited)."},
		GovEventKind{GovEventContainmentRollbackFailed, GovCatAgentContainment, GovObjContainment, "After an identity stop was released, a call by the identity was refused naming the stop's deny policy: it still applies."},
		GovEventKind{GovEventContainmentRollbackInconclusive, GovCatAgentContainment, GovObjContainment, "No call by the identity was seen within a day of releasing its identity stop: the rollback is inconclusive."},
	)
}

/* ---------------------------------- views ---------------------------------- */

// Operations a stop's scope names (§7.1).
const (
	StopOpDeactivateKey  = "deactivate_access_key"
	StopOpRevokeSessions = "revoke_sessions_issued_before"
	StopOpDenyIdentity   = "deny_identity"
)

// Scope results (the §7.1 meaning of proof_state).
const (
	ScopeRequested    = "requested"
	ScopeApplied      = "applied"
	ScopeVerified     = "verified_for_scope"
	ScopeInconclusive = "inconclusive"
	ScopeFailed       = "failed"
	ScopeKept         = "kept"
)

// StopScopeView is the scope a stop names and where its proof stands.
type StopScopeView struct {
	Operation    string     `json:"operation"`
	IdentityARN  string     `json:"identity_arn"`
	AccessKeyID  string     `json:"access_key_id,omitempty"`
	IssuedBefore *time.Time `json:"issued_before,omitempty"`
	Covers       string     `json:"covers"`
	NotCovered   string     `json:"not_covered"`
	VerifiedWhen string     `json:"verified_when"`
	Result       string     `json:"result"`
	CutoffAt     *time.Time `json:"cutoff_at"`
	SkewMs       *int64     `json:"skew_ms"`
	WindowEndsAt *time.Time `json:"window_ends_at"`
	Basis        string     `json:"basis,omitempty"`
	EvidenceIDs  []string   `json:"evidence_ids"`
	Rollback     string     `json:"rollback,omitempty"`
	// ReasonCode: why an inconclusive result is not proven, when known
	// (scope_activity_not_observable: the row's proof_state is
	// cannot_verify; AS-405).
	ReasonCode string `json:"reason_code,omitempty"`
}

// stopScopeOf is the scope view of a key, sessions_before or identity stop
// (nil for the other levels).
func stopScopeOf(r AgentContainment) *StopScopeView {
	v := &StopScopeView{IdentityARN: r.IdentityARN, CutoffAt: r.ProofCutoffAt, SkewMs: r.ProofSkewMs, WindowEndsAt: r.ProofWindowEndsAt,
		Basis: r.ProofBasis, EvidenceIDs: append([]string{}, r.ProofEvidenceIDs...), Rollback: r.RollbackState}
	switch r.Level {
	case agentcontain.LevelKey:
		v.Operation, v.AccessKeyID = StopOpDeactivateKey, r.Target
		v.Covers = "Every call signed by access key " + r.Target + "."
		v.NotCovered = "Temporary credentials already issued from the key (GetSessionToken, GetFederationToken) stay valid until they expire: pair with a sessions_before stop."
		v.VerifiedWhen = "ListAccessKeys reads the key Inactive and no call signed by it succeeds after the cutoff until the next read-back (CloudTrail received up to it)."
	case agentcontain.LevelSessionsBefore:
		t := r.CreatedAt.UTC().Truncate(time.Second)
		v.Operation, v.IssuedBefore = StopOpRevokeSessions, &t
		v.Covers = "Every session of the identity issued before " + t.Format(time.RFC3339) + " (aws:TokenIssueTime)."
		v.NotCovered = "Sessions issued after it, and an IAM user's long-term access keys: pair with an identity or key stop if needed."
		v.VerifiedWhen = "A call of a session issued before that time is refused after the cutoff naming the stop's own policy, for an action that session performed successfully before the stop."
	case agentcontain.LevelIdentity:
		v.Operation = StopOpDenyIdentity
		v.Covers = "Every call by the identity (all sessions of the role) that a deny can block."
		v.NotCovered = "Calls an explicit deny cannot block (sts:GetCallerIdentity, calls an AWS service makes on the identity's behalf)."
		v.VerifiedWhen = "A call by the identity is refused after the cutoff, the error message names the stop's own policy, and the identity performed that action successfully before the stop. A refusal that does not name the policy is recorded and leaves the stop inconclusive."
	default:
		return nil
	}
	switch r.ProofState {
	case agentcontain.ProofRequested:
		v.Result = ScopeRequested
	case agentcontain.ProofApplied:
		v.Result = ScopeApplied
	case agentcontain.ProofProven:
		v.Result = ScopeVerified
	case agentcontain.ProofKept:
		v.Result = ScopeKept
	default:
		v.Result = ScopeInconclusive
		if r.Effective != nil && !*r.Effective {
			v.Result = ScopeFailed
		}
	}
	if v.Result == ScopeInconclusive || v.Result == ScopeApplied {
		if sv := stopVerificationOf(r); sv.Unverifiable != nil {
			v.ReasonCode = sv.Unverifiable.ReasonCode
		}
	}
	return v
}

/* ------------------------------ capabilities ------------------------------- */

// AgentContainScopedSchemaHead is the migration scoped proof needs.
const AgentContainScopedSchemaHead = "290"

// containScopedCapability is /capabilities' agent_containment.scoped_proof.
func containScopedCapability(ok bool, reason string) map[string]any {
	return map[string]any{"available": ok, "reason": nullable(reason),
		"operations": []string{agentcontain.LevelKey, agentcontain.LevelSessionsBefore, agentcontain.LevelIdentity},
		"results":    []string{ScopeApplied, ScopeVerified, ScopeInconclusive, ScopeFailed},
		"stops_from": []string{"alert", "case"}}
}
