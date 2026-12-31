package services

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentcontain"
	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/awsremediate"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// The proof of a remediation (W8, P4): each step needs BOTH
//
//   (a) the change event -- the provider's record of the write. For AWS, the
//       CloudTrail event (eventSource/eventName of the step) in the W1
//       evidence store (agent_evidence_event, read only), recorded after the
//       step: in write mode made by the remediation's own session (the
//       caller ARN names authsec-remediate-<16hex>), for a prepared change or
//       a pull request by anyone in the account after the remediation was
//       requested. For a step AuthSec makes on its own side, its own record
//       (the agent.retired event, the model_provider.rotate audit row).
//   (b) a read of the end state -- through the discovery role for AWS, the
//       database for AuthSec's side.
//
// PROVEN only with both for every step; otherwise the remediation stays
// applied (or pr_merged, or prepared) and the proof lists what is missing.
// A step AuthSec cannot see the end of (an old provider key revoked in the
// provider's console) is reported cannot_verify and does not block the rest.

// RemediationStepProof is one step's proof.
type RemediationStepProof struct {
	Seq     int            `json:"seq"`
	Op      string         `json:"op"`
	Event   map[string]any `json:"event"`
	Read    map[string]any `json:"read"`
	Proven  bool           `json:"proven"`
	Missing []string       `json:"missing"`
	// Settings is what the read said of the step's end state: holds, differs,
	// unreadable or not_applied ("" for a step AuthSec can't see the end of).
	Settings string `json:"settings,omitempty"`
	// Verification is a scoped check beyond the change event and the read
	// (§7.1: Cognito sign-up off is verified only by a refused SignUp).
	Verification map[string]any `json:"verification,omitempty"`
}

// RemediationProof is GET /remediations/:id/proof.
type RemediationProof struct {
	RemediationID uuid.UUID              `json:"remediation_id"`
	State         string                 `json:"state"`
	Proven        bool                   `json:"proven"`
	Steps         []RemediationStepProof `json:"steps"`
	Missing       []string               `json:"missing"`
	Unverifiable  []string               `json:"cannot_verify"`
	// Offered: steps held for an explicit action (a rotation's old-key
	// deactivation and deletion, SecOps F1); they do not block the proof.
	Offered []string `json:"offered"`
	// Settings is every step's together: whether the fix's end state is in
	// place now, whatever CloudTrail has recorded (AS-509).
	Settings  string    `json:"settings,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
	// undone is what this check disproved: a setting that differs now, or what
	// the fix stopped happening again. What it could not read or confirm is not
	// in it.
	undone []string
}

// F2 (review of PR #114 §2 "Stops and fixes"): what counts for a fix's
// proof, by event time (never received_at), so that an event delivered late
// but dated before the change never counts:
//
//   - the CHANGE EVENT is dated strictly after the remediation was requested
//     (created_at; there is no allowance before it: an earlier write of the
//     same name is not this fix), and it must name the step's target in its
//     typed request facts (role or user name, policy ARN, pool id, bucket,
//     secret): in prepared and pull-request mode, where anyone in the account
//     may make the change, at least one target fact must match and none may
//     differ; in write mode the remediation's own session already ties it,
//     and a fact that is present must still match (two steps with the same
//     event name). DECISION F2-3.
//   - a scoped VERIFICATION (§7.1 applied to fixes: Cognito sign-up off,
//     access key deactivation) counts only events dated after the step's
//     applied time (its applied_at or, for a change made by someone else,
//     the change event's time, whichever is later) plus the connector's
//     measured evidence skew (DECISION C7-1's allowance, at least the
//     propagation grace). remediationCutoffTx.

// Proof evaluates (and records) a remediation's proof. A remediation that is
// proven by it becomes proven; a proven one it disproves becomes proof_failed
// (AS-207), and proven again once a check proves it again.
func (s *RemediationService) Proof(ctx context.Context, ws, id uuid.UUID) (*RemediationProof, error) {
	return s.proof(ctx, ws, id, nil)
}

// Check is Proof when a person asked for it: their check is kept as their own.
func (s *RemediationService) Check(ctx context.Context, ws, id, actor uuid.UUID) (*RemediationProof, error) {
	return s.proof(ctx, ws, id, &actor)
}

func (s *RemediationService) proof(ctx context.Context, ws, id uuid.UUID, by *uuid.UUID) (*RemediationProof, error) {
	// TENANT-EXEMPT: not a statement here: the schema gate reads the Postgres catalog only.
	if err := RequireRemediation(s.db); err != nil {
		return nil, err
	}
	if err := s.SyncPR(ctx, ws, id); err != nil {
		// The pull request's state is read best-effort; the proof follows
		// the account whatever GitHub answers.
		_ = err
	}
	var r *remediationRow
	var steps []remediationStepRow
	if err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		var err error
		if r, err = readRemediation(tx, ws, id, false); err != nil {
			return err
		}
		steps, err = readRemediationSteps(tx, ws, id)
		return err
	}); err != nil {
		return nil, err
	}
	now := s.now().UTC()
	out := &RemediationProof{RemediationID: id, State: r.State, Steps: []RemediationStepProof{}, Missing: []string{}, Unverifiable: []string{},
		Offered: []string{}, CheckedAt: now}
	switch r.State {
	case RemediationApplied, RemediationProven, RemediationProofFailed, RemediationPRMerged, RemediationPrepared, RemediationFailed:
	default:
		out.Missing = append(out.Missing, "not applied: the remediation is "+r.State)
		return out, nil
	}
	var reader awsremediate.Reader
	needRead := false
	for _, st := range steps {
		needRead = needRead || awsremediate.IsAWSOp(st.Op)
	}
	if needRead && r.ConnectorID != nil {
		if acc := remediationAccess(); acc != nil {
			reader, _ = acc.Reader(ctx, ws, *r.ConnectorID)
		}
	}
	// TENANT-EXEMPT: not a statement here: the schema gate reads the Postgres catalog only.
	evidenceOK, _ := AgentEvidenceStatus(s.db)
	account := ""
	if r.ConnectorID != nil {
		_ = tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
			var ids []string
			if err := tx.Raw(`SELECT scope_id FROM cloud_connector WHERE workspace_id = ? AND id = ?`, ws, *r.ConnectorID).Scan(&ids).Error; err != nil {
				return err
			}
			if len(ids) > 0 {
				account = ids[0]
			}
			return nil
		})
	}
	proven := true
	counted := 0
	for _, row := range steps {
		if row.State == "skipped" {
			continue
		}
		sp := RemediationStepProof{Seq: row.Seq, Op: row.Op, Event: map[string]any{"found": false}, Read: map[string]any{"ok": false}, Missing: []string{}}
		st := row.step()
		// F2: change events strictly after the remediation was requested.
		since := r.CreatedAt
		if (row.State == RemStepHeld || row.State == "waiting") && remHeldByKind(r.Kind, row.Op) {
			// DECISION F1-6: a rotation's old-key step waits for an explicit
			// action; it does not block the rotation's proof (the new key was
			// created and handed over); it is listed as offered.
			out.Offered = append(out.Offered, fmt.Sprintf("step %d %s: held for an explicit action (GET /remediations/%s/old-key)", row.Seq, row.Op, r.ID))
			continue
		}
		if r.Mode == RemediationModeWrite && row.State != "applied" && awsremediate.IsAWSOp(row.Op) {
			why := "not applied yet (" + row.State + ")"
			sp.Settings = CheckNotApplied
			sp.Missing = append(sp.Missing, why)
			out.Missing = append(out.Missing, fmt.Sprintf("step %d %s: %s", row.Seq, row.Op, why))
			out.Steps = append(out.Steps, sp)
			proven = false
			counted++
			continue
		}
		switch {
		case awsremediate.IsAWSOp(row.Op):
			// (a) the change event.
			if !evidenceOK {
				sp.Missing = append(sp.Missing, "change event: the evidence store is not available")
			} else {
				ev, err := s.findChangeEvent(ctx, ws, r, st, since, account)
				switch {
				case err != nil:
					sp.Missing = append(sp.Missing, "change event: the evidence store could not be read")
				case ev == nil:
					sp.Missing = append(sp.Missing, "change event: no "+row.EventName+" record received yet")
				default:
					sp.Event = ev
				}
			}
			// (b) the end state.
			sp.Settings = CheckUnreadable
			if reader == nil {
				sp.Missing = append(sp.Missing, "end state: the discovery role could not be used")
			} else {
				ok, obs, err := awsremediate.Readback(ctx, reader, &st)
				switch {
				case err != nil:
					sp.Missing = append(sp.Missing, "end state: the read failed")
				case !ok:
					sp.Settings = CheckDiffers
					sp.Read = map[string]any{"ok": false, "observed": obs}
					sp.Missing = append(sp.Missing, "end state: the read does not show the change")
				default:
					sp.Settings = CheckHolds
					sp.Read = map[string]any{"ok": true, "observed": obs}
				}
			}
			if (row.Op == awsremediate.OpCognitoAdminOnlySignUp || row.Op == awsremediate.OpDeactivateAccessKey) && len(sp.Missing) == 0 {
				var v map[string]any
				var err error
				applied := remStepAppliedAt(row, sp.Event)
				if row.Op == awsremediate.OpCognitoAdminOnlySignUp {
					v, err = s.verifySignUpOff(ctx, ws, r, st, applied, account, now)
				} else {
					v, err = s.verifyKeyDeactivated(ctx, ws, r, st, applied, now)
				}
				switch {
				case err != nil:
					sp.Missing = append(sp.Missing, "verification: the evidence store could not be read")
				case v["state"] == "failed":
					sp.Verification = v
					sp.Missing = append(sp.Missing, "verification: "+fmt.Sprint(v["reason"]))
					out.undone = append(out.undone, fmt.Sprintf("step %d %s: verification: %v", row.Seq, row.Op, v["reason"]))
				default:
					sp.Verification = v
				}
			}
		case row.Op == RemOpProviderKeyRevokeOld:
			out.Unverifiable = append(out.Unverifiable, fmt.Sprintf("step %d: AuthSec cannot read the provider console; the old key's revocation is the provider admin's to confirm", row.Seq))
			sp.Event, sp.Read = map[string]any{"cannot_verify": true}, map[string]any{"cannot_verify": true}
			out.Steps = append(out.Steps, sp)
			continue
		default:
			if err := s.authSecProof(ctx, ws, r, row, st, since, &sp); err != nil {
				return nil, err
			}
			sp.Settings = CheckDiffers
			if sp.Read["ok"] == true {
				sp.Settings = CheckHolds
			}
		}
		sp.Proven = len(sp.Missing) == 0
		if sp.Proven && sp.Verification != nil && sp.Verification["state"] != "verified" {
			// Applied and read back, not verified for its scope: inconclusive.
			sp.Proven = false
			proven = false
			out.Unverifiable = append(out.Unverifiable, fmt.Sprintf("step %d %s: inconclusive: %v", row.Seq, row.Op, sp.Verification["reason"]))
		}
		if !sp.Proven {
			proven = false
			for _, m := range sp.Missing {
				out.Missing = append(out.Missing, fmt.Sprintf("step %d %s: %s", row.Seq, row.Op, m))
			}
		}
		if sp.Settings == CheckDiffers && !remOneTimeOps[row.Op] {
			out.undone = append(out.undone, fmt.Sprintf("step %d %s: end state: the read does not show the change", row.Seq, row.Op))
		}
		counted++
		out.Steps = append(out.Steps, sp)
	}
	if m := exposureProofMissing(r); m != "" {
		proven = false
		out.Missing = append(out.Missing, m)
	}
	out.Proven = proven && counted > 0
	out.Settings = checkSettings(out.Steps)
	// Record it, and promote.
	var again []uuid.UUID // findings whose resource is read again (AS-508)
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		fresh, err := recordRemediationCheck(tx, ws, out, by)
		if err != nil {
			return err
		}
		if out.Proven && (r.State == RemediationApplied || r.State == RemediationPRMerged || r.State == RemediationPrepared) {
			res := tx.Exec(`UPDATE agent_remediation SET state = 'proven', proven_at = ?, proof = ?::jsonb, state_reason = '', updated_at = now()
			    WHERE workspace_id = ? AND id = ? AND state = ?`, now, remJSON(out), ws, id, r.State)
			if res.Error != nil {
				return res.Error
			}
			out.State = RemediationProven
			if res.RowsAffected == 0 {
				// A check that ran at the same time recorded it first (or the
				// fix moved on): its record stands, once.
				return tx.Raw(`SELECT state FROM agent_remediation WHERE workspace_id = ? AND id = ?`, ws, id).Scan(&out.State).Error
			}
			if again, err = queueFixReassessments(tx, ws, id, ReassessFixVerified); err != nil {
				return err
			}
			return appendGovEvent(tx, ws, GovEventRemediationProven, models.GovActorSystem, "remediation", govEventRefs{},
				map[string]any{"remediation_id": id, "kind": r.Kind, "target_ref": r.TargetRef, "steps": counted})
		}
		if r.State == RemediationProven && !out.Proven {
			// The record of what was verified at proven_at stays, or nothing
			// could show it had been true; this check is kept beside it
			// (agent_remediation_check).
			demoted, err := s.proofChanged(tx, ws, r, out, RemediationProofFailed)
			if err != nil {
				return err
			}
			if demoted && out.Settings == CheckDiffers {
				again, err = queueFixReassessments(tx, ws, id, ReassessFixChanged)
			}
			return err
		}
		if r.State == RemediationProofFailed {
			if !out.Proven {
				return nil
			}
			restored, err := s.proofChanged(tx, ws, r, out, RemediationProven)
			if err == nil && restored {
				again, err = queueFixReassessments(tx, ws, id, ReassessFixVerified)
			}
			return err
		}
		if fresh && !out.Proven && out.Settings == CheckHolds {
			// AWS shows the change; its record may take minutes, or never come.
			if again, err = queueFixReassessments(tx, ws, id, ReassessFixApplied); err != nil {
				return err
			}
		}
		// A check that proved it since this one started keeps its record.
		return tx.Exec(`UPDATE agent_remediation SET proof = ?::jsonb WHERE workspace_id = ? AND id = ? AND (proven_at IS NULL OR ?)`,
			remJSON(out), ws, id, out.Proven).Error
	})
	if err != nil {
		return nil, err
	}
	// TENANT-EXEMPT: not a statement here: each reassessment opens its own workspace transactions.
	startReassessments(s.db, ws, again)
	return out, nil
}

// remOneTimeOps are steps whose end state is not a setting that must last: the
// new key is itself replaced one day, and a deny policy counts by its
// attachment, which is a step of its own.
var remOneTimeOps = map[string]bool{awsremediate.OpRotateAccessKey: true, awsremediate.OpCreatePolicy: true,
	RemOpProviderKeyCreate: true, RemOpProviderKeyRotate: true}

// proofChanged moves a verified fix between proven and proof_failed after the
// check out, and reports whether it did: not when the check disproves nothing
// (it could not read or confirm something), nor when a later check has been
// recorded since this one read AWS. The first proof and proven_at stay.
func (s *RemediationService) proofChanged(tx *gorm.DB, ws uuid.UUID, r *remediationRow, out *RemediationProof, to string) (bool, error) {
	event, reason := GovEventRemediationProofRestored, ""
	if to == RemediationProofFailed {
		if len(out.undone) == 0 {
			return false, nil
		}
		event, reason = GovEventRemediationProofFailed, clipReason(strings.Join(out.undone, "; "), 2000)
	}
	res := tx.Exec(`UPDATE agent_remediation r SET state = ?, state_reason = ?, updated_at = now()
	    WHERE r.workspace_id = ? AND r.id = ? AND r.state = ?
	      AND NOT EXISTS (SELECT 1 FROM agent_remediation_check c WHERE c.workspace_id = r.workspace_id AND c.remediation_id = r.id AND c.checked_at > ?)`,
		to, reason, ws, r.ID, r.State, out.CheckedAt)
	if res.Error != nil {
		return false, res.Error
	}
	if res.RowsAffected == 0 {
		return false, tx.Raw(`SELECT state FROM agent_remediation WHERE workspace_id = ? AND id = ?`, ws, r.ID).Scan(&out.State).Error
	}
	out.State = to
	return true, appendGovEvent(tx, ws, event, models.GovActorSystem, "remediation", govEventRefs{},
		map[string]any{"remediation_id": r.ID, "kind": r.Kind, "target_ref": r.TargetRef, "reason": reason})
}

// findChangeEvent looks the step's change event up in the evidence store:
// dated strictly after since (the request), naming the step's target
// (DECISION F2-3).
func (s *RemediationService) findChangeEvent(ctx context.Context, ws uuid.UUID, r *remediationRow, st awsremediate.Step,
	since time.Time, account string) (map[string]any, error) {
	type ev struct {
		ID              uuid.UUID `gorm:"column:id"`
		EventID         string    `gorm:"column:event_id"`
		EventTime       time.Time `gorm:"column:event_time"`
		PrincipalDetail string    `gorm:"column:principal_detail"`
		Facts           string    `gorm:"column:facts"`
	}
	var rows []ev
	bySession := r.Mode == RemediationModeWrite && r.SessionName != ""
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		q := `SELECT id, event_id, event_time, principal_detail, COALESCE(body->'facts', '{}'::jsonb)::text AS facts FROM agent_evidence_event
		    WHERE workspace_id = ? AND event_source = ? AND event_name = ? AND outcome = 'success' AND event_time > ?`
		args := []any{ws, st.EventSource, st.EventName, since}
		if bySession {
			q += ` AND principal_detail LIKE ?`
			args = append(args, "%/"+r.SessionName)
		} else if account != "" {
			q += ` AND account_id = ?`
			args = append(args, account)
		}
		q += ` ORDER BY event_time, id LIMIT 50`
		return tx.Raw(q, args...).Scan(&rows).Error
	})
	if err != nil {
		return nil, err
	}
	want := remStepFacts(st)
	for _, row := range rows {
		var facts map[string]string
		_ = json.Unmarshal([]byte(row.Facts), &facts)
		matched, differs := remFactsMatch(want, facts)
		match := ""
		switch {
		case differs:
			continue // another target's write
		case bySession && matched > 0:
			match = "session_and_target"
		case bySession:
			match = "session"
		case matched > 0:
			match = "target_and_time"
		case len(want) == 0 || st.Op == awsremediate.OpCreatePolicy:
			// No typed fact names this op's target (a new policy's name is
			// kept since 2026-12-26 only): account and time, after the request.
			match = "account_and_time"
		default:
			continue // names no target: not this fix's change
		}
		return map[string]any{"found": true, "evidence_id": row.ID, "event_id": row.EventID,
			"event_time": row.EventTime.UTC(), "caller": row.PrincipalDetail, "match": match}, nil
	}
	return nil, nil
}

// remStepFacts are the typed request facts (§5.1.3, the evidence record's
// "facts") a step's change event names its target by.
func remStepFacts(st awsremediate.Step) map[string]string {
	out := map[string]string{}
	str := func(k string) string {
		if v, ok := st.Before[k].(string); ok {
			return v
		}
		return ""
	}
	if n := str("principal_name"); n != "" {
		switch str("principal_kind") {
		case awsremediate.PrincipalRole:
			out[agentruntime.FactRoleName] = n
		case awsremediate.PrincipalUser:
			out[agentruntime.FactUserName] = n
		}
	}
	if v := str("policy_arn"); v != "" {
		out[agentruntime.FactPolicyARN] = v
	}
	switch st.Op {
	case awsremediate.OpCreatePolicy:
		if n, _ := st.After["name"].(string); n != "" {
			out[agentruntime.FactPolicyName] = n
		}
	case awsremediate.OpCreatePolicyVersion, awsremediate.OpDeletePolicyVersion:
		out[agentruntime.FactPolicyARN] = st.Target
	case awsremediate.OpCognitoAdminOnlySignUp:
		if v := str("pool_id"); v != "" {
			out[agentruntime.FactUserPoolID] = v
		}
	case awsremediate.OpCognitoDisableUnauth, awsremediate.OpCognitoSetRoles:
		if v := str("pool_id"); v != "" {
			out[agentruntime.FactIdentityPoolID] = v
		}
	case awsremediate.OpS3BlockPublicAccess:
		if v := str("bucket"); v != "" {
			out[agentruntime.FactBucket] = v
		}
	case awsremediate.OpRotateSecret:
		out[agentruntime.FactSecretID] = st.Target
	}
	return out
}

// remFactsMatch counts the wanted facts the record names with the same value
// and reports whether one it names differs. A secret id matches by ARN or
// by name (the request may give either); values compare as stored
// (redacted, §5.1).
func remFactsMatch(want, have map[string]string) (matched int, differs bool) {
	for k, v := range want {
		got := have[k]
		if got == "" {
			continue
		}
		ok := strings.EqualFold(got, v) || got == agentruntime.RedactFree(v)
		if !ok && k == agentruntime.FactSecretID {
			if _, name, found := strings.Cut(v, ":secret:"); found {
				base := name
				if i := strings.LastIndex(name, "-"); i > 0 && len(name)-i == 7 {
					base = name[:i]
				}
				ok = got == name || got == base || got == agentruntime.RedactFree(name) || got == agentruntime.RedactFree(base)
			}
		}
		if ok {
			matched++
		} else {
			differs = true
		}
	}
	return matched, differs
}

// remStepAppliedAt is when a step's change took effect for a scoped
// verification: the later of its applied_at (AuthSec's write, read back)
// and the change event's time (a prepared change or a pull request is
// applied by someone else, when its event says).
func remStepAppliedAt(row remediationStepRow, event map[string]any) time.Time {
	var at time.Time
	if row.AppliedAt != nil {
		at = row.AppliedAt.UTC()
	}
	if t, ok := event["event_time"].(time.Time); ok && t.After(at) {
		at = t.UTC()
	}
	return at
}

// remediationCutoffTx is the verification cutoff of a step applied at
// `applied`: plus the connector's measured evidence skew (p95 over the day
// before), at least agentcontain.VerifyGrace, at most an hour (C7-1).
func remediationCutoffTx(tx *gorm.DB, ws uuid.UUID, r *remediationRow, applied time.Time) (time.Time, int64, error) {
	skew := int64(0)
	if r.ConnectorID != nil {
		var err error
		if skew, err = containMeasuredSkewTx(tx, ws, *r.ConnectorID, applied); err != nil {
			return time.Time{}, 0, err
		}
	}
	return applied.Add(agentcontain.ProofAllowance(skew)).UTC(), skew, nil
}

// verifyKeyDeactivated is §7.1's key row for a fix that deactivates an
// access key (review of PR #114: it was proven by read-back alone): verified
// when the read-back holds (the caller checked it), no call signed by the
// key succeeded after the cutoff, and CloudTrail was received up to now;
// failed when one did; inconclusive before the cutoff or without coverage.
// Calls dated before the cutoff never count, however late they arrive.
func (s *RemediationService) verifyKeyDeactivated(ctx context.Context, ws uuid.UUID, r *remediationRow, st awsremediate.Step,
	applied, now time.Time) (map[string]any, error) {
	key, _ := st.Before["key_id"].(string)
	v := map[string]any{"rule": "the key reads Inactive and no call signed by it succeeds after the change plus the measured skew (CloudTrail received up to the read)",
		"access_key_id": key, "applied_at": applied}
	if key == "" || applied.IsZero() {
		v["state"], v["reason"] = "inconclusive", "the key or the change time is not known"
		return v, nil
	}
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		cut, skew, err := remediationCutoffTx(tx, ws, r, applied)
		if err != nil {
			return err
		}
		v["cutoff_at"], v["skew_ms"] = cut, skew
		var rows []struct {
			ID      uuid.UUID
			EventID string
			Outcome string
		}
		if err := tx.Raw(`SELECT id, event_id, outcome FROM agent_evidence_event WHERE workspace_id = ? AND provider = 'aws'
		    AND access_key_id = ? AND event_time > ? ORDER BY event_time, id LIMIT 200`, ws, agentruntime.RedactMarkers(key), cut).
			Scan(&rows).Error; err != nil {
			return err
		}
		var ok, refused []string
		for _, x := range rows {
			if x.Outcome == "success" {
				ok = append(ok, x.ID.String())
			} else if len(refused) < 10 {
				refused = append(refused, x.ID.String())
			}
		}
		switch {
		case len(ok) > 0:
			v["state"], v["evidence_ids"] = "failed", ok
			v["reason"] = "a call signed by the key succeeded after the change"
			return nil
		case !now.After(cut):
			v["state"], v["reason"] = "inconclusive", "the cutoff (the change plus the measured skew) has not passed yet"
			return nil
		}
		covered, src := false, ""
		if r.ConnectorID != nil {
			if covered, src, err = containEvidenceCovers(tx, ws, *r.ConnectorID, now); err != nil {
				return err
			}
		}
		if !covered {
			v["state"], v["reason"] = "inconclusive", "CloudTrail events up to the read-back have not been received yet"
			return nil
		}
		at := now.UTC().Format(time.RFC3339)
		v["state"], v["evidence_ids"] = "verified", append([]string{"readback:" + at, "coverage:" + src + "@" + at}, refused...)
		return nil
	})
	return v, err
}

// authSecProof proves a step AuthSec made on its own side.
func (s *RemediationService) authSecProof(ctx context.Context, ws uuid.UUID, r *remediationRow, row remediationStepRow, st awsremediate.Step,
	since time.Time, sp *RemediationStepProof) error {
	return tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		switch row.Op {
		case RemOpAgentRetire:
			var evs []struct {
				ID         int64
				OccurredAt time.Time
			}
			// IGA's change log through its own model: remediation is SecOps
			// code and names no IGA table in SQL (ci-iga-isolation-check.sh).
			if err := tx.Model(&models.IGAGovEvent{}).Select("id, occurred_at").
				Where("workspace_id = ? AND event = ? AND payload->>'agent_id' = ? AND occurred_at > ?", ws, GovEventAgentRetired, row.Target, since).
				Order("id").Limit(1).Scan(&evs).Error; err != nil {
				return err
			}
			if len(evs) > 0 {
				sp.Event = map[string]any{"found": true, "source": "iga_gov_event", "id": evs[0].ID, "event_time": evs[0].OccurredAt.UTC()}
			} else {
				sp.Missing = append(sp.Missing, "change event: no agent.retired record")
			}
			var states []string
			if err := tx.Raw(`SELECT state FROM agent WHERE workspace_id = ? AND id = ?`, ws, row.Target).Scan(&states).Error; err != nil {
				return err
			}
			if len(states) > 0 && states[0] == AgentStateRetired {
				sp.Read = map[string]any{"ok": true, "observed": map[string]any{"state": states[0]}}
			} else {
				sp.Missing = append(sp.Missing, "end state: the agent is not retired")
			}
		case RemOpGatewayRulesRemove:
			if row.State == "applied" {
				sp.Event = map[string]any{"found": true, "source": "remediation_step"}
				sp.Read = map[string]any{"ok": true}
			} else {
				sp.Missing = append(sp.Missing, "not applied yet")
			}
		case RemOpProviderKeyCreate, RemOpProviderKeyRotate:
			var n int64
			if err := tx.Raw(`SELECT count(*) FROM audit_events WHERE workspace_id = ? AND action = 'model_provider.rotate'
			    AND resource_id = ? AND "timestamp" > ?`, ws.String(), row.Target, since).Scan(&n).Error; err != nil {
				return err
			}
			if n > 0 || (row.Op == RemOpProviderKeyRotate && row.State == "applied") {
				sp.Event = map[string]any{"found": true, "source": "audit_events", "action": "model_provider.rotate"}
			} else {
				sp.Missing = append(sp.Missing, "change event: the admin key was not rotated in AuthSec yet")
			}
			var fps []string
			if err := tx.Raw(`SELECT key_fingerprint FROM model_provider_connection WHERE workspace_id = ? AND id = ? AND status <> 'revoked'`,
				ws, row.Target).Scan(&fps).Error; err != nil {
				return err
			}
			if len(fps) > 0 && fps[0] != fmt.Sprint(st.Before["fingerprint"]) {
				sp.Read = map[string]any{"ok": true, "observed": map[string]any{"fingerprint": fps[0]}}
			} else {
				sp.Missing = append(sp.Missing, "end state: the connection still holds the old key")
			}
		default:
			sp.Missing = append(sp.Missing, "no proof is defined for "+row.Op)
		}
		return nil
	})
}
