package services

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentcontain"
	"github.com/authsec-ai/authsec/internal/igaread"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// Compromise recovery of a leaked long-term access key (SPEC-authsec-iga-
// backend §3 R-KEY-NEW-PLACE, §7.1 key row, §7.2, §7.3; SecOps review fix
// F1). One workflow per AKIA key, started from an alert, a case or the key
// id, which flags the key "suspected compromised":
//
//	scope         that key, and its owner (an IAM user of a connected account)
//	stop          C7's key stop (deactivate; proven by read-back plus no
//	              success signed by the key after the cutoff), and
//	              sessions_before stops for sessions already issued from the
//	              key (GetSessionToken: the owner; AssumeRole by the key: the
//	              role), offered beside it
//	blast radius  the key's identity reach (C3 AccessKeyReach) and the key's
//	              calls (C4 evidence by key), each with its evidence ids
//	fix           W8's rotate_iam_key for the owner: a new key delivered
//	              through the handover secret (never returned or logged), the
//	              old key's state tracked
//	close         delete the old key: only as an explicit, second-person step
//	              (remediation.delete_old_key), offered once the new key is in
//	              use and no call signed by the old key succeeded after its
//	              deactivation (agent_remediation_old_key.go)
//
// Every step reuses its engine: the containment service (C7), the evidence
// and key reads (C4), reach (C3), the remediation service (W8). Nothing runs
// by time. Every write is in the tier map (governance_tiers.go), recovers
// under Idempotency-Key (A4), and writes a governance event and an audit row.
// Every statement runs under row-level security for the token's workspace;
// another workspace's workflow, alert, case or key is 404.

// Leaked-key codes.
const (
	LeakedCodeNotLongTerm      = "not_a_long_term_key"
	LeakedCodeOwnerUnresolved  = "key_owner_unresolved"
	LeakedCodeOwnerMismatch    = "identity_not_key_owner"
	LeakedCodeNotIAMUser       = "key_owner_not_iam_user"
	LeakedCodeClosed           = "leaked_key_closed"
	LeakedCodeRotationExists   = "rotation_exists"
	LeakedCodeNoRotation       = "rotation_not_started"
	LeakedCodeSessionsNotCited = "identity_not_issued_by_key"
	leakedKeyListMax           = 200
)

// Governance events (category agent_containment: the stop half dominates).
const (
	GovEventLeakedKeyFlagged = "leaked_key.flagged"
	GovEventLeakedKeyStep    = "leaked_key.step"
)

func init() {
	GovEventVocabulary = append(GovEventVocabulary,
		GovEventKind{GovEventLeakedKeyFlagged, GovCatAgentContainment, "", "A long-term access key was flagged suspected compromised: its recovery workflow started (from an alert, a case or the key id)."},
		GovEventKind{GovEventLeakedKeyStep, GovCatAgentContainment, "", "A step of a leaked key's recovery ran: a key or sessions stop, a rotation planned or applied, or the old key's deletion requested."})
}

var akiaPattern = regexp.MustCompile(`^AKIA[A-Z0-9]{16}$`)

// LeakedKeyFrom is where a workflow starts: an alert, a case or the key.
type LeakedKeyFrom struct {
	Kind string `json:"kind"` // alert | case | key
	ID   string `json:"id"`
}

// LeakedKeyStartRequest is POST /leaked-keys.
type LeakedKeyStartRequest struct {
	From        LeakedKeyFrom `json:"from"`
	AccessKeyID string        `json:"access_key_id"`
	IdentityID  string        `json:"identity_id"`
	Reason      string        `json:"reason"`
	// Stop (default true): deactivate the key now (C7 key stop).
	Stop *bool `json:"stop"`
	// RevokeSessions (default true): a sessions_before stop on the owner
	// for sessions already issued from the key.
	RevokeSessions *bool `json:"revoke_sessions"`
}

// LeakedKeyAction is the outcome of one action a start made.
type LeakedKeyAction struct {
	Action        string                `json:"action"`
	OK            bool                  `json:"ok"`
	ContainmentID *uuid.UUID            `json:"containment_id,omitempty"`
	Error         *LeakedKeyActionError `json:"error,omitempty"`
}

// LeakedKeyActionError is why an action of a start did not happen.
type LeakedKeyActionError struct {
	Status  int            `json:"status"`
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Detail  map[string]any `json:"detail"`
}

// LeakedKeyStartResult is POST /leaked-keys's answer.
type LeakedKeyStartResult struct {
	LeakedKey *LeakedKeyView    `json:"leaked_key"`
	Existing  bool              `json:"existing"`
	Actions   []LeakedKeyAction `json:"actions"`
}

type leakedKeyRow struct {
	ID                   uuid.UUID  `gorm:"column:id"`
	ConnectorID          uuid.UUID  `gorm:"column:connector_id"`
	AccessKeyID          string     `gorm:"column:access_key_id"`
	IdentityID           *uuid.UUID `gorm:"column:identity_id"`
	OwnerARN             string     `gorm:"column:owner_arn"`
	OriginKind           string     `gorm:"column:origin_kind"`
	OriginAlertID        *uuid.UUID `gorm:"column:origin_alert_id"`
	OriginCaseID         *uuid.UUID `gorm:"column:origin_case_id"`
	SuspectedCompromised bool       `gorm:"column:suspected_compromised"`
	State                string     `gorm:"column:state"`
	RemediationID        *uuid.UUID `gorm:"column:remediation_id"`
	Reason               string     `gorm:"column:reason"`
	CreatedBy            uuid.UUID  `gorm:"column:created_by"`
	CreatedAt            time.Time  `gorm:"column:created_at"`
	UpdatedAt            time.Time  `gorm:"column:updated_at"`
	ClosedAt             *time.Time `gorm:"column:closed_at"`
	ClosedReason         string     `gorm:"column:closed_reason"`
}

const leakedKeyCols = `id, connector_id, access_key_id, identity_id, owner_arn, origin_kind, origin_alert_id, origin_case_id,
	suspected_compromised, state, remediation_id, reason, created_by, created_at, updated_at, closed_at, closed_reason`

// LeakedKeySummary is one workflow in a listing.
type LeakedKeySummary struct {
	ID                   uuid.UUID       `json:"id"`
	AccessKeyID          string          `json:"access_key_id"`
	OwnerARN             string          `json:"owner_arn"`
	IdentityID           *uuid.UUID      `json:"identity_id"`
	ConnectorID          uuid.UUID       `json:"connector_id"`
	SuspectedCompromised bool            `json:"suspected_compromised"`
	State                string          `json:"state"`
	Origin               LeakedKeyOrigin `json:"origin"`
	RemediationID        *uuid.UUID      `json:"remediation_id"`
	Reason               string          `json:"reason"`
	CreatedBy            uuid.UUID       `json:"created_by"`
	CreatedAt            time.Time       `json:"created_at"`
	UpdatedAt            time.Time       `json:"updated_at"`
	ClosedAt             *time.Time      `json:"closed_at"`
	ClosedReason         string          `json:"closed_reason"`
}

// LeakedKeyOrigin is what the workflow was started from.
type LeakedKeyOrigin struct {
	Kind    string     `json:"kind"`
	AlertID *uuid.UUID `json:"alert_id"`
	CaseID  *uuid.UUID `json:"case_id"`
}

func (r leakedKeyRow) summary() LeakedKeySummary {
	return LeakedKeySummary{ID: r.ID, AccessKeyID: r.AccessKeyID, OwnerARN: r.OwnerARN, IdentityID: r.IdentityID, ConnectorID: r.ConnectorID,
		SuspectedCompromised: r.SuspectedCompromised, State: r.State,
		Origin:        LeakedKeyOrigin{Kind: r.OriginKind, AlertID: r.OriginAlertID, CaseID: r.OriginCaseID},
		RemediationID: r.RemediationID, Reason: r.Reason, CreatedBy: r.CreatedBy, CreatedAt: r.CreatedAt.UTC(), UpdatedAt: r.UpdatedAt.UTC(),
		ClosedAt: utcPtr(r.ClosedAt), ClosedReason: r.ClosedReason}
}

// LeakedKeyStopRef is one stop of the workflow with C7's scope and state.
type LeakedKeyStopRef struct {
	ContainmentID uuid.UUID      `json:"containment_id"`
	Kind          string         `json:"kind"`
	IdentityID    uuid.UUID      `json:"identity_id"`
	IdentityARN   string         `json:"identity_arn"`
	State         string         `json:"state"`
	ProofState    string         `json:"proof_state"`
	Result        string         `json:"result"`
	EvidenceIDs   []string       `json:"evidence_ids"`
	StopState     *StopState     `json:"stop_state"`
	Scope         *StopScopeView `json:"scope"`
}

// LeakedKeySessionOffer is an identity whose sessions the key issued.
type LeakedKeySessionOffer struct {
	IdentityID  *uuid.UUID `json:"identity_id"`
	IdentityARN string     `json:"identity_arn"`
	// How: GetSessionToken/GetFederationToken (the owner) or AssumeRole.
	How         string   `json:"how"`
	EvidenceIDs []string `json:"evidence_ids"`
	Offered     bool     `json:"offered"`
	Why         string   `json:"why,omitempty"`
}

// LeakedKeySteps are the five steps with their state and evidence ids.
type LeakedKeySteps struct {
	Scope struct {
		State       string     `json:"state"`
		AccessKeyID string     `json:"access_key_id"`
		OwnerARN    string     `json:"owner_arn"`
		IdentityID  *uuid.UUID `json:"identity_id"`
		Covers      string     `json:"covers"`
	} `json:"scope"`
	Stop struct {
		State         string                  `json:"state"`
		Key           *LeakedKeyStopRef       `json:"key"`
		Sessions      []LeakedKeyStopRef      `json:"sessions_before"`
		SessionOffers []LeakedKeySessionOffer `json:"sessions_issued_by_key"`
		NotCovered    string                  `json:"not_covered"`
		Route         string                  `json:"route"`
		SessionsRoute string                  `json:"sessions_route"`
	} `json:"stop"`
	BlastRadius struct {
		State       string             `json:"state"`
		Reach       *igaread.ReachView `json:"reach"`
		ReachError  *string            `json:"reach_error"`
		Calls       *AccessKeySummary  `json:"calls"`
		Alerts      []AccessKeyAlert   `json:"alerts"`
		EvidenceIDs []string           `json:"evidence_ids"`
		Truncated   bool               `json:"evidence_truncated"`
	} `json:"blast_radius"`
	Fix struct {
		State         string        `json:"state"`
		RemediationID *uuid.UUID    `json:"remediation_id"`
		Mode          string        `json:"mode,omitempty"`
		ModeReason    string        `json:"mode_reason,omitempty"`
		PendingChange *uuid.UUID    `json:"pending_change_id"`
		OldKey        *OldKeyStatus `json:"old_key"`
		Route         string        `json:"route"`
	} `json:"fix"`
	Close struct {
		State           string           `json:"state"`
		Offered         bool             `json:"offered"`
		Refusals        []KeyStepRefusal `json:"refusals"`
		PendingChangeID *uuid.UUID       `json:"pending_change_id"`
		EvidenceIDs     []string         `json:"evidence_ids"`
		Route           string           `json:"route"`
		SecondPerson    bool             `json:"second_person"`
	} `json:"close"`
}

// LeakedKeyView is GET /leaked-keys/:id.
type LeakedKeyView struct {
	LeakedKeySummary
	Steps LeakedKeySteps `json:"steps"`
}

// LeakedKeyService serves the workflow.
type LeakedKeyService struct {
	db  *gorm.DB
	now func() time.Time
}

// NewLeakedKeyService builds the service.
func NewLeakedKeyService(db *gorm.DB) *LeakedKeyService {
	return &LeakedKeyService{db: db, now: time.Now}
}

// WithClock replaces the clock (tests).
func (s *LeakedKeyService) WithClock(now func() time.Time) *LeakedKeyService { s.now = now; return s }

func (s *LeakedKeyService) contain() *AgentContain {
	// TENANT-EXEMPT: not a statement: the containment service runs every statement in a workspace transaction under RLS.
	return NewAgentContain(s.db).WithClock(s.now)
}

func (s *LeakedKeyService) remediation() *RemediationService {
	// TENANT-EXEMPT: not a statement: the remediation service runs every statement in a workspace transaction under RLS.
	return NewRemediationService(s.db).WithClock(s.now)
}

func (s *LeakedKeyService) require() error {
	// TENANT-EXEMPT: not a statement here: the schema gate reads the Postgres catalog only.
	return RequireKeyWorkflow(s.db)
}

// LeakedKeyCapabilities is /capabilities' leaked_keys block.
func LeakedKeyCapabilities(db *gorm.DB) map[string]any {
	ok, reason := KeyWorkflowStatus(db)
	base := arV1 + "/leaked-keys"
	return map[string]any{
		"available": ok, "reason": nullable(reason),
		"start_from": []string{"alert", "case", "key"},
		"steps":      []string{"scope", "stop", "blast_radius", "fix", "close"},
		"routes": map[string]string{
			"list": "GET " + base, "start": "POST " + base, "get": "GET " + base + "/:id",
			"stop": "POST " + base + "/:id/stop", "sessions_stop": "POST " + base + "/:id/sessions-stop",
			"rotate": "POST " + base + "/:id/rotate", "rotate_apply": "POST " + base + "/:id/rotate/apply",
			"delete_old_key": "POST " + base + "/:id/delete-old-key",
		},
		"planned_rotation": map[string]string{
			"status": "GET " + igaV1 + "/remediations/:id/old-key", "deactivate": "POST " + igaV1 + "/remediations/:id/old-key/deactivate",
			"delete": "POST " + igaV1 + "/remediations/:id/old-key/delete",
		},
		"timers":                false,
		"delete_second_person":  true,
		"delete_break_glass":    false,
		"key_reactivation":      "refused",
		"switch_confirmed_when": "A call signed by the new key succeeded after the handover and none signed by the old key succeeded after the new key's first use (CloudTrail received past it).",
		"delete_offered_when":   "The old key is Inactive (a key stop or the rotation's deactivation), the new key is in use, and no call signed by the old key succeeded after the deactivation's cutoff (CloudTrail received past it).",
	}
}

/* ---------------------------------- start ---------------------------------- */

type leakedOwner struct {
	identity    uuid.UUID
	connector   uuid.UUID
	arn         string
	kind        string
	originAlert *uuid.UUID
	originCase  *uuid.UUID
}

// resolveOwner finds the key's owner (an IAM user in the inventory) from
// what the start names: the alert's or case's cited identities (C7's stop
// source), else the key's own evidence and alerts.
func (s *LeakedKeyService) resolveOwner(ctx context.Context, ws uuid.UUID, req *LeakedKeyStartRequest) (*leakedOwner, error) {
	kind := strings.ToLower(strings.TrimSpace(req.From.Kind))
	key := strings.TrimSpace(req.AccessKeyID)
	var named *uuid.UUID
	if raw := strings.TrimSpace(req.IdentityID); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			return nil, GovBadParam("identity_id", "identity_id must be a uuid.")
		}
		named = &id
	}
	out := &leakedOwner{}
	switch kind {
	case "alert", "case":
		fromID, err := uuid.Parse(strings.TrimSpace(req.From.ID))
		if err != nil {
			return nil, GovNotFound()
		}
		src, err := s.contain().readStopSource(ctx, ws, kind, fromID)
		if err != nil {
			return nil, err
		}
		if kind == "alert" {
			out.originAlert = &fromID
		} else {
			out.originCase = &fromID
		}
		// Identities citing the key (or every cited AKIA when none named).
		cands := map[uuid.UUID][]string{}
		for _, id := range src.identities() {
			for k := range src.keys[id] {
				if key == "" || k == key {
					cands[id] = append(cands[id], k)
				}
			}
		}
		if named != nil {
			if _, ok := cands[*named]; !ok {
				return nil, govUnprocessable(GovCodeStopIdentityNotCite, "That identity is not one this "+kind+" cites with the key.", nil)
			}
			cands = map[uuid.UUID][]string{*named: cands[*named]}
		}
		switch {
		case len(cands) == 0 && key != "":
			return nil, govUnprocessable(GovCodeStopKeyNotCited, "That access key is not one this "+kind+" cites for an identity in the inventory.",
				map[string]any{"unresolved": src.unknown})
		case len(cands) == 0:
			return nil, govUnprocessable(GovCodeStopKeyChoose, "This "+kind+" cites no long-term access key of an identity in the inventory.",
				map[string]any{"unresolved": src.unknown})
		case len(cands) > 1:
			return nil, govUnprocessable(GovCodeStopIdentityChoose, "This "+kind+" cites the key for several identities: name one (identity_id).", nil)
		}
		for id, keys := range cands {
			if key == "" {
				if len(keys) != 1 {
					return nil, govUnprocessable(GovCodeStopKeyChoose, "Name the access key (access_key_id).", map[string]any{"access_key_ids": keys})
				}
				key = keys[0]
			}
			out.identity = id
		}
	case "key":
		if key == "" {
			key = strings.TrimSpace(req.From.ID)
		} else if id := strings.TrimSpace(req.From.ID); id != "" && id != key {
			return nil, GovBadParam("from.id", "from.id and access_key_id name different keys.")
		}
		if !akiaPattern.MatchString(key) {
			break
		}
		err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
			var ids []uuid.UUID
			// The key's own calls name their principal (the owner, an IAM user).
			if err := tx.Raw(`SELECT ci.id FROM agent_evidence_event e
			    JOIN cloud_identity ci ON ci.workspace_id = e.workspace_id AND ci.native_id = e.principal AND ci.kind = 'iam_user'
			   WHERE e.workspace_id = ? AND e.access_key_id = ? ORDER BY e.event_time DESC LIMIT 1`, ws, key).Scan(&ids).Error; err != nil {
				return err
			}
			if len(ids) == 0 {
				// Else an alert citing the key on an identity in inventory.
				if err := tx.Raw(`SELECT a.identity_id FROM agent_alert a
				    JOIN cloud_identity ci ON ci.workspace_id = a.workspace_id AND ci.id = a.identity_id AND ci.kind = 'iam_user'
				   WHERE a.workspace_id = ? AND a.access_key_ids @> ARRAY[?]::text[] ORDER BY a.last_seen DESC LIMIT 1`, ws, key).Scan(&ids).Error; err != nil {
					return err
				}
			}
			if len(ids) > 0 {
				out.identity = ids[0]
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		if out.identity == uuid.Nil {
			return nil, govConflict(LeakedCodeOwnerUnresolved, "No call or alert in this workspace ties the key to an IAM user AuthSec inventories; "+
				"AuthSec cannot stop or rotate it here.", nil)
		}
		if named != nil && *named != out.identity {
			return nil, govUnprocessable(LeakedCodeOwnerMismatch, "That identity is not the key's owner as the evidence shows it.",
				map[string]any{"identity_id": out.identity})
		}
	default:
		return nil, GovBadParam("from.kind", "from.kind must be alert, case or key.")
	}
	if !akiaPattern.MatchString(key) {
		if strings.HasPrefix(key, "ASIA") {
			return nil, govUnprocessable(LeakedCodeNotLongTerm, "ASIA... keys are temporary session credentials: stop their sessions (sessions_before) instead.", nil)
		}
		return nil, GovBadParam("access_key_id", "access_key_id must be a long-term access key id (AKIA followed by 16 characters).")
	}
	req.AccessKeyID = key
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		var rows []models.CloudIdentity
		if err := tx.Where("workspace_id = ? AND id = ?", ws, out.identity).Limit(1).Find(&rows).Error; err != nil {
			return err
		}
		if len(rows) == 0 {
			return GovNotFound()
		}
		out.connector, out.arn, out.kind = rows[0].ConnectorID, rows[0].NativeID, rows[0].Kind
		return nil
	})
	if err != nil {
		return nil, err
	}
	if out.kind != "iam_user" {
		return nil, govUnprocessable(LeakedCodeNotIAMUser, "Only an IAM user has long-term access keys; the cited identity is a "+out.kind+".", nil)
	}
	return out, nil
}

// DECISION F1-8: flagging a key starts its stops at once (the key stop and
// the owner's sessions_before, each opt-out), as compromise recovery asks;
// each stop keeps its own preview, refusals and tier, and its outcome is
// reported per action.
//
// Start is POST /leaked-keys: flag the key suspected compromised, start its
// workflow (or return the open one), and by default stop the key and the
// owner's sessions issued before now. Each stop's outcome is reported; a
// stop that is not offered (e.g. the account's enforcement stack) does not
// undo the flag.
func (s *LeakedKeyService) Start(ctx context.Context, ws, actor uuid.UUID, req LeakedKeyStartRequest) (*LeakedKeyStartResult, error) {
	if err := s.require(); err != nil {
		return nil, err
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		return nil, GovBadParam("reason", "A leaked-key workflow needs a reason.")
	}
	if len(reason) > MaxContainReason {
		return nil, GovBadParam("reason", "reason is too long.")
	}
	owner, err := s.resolveOwner(ctx, ws, &req)
	if err != nil {
		return nil, err
	}
	res := &LeakedKeyStartResult{Actions: []LeakedKeyAction{}}
	var id uuid.UUID
	err = tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		var open []uuid.UUID
		if err := tx.Raw(`SELECT id FROM agent_leaked_key WHERE workspace_id = ? AND access_key_id = ? AND state = 'open' FOR UPDATE`,
			ws, req.AccessKeyID).Scan(&open).Error; err != nil {
			return err
		}
		if len(open) > 0 {
			id, res.Existing = open[0], true
			return nil
		}
		id = uuid.New()
		originKind := strings.ToLower(strings.TrimSpace(req.From.Kind))
		if err := tx.Exec(`INSERT INTO agent_leaked_key (id, workspace_id, connector_id, access_key_id, identity_id, owner_arn, origin_kind,
		        origin_alert_id, origin_case_id, reason, created_by)
		    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, id, ws, owner.connector, req.AccessKeyID, owner.identity, owner.arn, originKind,
			owner.originAlert, owner.originCase, reason, actor).Error; err != nil {
			if isUniqueViolation(err, "uq_agent_leaked_key_open") {
				return govConflict(GovCodeChangePending, "A workflow for this key was started at the same time; read it.", nil)
			}
			return err
		}
		// A live key stop of the same key made before the workflow counts.
		if err := tx.Exec(`INSERT INTO agent_leaked_key_stop (workspace_id, leaked_key_id, containment_id, kind, linked_by)
		    SELECT c.workspace_id, ?, c.id, 'key', ? FROM agent_containment c
		     WHERE c.workspace_id = ? AND c.level = ? AND c.target = ? AND c.identity_id = ? AND c.state IN ?
		    ON CONFLICT DO NOTHING`, id, actor, ws, agentcontain.LevelKey, req.AccessKeyID, owner.identity, agentcontain.LiveStates).Error; err != nil {
			return err
		}
		kind, aid := userActor(actor)
		return appendGovEvent(tx, ws, GovEventLeakedKeyFlagged, kind, aid, govEventRefs{}, map[string]any{
			"leaked_key_id": id, "access_key_id": req.AccessKeyID, "identity_id": owner.identity, "owner_arn": owner.arn,
			"from_kind": originKind, "origin_alert_id": owner.originAlert, "origin_case_id": owner.originCase, "reason": reason})
	})
	if err != nil {
		return nil, err
	}
	if !res.Existing {
		if req.Stop == nil || *req.Stop {
			a := LeakedKeyAction{Action: "stop"}
			v, err := s.Stop(ctx, ws, actor, id, reason)
			a.OK, a.Error = actionOutcome(err)
			if v != nil {
				a.ContainmentID = &v.ID
			}
			if a.Error == nil && err != nil {
				return nil, err
			}
			res.Actions = append(res.Actions, a)
		}
		if req.RevokeSessions == nil || *req.RevokeSessions {
			a := LeakedKeyAction{Action: "sessions_stop"}
			v, err := s.SessionsStop(ctx, ws, actor, id, "", reason)
			a.OK, a.Error = actionOutcome(err)
			if v != nil {
				a.ContainmentID = &v.ID
			}
			if a.Error == nil && err != nil {
				return nil, err
			}
			res.Actions = append(res.Actions, a)
		}
	}
	if res.LeakedKey, err = s.Get(ctx, ws, id); err != nil {
		return nil, err
	}
	return res, nil
}

// actionOutcome: a GovError is reported on the action; any other error
// is the caller's (a 500).
func actionOutcome(err error) (bool, *LeakedKeyActionError) {
	if err == nil {
		return true, nil
	}
	var ge *GovError
	if errors.As(err, &ge) {
		return false, &LeakedKeyActionError{Status: ge.Status, Code: ge.Code, Message: ge.Message, Detail: ge.Detail}
	}
	return false, nil
}

/* ---------------------------------- read ----------------------------------- */

func (s *LeakedKeyService) load(tx *gorm.DB, ws, id uuid.UUID, lock bool) (*leakedKeyRow, error) {
	q := `SELECT ` + leakedKeyCols + ` FROM agent_leaked_key WHERE workspace_id = ? AND id = ?`
	if lock {
		q += ` FOR UPDATE`
	}
	var rows []leakedKeyRow
	if err := tx.Raw(q, ws, id).Scan(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, GovNotFound()
	}
	return &rows[0], nil
}

func (s *LeakedKeyService) row(ctx context.Context, ws, id uuid.UUID) (*leakedKeyRow, error) {
	var r *leakedKeyRow
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		var err error
		r, err = s.load(tx, ws, id, false)
		return err
	})
	return r, err
}

// List is GET /leaked-keys (?state=open|closed, ?limit), newest first.
func (s *LeakedKeyService) List(ctx context.Context, ws uuid.UUID, state string, limit int) ([]LeakedKeySummary, error) {
	if err := s.require(); err != nil {
		return nil, err
	}
	switch state {
	case "", "open", "closed":
	default:
		return nil, GovBadParam("state", "state must be open or closed.")
	}
	if limit <= 0 || limit > leakedKeyListMax {
		limit = 50
	}
	var rows []leakedKeyRow
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		q := `SELECT ` + leakedKeyCols + ` FROM agent_leaked_key WHERE workspace_id = ?`
		args := []any{ws}
		if state != "" {
			q += ` AND state = ?`
			args = append(args, state)
		}
		// DECISION PV-3: a removed integration's responses are history,
		// listed only among closed ones.
		if state == "closed" {
			q += ` AND ` + notPurgedConnectorSQL("agent_leaked_key", "connector_id")
		} else {
			q += ` AND ` + notRemovedConnectorSQL("agent_leaked_key", "connector_id")
		}
		q += ` ORDER BY created_at DESC, id LIMIT ?`
		return tx.Raw(q, append(args, limit)...).Scan(&rows).Error
	})
	if err != nil {
		return nil, err
	}
	out := make([]LeakedKeySummary, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.summary())
	}
	return out, nil
}

// sessionOffers lists the identities whose sessions the key issued (its
// successful GetSessionToken / GetFederationToken: the owner; AssumeRole:
// the role), each with the evidence ids; the owner is always offered.
func (s *LeakedKeyService) sessionOffers(tx *gorm.DB, ws uuid.UUID, r *leakedKeyRow) ([]LeakedKeySessionOffer, error) {
	owner := LeakedKeySessionOffer{IdentityID: r.IdentityID, IdentityARN: r.OwnerARN, How: "GetSessionToken", EvidenceIDs: []string{}, Offered: r.IdentityID != nil}
	var rows []struct {
		EventID   string
		EventName string
		RoleARN   string
	}
	if err := tx.Raw(`SELECT event_id, event_name, COALESCE(body->'facts'->>'role_arn', '') AS role_arn FROM agent_evidence_event
	    WHERE workspace_id = ? AND access_key_id = ? AND outcome = 'success' AND event_source = 'sts.amazonaws.com'
	      AND event_name IN ('GetSessionToken', 'GetFederationToken', 'AssumeRole')
	    ORDER BY event_time DESC LIMIT 200`, ws, r.AccessKeyID).Scan(&rows).Error; err != nil {
		return nil, err
	}
	roles := map[string]*LeakedKeySessionOffer{}
	var order []string
	for _, e := range rows {
		if e.EventName != "AssumeRole" {
			if len(owner.EvidenceIDs) < oldKeyEvidenceCap {
				owner.EvidenceIDs = append(owner.EvidenceIDs, e.EventID)
			}
			continue
		}
		if e.RoleARN == "" {
			continue
		}
		o := roles[e.RoleARN]
		if o == nil {
			o = &LeakedKeySessionOffer{IdentityARN: e.RoleARN, How: "AssumeRole", EvidenceIDs: []string{}}
			roles[e.RoleARN] = o
			order = append(order, e.RoleARN)
		}
		if len(o.EvidenceIDs) < oldKeyEvidenceCap {
			o.EvidenceIDs = append(o.EvidenceIDs, e.EventID)
		}
	}
	if !owner.Offered {
		owner.Why = "The owner is no longer in the inventory."
	}
	out := []LeakedKeySessionOffer{owner}
	for _, arn := range order {
		o := roles[arn]
		var ids []uuid.UUID
		if err := tx.Raw(`SELECT id FROM cloud_identity WHERE workspace_id = ? AND native_id = ? AND kind = 'iam_role' ORDER BY id LIMIT 1`,
			ws, arn).Scan(&ids).Error; err != nil {
			return nil, err
		}
		if len(ids) > 0 {
			o.IdentityID, o.Offered = &ids[0], true
		} else {
			o.Why = "The role is not in this workspace's inventory (another account, or not discovered yet)."
		}
		out = append(out, *o)
	}
	return out, nil
}

// Get is GET /leaked-keys/:id: every step with its state and evidence ids.
func (s *LeakedKeyService) Get(ctx context.Context, ws, id uuid.UUID) (*LeakedKeyView, error) {
	if err := s.require(); err != nil {
		return nil, err
	}
	r, err := s.row(ctx, ws, id)
	if err != nil {
		return nil, err
	}
	v := &LeakedKeyView{LeakedKeySummary: r.summary()}
	st := &v.Steps
	base := "/api/iga/v1/agent-runtime/leaked-keys/" + id.String()

	// scope
	st.Scope.State, st.Scope.AccessKeyID, st.Scope.OwnerARN, st.Scope.IdentityID = "set", r.AccessKeyID, r.OwnerARN, r.IdentityID
	st.Scope.Covers = "Every call signed by access key " + r.AccessKeyID + " of " + r.OwnerARN + "."

	// stop
	st.Stop.State, st.Stop.Sessions, st.Stop.SessionOffers = "not_started", []LeakedKeyStopRef{}, []LeakedKeySessionOffer{}
	st.Stop.Route, st.Stop.SessionsRoute = "POST "+base+"/stop", "POST "+base+"/sessions-stop"
	st.Stop.NotCovered = "Temporary credentials already issued from the key (GetSessionToken, GetFederationToken, AssumeRole) stay valid until they expire: stop them with sessions_before."
	err = tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		var links []struct {
			ContainmentID uuid.UUID
			Kind          string
		}
		if err := tx.Raw(`SELECT containment_id, kind FROM agent_leaked_key_stop WHERE workspace_id = ? AND leaked_key_id = ? ORDER BY linked_at, containment_id`,
			ws, id).Scan(&links).Error; err != nil {
			return err
		}
		for _, l := range links {
			c, err := loadContainment(tx, ws, l.ContainmentID, false)
			if err != nil {
				return err
			}
			cv := containView(*c)
			ref := LeakedKeyStopRef{ContainmentID: c.ID, Kind: l.Kind, IdentityID: c.IdentityID, IdentityARN: c.IdentityARN, State: c.State,
				ProofState: c.ProofState, EvidenceIDs: append([]string{}, c.ProofEvidenceIDs...), StopState: cv.StopState, Scope: cv.Scope}
			if cv.Scope != nil {
				ref.Result = cv.Scope.Result
			}
			if l.Kind == "key" {
				// The newest linked key stop is the one shown.
				k := ref
				st.Stop.Key = &k
			} else {
				st.Stop.Sessions = append(st.Stop.Sessions, ref)
			}
		}
		if st.Stop.Key != nil {
			st.Stop.State = st.Stop.Key.Result
			if st.Stop.State == "" {
				st.Stop.State = st.Stop.Key.State
			}
		}
		offers, err := s.sessionOffers(tx, ws, r)
		if err != nil {
			return err
		}
		st.Stop.SessionOffers = offers
		return nil
	})
	if err != nil {
		return nil, err
	}

	// blast radius: C3 reach and C4 evidence by key.
	st.BlastRadius.State = "available"
	st.BlastRadius.EvidenceIDs, st.BlastRadius.Alerts = []string{}, []AccessKeyAlert{}
	// TENANT-EXEMPT: not a statement here: igaread reads one workspace under RLS (tenancy context for ws).
	if reach, rerr := AccessKeyReach(ctx, s.db, ws, r.AccessKeyID, igaread.ReachOptions{}); rerr == nil {
		st.BlastRadius.Reach = reach
	} else {
		msg := "reach unavailable: " + reachErrorText(rerr)
		st.BlastRadius.ReachError = &msg
		st.BlastRadius.State = "partial"
	}
	// TENANT-EXEMPT: not a statement here: GetAccessKey reads in a workspace transaction under RLS (tenancy.InWorkspaceRead).
	if d, derr := GetAccessKey(ctx, s.db, ws, r.AccessKeyID, 0); derr == nil {
		calls := d.AccessKeySummary
		st.BlastRadius.Calls, st.BlastRadius.Alerts = &calls, d.Alerts
	} else if !isGovNotFound(derr) {
		return nil, derr
	}
	// TENANT-EXEMPT: not a statement here: ListEvidenceCalls reads in a workspace transaction under RLS.
	calls, next, cerr := NewAgentEvidenceService(s.db).ListEvidenceCalls(ctx, ws, EvidenceCallsFilter{AccessKeyID: r.AccessKeyID}, "", agentEvidenceMaxListLimit)
	if cerr != nil {
		return nil, cerr
	}
	for _, c := range calls {
		st.BlastRadius.EvidenceIDs = append(st.BlastRadius.EvidenceIDs, c.EventID)
	}
	st.BlastRadius.Truncated = next != ""

	// fix and close: the rotation and its old key.
	st.Fix.State, st.Fix.Route = "not_started", "POST "+base+"/rotate"
	st.Close.State, st.Close.Refusals, st.Close.EvidenceIDs, st.Close.Route, st.Close.SecondPerson =
		"not_offered", []KeyStepRefusal{}, []string{}, "POST "+base+"/delete-old-key", true
	if r.RemediationID != nil {
		rem, err := s.remediation().Get(ctx, ws, *r.RemediationID)
		if err != nil {
			return nil, err
		}
		st.Fix.RemediationID, st.Fix.State, st.Fix.Mode, st.Fix.ModeReason, st.Fix.PendingChange = &rem.ID, rem.State, rem.Mode, rem.ModeReason, rem.PendingChangeID
		ok, err := s.remediation().OldKey(ctx, ws, *r.RemediationID)
		if err != nil {
			return nil, err
		}
		st.Fix.OldKey = ok
		st.Close.Offered, st.Close.Refusals, st.Close.PendingChangeID = ok.Delete.Offered, ok.Delete.Refusals, ok.Delete.PendingChangeID
		st.Close.EvidenceIDs = append(append(append(st.Close.EvidenceIDs, ok.NewKeyEvidence...), ok.OldKeyAfterStop...), ok.Coverage...)
		switch {
		case ok.Delete.State == "applied":
			st.Close.State = "deleted"
		case ok.Delete.State == RemStepInFlight:
			st.Close.State = "deleting"
		case ok.Delete.PendingChangeID != nil:
			st.Close.State = "awaiting_approval"
		case ok.Delete.State == "failed":
			st.Close.State = "failed"
		case ok.Delete.Offered:
			st.Close.State = "offered"
		}
	} else {
		st.Close.Refusals = append(st.Close.Refusals, KeyStepRefusal{LeakedCodeNoRotation, "Rotate the key first: the owner needs a new key before the old one is deleted."})
	}
	return v, nil
}

func reachErrorText(err error) string {
	var ie *igaread.Error
	if errors.As(err, &ie) {
		b, _ := json.Marshal(ie.Body())
		return string(b)
	}
	var ge *GovError
	if errors.As(err, &ge) {
		return ge.Code
	}
	return "the reach could not be read"
}

func isGovNotFound(err error) bool {
	var ge *GovError
	return errors.As(err, &ge) && ge.Status == http.StatusNotFound
}

/* ---------------------------------- steps ---------------------------------- */

func (s *LeakedKeyService) openRow(ctx context.Context, ws, id uuid.UUID) (*leakedKeyRow, error) {
	if err := s.require(); err != nil {
		return nil, err
	}
	r, err := s.row(ctx, ws, id)
	if err != nil {
		return nil, err
	}
	if r.State != "open" {
		return nil, govConflict(LeakedCodeClosed, "This workflow is closed.", map[string]any{"closed_reason": r.ClosedReason})
	}
	if r.IdentityID == nil {
		return nil, govConflict(LeakedCodeOwnerUnresolved, "The key's owner is no longer in the inventory.", nil)
	}
	return r, nil
}

func (s *LeakedKeyService) link(ctx context.Context, ws, id, containment, actor uuid.UUID, kind string, payload map[string]any) error {
	return tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		if err := tx.Exec(`INSERT INTO agent_leaked_key_stop (workspace_id, leaked_key_id, containment_id, kind, linked_by)
		    VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`, ws, id, containment, kind, actor).Error; err != nil {
			return err
		}
		if err := tx.Exec(`UPDATE agent_leaked_key SET updated_at = now() WHERE workspace_id = ? AND id = ?`, ws, id).Error; err != nil {
			return err
		}
		k, aid := userActor(actor)
		payload["leaked_key_id"], payload["containment_id"], payload["step"] = id, containment, kind+"_stop"
		return appendGovEvent(tx, ws, GovEventLeakedKeyStep, k, aid, govEventRefs{}, payload)
	})
}

// existingStop takes over a live containment a 409 containment_exists names.
func existingStop(err error) *uuid.UUID {
	var ge *GovError
	if !errors.As(err, &ge) || ge.Code != GovCodeContainmentExists {
		return nil
	}
	if d, ok := ge.Detail["containment_id"].(uuid.UUID); ok {
		return &d
	}
	return nil
}

// Stop is POST /leaked-keys/:id/stop: C7's key stop (deactivate the key),
// from the workflow's alert or case when it has one (the case holds it).
func (s *LeakedKeyService) Stop(ctx context.Context, ws, actor, id uuid.UUID, reason string) (*AgentContainmentView, error) {
	r, err := s.openRow(ctx, ws, id)
	if err != nil {
		return nil, err
	}
	reason = leakedReason(reason, r)
	var v *AgentContainmentView
	switch {
	case r.OriginAlertID != nil:
		v, err = s.contain().StopFrom(ctx, ws, actor, "alert", *r.OriginAlertID, StopFromRequest{Scope: StopScopeKey,
			IdentityID: r.IdentityID.String(), AccessKeyID: r.AccessKeyID, Reason: reason})
	case r.OriginCaseID != nil:
		v, err = s.contain().StopFrom(ctx, ws, actor, "case", *r.OriginCaseID, StopFromRequest{Scope: StopScopeKey,
			IdentityID: r.IdentityID.String(), AccessKeyID: r.AccessKeyID, Reason: reason})
	default:
		v, err = s.contain().Contain(ctx, ws, actor, AgentContainRequest{IdentityID: r.IdentityID.String(), Level: agentcontain.LevelKey,
			Target: r.AccessKeyID, Reason: reason})
	}
	if cid := existingStop(err); cid != nil {
		if v, err = s.contain().Get(ctx, ws, *cid); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if err := s.link(ctx, ws, id, v.ID, actor, "key", map[string]any{"access_key_id": r.AccessKeyID, "identity_id": r.IdentityID}); err != nil {
		return nil, err
	}
	return v, nil
}

// SessionsStop is POST /leaked-keys/:id/sessions-stop: a sessions_before
// stop on the owner (default) or on a role the key assumed (identity_id),
// for sessions already issued from the key.
func (s *LeakedKeyService) SessionsStop(ctx context.Context, ws, actor, id uuid.UUID, identity, reason string) (*AgentContainmentView, error) {
	r, err := s.openRow(ctx, ws, id)
	if err != nil {
		return nil, err
	}
	target := *r.IdentityID
	if raw := strings.TrimSpace(identity); raw != "" {
		pid, perr := uuid.Parse(raw)
		if perr != nil {
			return nil, GovBadParam("identity_id", "identity_id must be a uuid.")
		}
		target = pid
	}
	if target != *r.IdentityID {
		var offers []LeakedKeySessionOffer
		if err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
			var err error
			offers, err = s.sessionOffers(tx, ws, r)
			return err
		}); err != nil {
			return nil, err
		}
		ok := false
		for _, o := range offers {
			ok = ok || (o.IdentityID != nil && *o.IdentityID == target && o.Offered)
		}
		if !ok {
			return nil, govUnprocessable(LeakedCodeSessionsNotCited, "No successful AssumeRole signed by the key names that identity.", nil)
		}
	}
	reason = leakedReason(reason, r)
	req := AgentContainRequest{IdentityID: target.String(), Level: agentcontain.LevelSessionsBefore, Reason: reason,
		OriginAlertID: r.OriginAlertID, OriginCaseID: r.OriginCaseID}
	if r.OriginCaseID != nil {
		req.CaseID = r.OriginCaseID.String()
	}
	v, err := s.contain().Contain(ctx, ws, actor, req)
	if cid := existingStop(err); cid != nil {
		if v, err = s.contain().Get(ctx, ws, *cid); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if err := s.link(ctx, ws, id, v.ID, actor, "sessions_before", map[string]any{"access_key_id": r.AccessKeyID, "identity_id": target}); err != nil {
		return nil, err
	}
	return v, nil
}

func leakedReason(reason string, r *leakedKeyRow) string {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = r.Reason
	}
	return truncate("leaked key "+r.AccessKeyID+": "+reason, MaxContainReason)
}

// LeakedKeyRotateRequest is POST /leaked-keys/:id/rotate.
type LeakedKeyRotateRequest struct {
	HandoverSecretARN string `json:"handover_secret_arn"`
	Reason            string `json:"reason"`
}

// Rotate is POST /leaked-keys/:id/rotate: W8's rotate_iam_key for the
// owner (planned, not applied: its apply is tier 4 with a second person).
// The new key is delivered only through the handover secret.
func (s *LeakedKeyService) Rotate(ctx context.Context, ws, actor, id uuid.UUID, req LeakedKeyRotateRequest) (*RemediationView, error) {
	r, err := s.openRow(ctx, ws, id)
	if err != nil {
		return nil, err
	}
	if r.RemediationID != nil {
		cur, err := s.remediation().Get(ctx, ws, *r.RemediationID)
		if err != nil {
			return nil, err
		}
		if cur.State != RemediationCancelled && cur.State != RemediationFailed {
			return nil, govConflict(LeakedCodeRotationExists, "This key already has a rotation.", map[string]any{"remediation_id": cur.ID, "state": cur.State})
		}
	}
	detail := map[string]any{"access_key_id": r.AccessKeyID}
	if h := strings.TrimSpace(req.HandoverSecretARN); h != "" {
		detail["handover_secret_arn"] = h
	}
	rr := RemediationRequest{Kind: RemediationRotateIAMKey, Target: RemediationTarget{Provider: "aws", Ref: r.OwnerARN, Detail: detail},
		CaseID: r.OriginCaseID, Reason: leakedReason(req.Reason, r)}
	rem, err := s.remediation().Create(ctx, ws, actor, rr)
	if err != nil {
		return nil, err
	}
	if err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		if err := tx.Exec(`UPDATE agent_leaked_key SET remediation_id = ?, updated_at = now() WHERE workspace_id = ? AND id = ?`, rem.ID, ws, id).Error; err != nil {
			return err
		}
		k, aid := userActor(actor)
		return appendGovEvent(tx, ws, GovEventLeakedKeyStep, k, aid, govEventRefs{}, map[string]any{"leaked_key_id": id, "step": "rotate",
			"remediation_id": rem.ID, "mode": rem.Mode, "mode_reason": rem.ModeReason})
	}); err != nil {
		return nil, err
	}
	return rem, nil
}

func (s *LeakedKeyService) rotation(ctx context.Context, ws, id uuid.UUID) (*leakedKeyRow, uuid.UUID, error) {
	r, err := s.openRow(ctx, ws, id)
	if err != nil {
		return nil, uuid.Nil, err
	}
	if r.RemediationID == nil {
		return nil, uuid.Nil, govConflict(LeakedCodeNoRotation, "Plan the rotation first (POST .../rotate).", nil)
	}
	return r, *r.RemediationID, nil
}

// RotateApply is POST /leaked-keys/:id/rotate/apply: W8's apply (tier 4,
// governance:remediate now, a second person).
func (s *LeakedKeyService) RotateApply(ctx context.Context, ws, actor, id uuid.UUID, note, revision string) (*RemediationApplyResult, error) {
	_, rid, err := s.rotation(ctx, ws, id)
	if err != nil {
		return nil, err
	}
	res, err := s.remediation().ApplyRevision(ctx, ws, rid, actor, note, revision)
	if err != nil {
		return nil, err
	}
	_ = tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		k, aid := userActor(actor)
		return appendGovEvent(tx, ws, GovEventLeakedKeyStep, k, aid, govEventRefs{}, map[string]any{"leaked_key_id": id, "step": "rotate_apply",
			"remediation_id": rid, "pending_change_id": pendingID(res.PendingChange)})
	})
	return res, nil
}

// DeleteOldKey is POST /leaked-keys/:id/delete-old-key: the close, asked of
// a second person (agent_remediation_old_key.go RequestOldKeyDelete).
func (s *LeakedKeyService) DeleteOldKey(ctx context.Context, ws, actor, id uuid.UUID, reason string) (*OldKeyDeleteResult, error) {
	r, rid, err := s.rotation(ctx, ws, id)
	if err != nil {
		return nil, err
	}
	res, err := s.remediation().RequestOldKeyDelete(ctx, ws, rid, actor, leakedReason(reason, r))
	if err != nil {
		return nil, err
	}
	_ = tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		k, aid := userActor(actor)
		return appendGovEvent(tx, ws, GovEventLeakedKeyStep, k, aid, govEventRefs{}, map[string]any{"leaked_key_id": id, "step": "delete_old_key",
			"remediation_id": rid, "pending_change_id": pendingID(res.PendingChange)})
	})
	return res, nil
}

func pendingID(p *PendingChangeView) any {
	if p == nil {
		return nil
	}
	return p.ID
}

// LeakedKeyCompromise is what GET /access-keys/:key says of the flag.
type LeakedKeyCompromise struct {
	SuspectedCompromised bool       `json:"suspected_compromised"`
	LeakedKeyID          *uuid.UUID `json:"leaked_key_id"`
	State                string     `json:"state,omitempty"`
}

// KeyCompromiseTx reads a key's newest workflow (nil-safe before 310).
func KeyCompromiseTx(tx *gorm.DB, ws uuid.UUID, key string) (LeakedKeyCompromise, error) {
	out := LeakedKeyCompromise{}
	if ok, _ := KeyWorkflowStatus(tx); !ok {
		return out, nil
	}
	var rows []struct {
		ID                   uuid.UUID
		State                string
		SuspectedCompromised bool
	}
	if err := tx.Raw(`SELECT id, state, suspected_compromised FROM agent_leaked_key WHERE workspace_id = ? AND access_key_id = ?
	    ORDER BY (state = 'open') DESC, created_at DESC LIMIT 1`, ws, key).Scan(&rows).Error; err != nil {
		return out, err
	}
	if len(rows) == 1 {
		out = LeakedKeyCompromise{SuspectedCompromised: rows[0].SuspectedCompromised, LeakedKeyID: &rows[0].ID, State: rows[0].State}
	}
	return out, nil
}
