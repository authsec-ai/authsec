package services

import (
	"context"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentcontain"
	"github.com/authsec-ai/authsec/internal/tenancy"
)

// Stops from an alert or a case (SPEC-authsec-iga-backend §7.3, SecOps C7):
//
//	GET  /api/iga/v1/agent-runtime/alerts/:id/stop-scopes   the scopes offered, prefilled
//	POST /api/iga/v1/agent-runtime/alerts/:id/stops          {scope, identity_id?, access_key_id?, reason}
//	GET  /api/iga/v1/agent-runtime/cases/:id/stop-scopes
//	POST /api/iga/v1/agent-runtime/cases/:id/stops           {scope, identity_id?, access_key_id?, reason}
//
// The scope is always chosen explicitly: key (deactivate one access key),
// sessions_before (revoke the identity's sessions issued before the stop's
// request time T) or identity (deny the role; "role" is accepted as its
// name). Nothing is defaulted: a request without a scope is 400
// scope_required. What the scope acts on is prefilled from the alert's (or
// the case's alerts') identity, access keys and sessions, and must be one of
// them: a stop from an alert never reaches beyond what the alert cites (use
// POST /containments for anything else). The stop is then an ordinary
// containment (the same preview, refusals, tiers and holds) that records
// where it came from (origin_alert_id / origin_case_id); a stop from a case,
// or from an alert in an open case, is held by that case.
//
// DECISION C7-5: T of sessions_before is the stop's own request time, as for
// every sessions_before stop (R2-12: never earlier than the request); it is
// not chosen by the caller. The options show the sessions the evidence cites
// and their issue times.
// DECISION C7-6: an alert whose principal the inventory does not hold
// (subject_label unresolved) offers no scope: AuthSec has no identity to
// attach a stop to (409 stop_subject_unresolved).

// Stop scopes (§7.3).
const (
	StopScopeKey            = "key"
	StopScopeSessionsBefore = "sessions_before"
	StopScopeIdentity       = "identity"
	stopScopeRoleAlias      = "role"
)

// Error codes.
const (
	GovCodeStopScopeRequired   = "scope_required"
	GovCodeStopSubjectUnknown  = "stop_subject_unresolved"
	GovCodeStopIdentityChoose  = "identity_required"
	GovCodeStopKeyChoose       = "access_key_required"
	GovCodeStopKeyNotCited     = "access_key_not_cited"
	GovCodeStopIdentityNotCite = "identity_not_cited"
)

// maxStopAlerts bounds the alerts a case's stop options read.
const maxStopAlerts = 200

// StopFromRequest is POST /alerts/:id/stops and /cases/:id/stops.
type StopFromRequest struct {
	Scope       string `json:"scope"`
	IdentityID  string `json:"identity_id"`
	AccessKeyID string `json:"access_key_id"`
	Reason      string `json:"reason"`
}

// StopScopeOption is one scope offered for one identity.
type StopScopeOption struct {
	Scope       string    `json:"scope"`
	Level       string    `json:"level"`
	Operation   string    `json:"operation"`
	IdentityID  uuid.UUID `json:"identity_id"`
	IdentityARN string    `json:"identity_arn"`
	// AccessKeyIDs are the long-term keys the evidence cites (key scope);
	// one of them is named in the request.
	AccessKeyIDs []string `json:"access_key_ids,omitempty"`
	// Sessions are the session keys the evidence cites (sessions_before).
	Sessions []string `json:"sessions,omitempty"`
	// IssuedBefore says what T will be (sessions_before).
	IssuedBefore string                 `json:"issued_before,omitempty"`
	Offered      bool                   `json:"offered"`
	Refusals     []agentcontain.Refusal `json:"refusals"`
	// PairWith names the scope that covers what this one does not (a key
	// stop leaves sessions already issued from the key valid).
	PairWith         []string `json:"pair_with,omitempty"`
	VerifiedBy       string   `json:"verified_by"`
	NotCovered       string   `json:"not_covered"`
	NeedsWide        bool     `json:"needs_emergency"`
	InconclusiveWhen string   `json:"inconclusive_when"`
	// MissingPermission is the permission the person reading lacks to take
	// this option ("" none), as POST .../stops decides it. The controller
	// sets it; absent when the caller is not a workspace member.
	MissingPermission *string `json:"missing_permission,omitempty"`
}

// StopScopes is GET .../stop-scopes.
type StopScopes struct {
	FromKind string     `json:"from_kind"` // alert | case
	FromID   uuid.UUID  `json:"from_id"`
	CaseID   *uuid.UUID `json:"case_id"`
	// AlertIDs are the alerts the options are drawn from.
	AlertIDs []uuid.UUID        `json:"alert_ids"`
	Options  []StopScopeOption  `json:"options"`
	Unknown  []StopScopeUnknown `json:"unresolved"`
}

// StopScopeUnknown is a cited principal the inventory does not hold: AlertID
// is the alert that cites it, or EventRef the call a person opened the case on.
type StopScopeUnknown struct {
	AlertID      *uuid.UUID `json:"alert_id"`
	EventRef     *uuid.UUID `json:"event_ref,omitempty"`
	PrincipalARN string     `json:"principal_arn"`
	AccessKeyID  string     `json:"access_key_id,omitempty"`
}

// stopSource is what an alert or a case cites, per identity.
type stopSource struct {
	kind     string
	id       uuid.UUID
	caseID   *uuid.UUID
	alertIDs []uuid.UUID
	// per identity id: its keys and sessions cited.
	keys     map[uuid.UUID]map[string]bool
	sessions map[uuid.UUID]map[string]bool
	unknown  []StopScopeUnknown
}

type stopAlertRow struct {
	ID            uuid.UUID
	IdentityID    uuid.UUID
	SubjectLabel  string
	PrincipalARN  string
	AccessKeyID   string
	AccessKeyIDs  pq.StringArray `gorm:"type:text[]"`
	SessionKey    string
	CaseID        *uuid.UUID
	CaseState     *string
	IdentityKnown bool
}

const stopAlertSelect = `SELECT a.id, a.identity_id, a.subject_label, a.principal_arn, a.access_key_id, a.access_key_ids, a.session_key,
	       ca.case_id, c.state AS case_state,
	       EXISTS (SELECT 1 FROM cloud_identity i WHERE i.workspace_id = a.workspace_id AND i.id = a.identity_id) AS identity_known
	  FROM agent_alert a
	  LEFT JOIN agent_case_alert ca ON ca.workspace_id = a.workspace_id AND ca.alert_id = a.id
	  LEFT JOIN agent_case c ON c.workspace_id = ca.workspace_id AND c.id = ca.case_id`

// readStopSource reads an alert (kind alert) or a case's alerts (kind case)
// of ws under RLS; another workspace's alert or case is 404.
func (s *AgentContain) readStopSource(ctx context.Context, ws uuid.UUID, kind string, id uuid.UUID) (*stopSource, error) {
	// TENANT-EXEMPT: the alert schema check reads the Postgres catalog only.
	if ok, why := AgentAlertsStatus(s.db); !ok {
		return nil, govErr(http.StatusServiceUnavailable, GovCodeContainUnavailable, "Alerts are not available on this server.", map[string]any{"reason": why})
	}
	src := &stopSource{kind: kind, id: id, keys: map[uuid.UUID]map[string]bool{}, sessions: map[uuid.UUID]map[string]bool{}}
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		var rows []stopAlertRow
		switch kind {
		case "alert":
			if err := tx.Raw(stopAlertSelect+` WHERE a.workspace_id = ? AND a.id = ?`, ws, id).Scan(&rows).Error; err != nil {
				return err
			}
			if len(rows) == 0 {
				return GovNotFound()
			}
			if rows[0].CaseID != nil && rows[0].CaseState != nil && *rows[0].CaseState == "open" {
				src.caseID = rows[0].CaseID
			}
		default:
			// TENANT-EXEMPT: the case schema check reads the Postgres catalog only.
			if ok, why := AgentCasesStatus(s.db); !ok {
				return govErr(http.StatusServiceUnavailable, GovCodeContainUnavailable, "Cases are not available on this server.", map[string]any{"reason": why})
			}
			if _, err := getAgentCase(tx, ws, id); err != nil {
				return err
			}
			if err := tx.Raw(stopAlertSelect+` WHERE a.workspace_id = ? AND ca.case_id = ? ORDER BY a.created_at, a.id LIMIT ?`,
				ws, id, maxStopAlerts).Scan(&rows).Error; err != nil {
				return err
			}
			calls, err := readAgentCasePinnedCalls(tx, ws, id)
			if err != nil {
				return err
			}
			src.addCalls(calls)
			cid := id
			src.caseID = &cid
		}
		for _, r := range rows {
			src.alertIDs = append(src.alertIDs, r.ID)
			if !r.IdentityKnown || r.SubjectLabel == "unresolved" {
				alert := r.ID
				src.unknown = append(src.unknown, StopScopeUnknown{AlertID: &alert, PrincipalARN: r.PrincipalARN, AccessKeyID: r.AccessKeyID})
				continue
			}
			if src.keys[r.IdentityID] == nil {
				src.keys[r.IdentityID], src.sessions[r.IdentityID] = map[string]bool{}, map[string]bool{}
			}
			for _, k := range append([]string{r.AccessKeyID}, r.AccessKeyIDs...) {
				if strings.HasPrefix(k, "AKIA") {
					src.keys[r.IdentityID][k] = true
				}
			}
			if strings.HasPrefix(r.SessionKey, "key:ASIA") || strings.HasPrefix(r.SessionKey, "sess:") {
				src.sessions[r.IdentityID][r.SessionKey] = true
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return src, nil
}

func stopSortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// identities of a source, in a stable order.
func (src *stopSource) identities() []uuid.UUID {
	out := make([]uuid.UUID, 0, len(src.keys))
	for id := range src.keys {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// normaliseStopScope maps a requested scope to its level ("" when unknown).
func normaliseStopScope(scope string) string {
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case StopScopeKey:
		return agentcontain.LevelKey
	case StopScopeSessionsBefore:
		return agentcontain.LevelSessionsBefore
	case StopScopeIdentity, stopScopeRoleAlias:
		return agentcontain.LevelIdentity
	}
	return ""
}

// stopScopeOptions computes the options for every identity the source cites:
// the preview of each scope's level, prefilled (the first cited key).
func (s *AgentContain) stopScopeOptions(ctx context.Context, ws uuid.UUID, src *stopSource) ([]StopScopeOption, error) {
	var out []StopScopeOption
	now := s.now().UTC().Truncate(time.Second)
	for _, id := range src.identities() {
		keys := stopSortedKeys(src.keys[id])
		sessions := stopSortedKeys(src.sessions[id])
		target := ""
		if len(keys) > 0 {
			target = keys[0]
		}
		p, _, err := s.preview(ctx, ws, id.String(), nil, target, uuid.Nil)
		if err != nil {
			return nil, err
		}
		for _, sc := range []string{StopScopeKey, StopScopeSessionsBefore, StopScopeIdentity} {
			level := normaliseStopScope(sc)
			o := StopScopeOption{Scope: sc, Level: level, IdentityID: id, IdentityARN: p.Subject.ARN, Refusals: []agentcontain.Refusal{}}
			r := AgentContainment{Level: level, Target: target, IdentityARN: p.Subject.ARN, CreatedAt: now, ProofEvidenceIDs: pq.StringArray{}}
			if v := stopScopeOf(r); v != nil {
				o.Operation, o.VerifiedBy, o.NotCovered = v.Operation, v.VerifiedWhen, v.NotCovered
			}
			if opt := p.Level(level); opt != nil {
				o.Offered = opt.Offered
				o.Refusals = append(o.Refusals, opt.Refusals...)
			}
			switch level {
			case agentcontain.LevelKey:
				o.AccessKeyIDs = keys
				o.PairWith = []string{StopScopeSessionsBefore}
				o.InconclusiveWhen = "The read-back of the key fails, or CloudTrail is not received for the account."
				if len(keys) == 0 {
					o.Offered = false
					o.Refusals = append(o.Refusals, agentcontain.Refusal{Code: agentcontain.RefuseNoAccessKey,
						Message: "The evidence cites no long-term access key (AKIA...) of this identity."})
				}
			case agentcontain.LevelSessionsBefore:
				o.Sessions = sessions
				o.IssuedBefore = "the stop's request time"
				o.InconclusiveWhen = "No session issued before that time acts before token_expiry_at."
			case agentcontain.LevelIdentity:
				o.NeedsWide = true
				o.InconclusiveWhen = "No call by the identity is seen within a day of the stop."
			}
			out = append(out, o)
		}
	}
	return out, nil
}

// StopScopesFor is GET /alerts/:id/stop-scopes (kind alert) and
// /cases/:id/stop-scopes (kind case).
func (s *AgentContain) StopScopesFor(ctx context.Context, ws uuid.UUID, kind string, id uuid.UUID) (*StopScopes, error) {
	// TENANT-EXEMPT: the 151 schema check reads the Postgres catalog only.
	if err := RequireAgentContain(s.db); err != nil {
		return nil, err
	}
	src, err := s.readStopSource(ctx, ws, kind, id)
	if err != nil {
		return nil, err
	}
	opts, err := s.stopScopeOptions(ctx, ws, src)
	if err != nil {
		return nil, err
	}
	if opts == nil {
		opts = []StopScopeOption{}
	}
	out := &StopScopes{FromKind: kind, FromID: id, CaseID: src.caseID, AlertIDs: src.alertIDs, Options: opts, Unknown: src.unknown}
	if out.AlertIDs == nil {
		out.AlertIDs = []uuid.UUID{}
	}
	if out.Unknown == nil {
		out.Unknown = []StopScopeUnknown{}
	}
	return out, nil
}

// StopLevelOf is the level a stop request names (for the controller's tier
// check), "" when none.
func StopLevelOf(req StopFromRequest) string { return normaliseStopScope(req.Scope) }

// StopFrom is POST /alerts/:id/stops (kind alert) and /cases/:id/stops (kind
// case): the scope chosen explicitly, what it acts on prefilled from (and
// limited to) what the alert or case cites.
func (s *AgentContain) StopFrom(ctx context.Context, ws, actor uuid.UUID, kind string, id uuid.UUID, req StopFromRequest) (*AgentContainmentView, error) {
	// TENANT-EXEMPT: the 151 schema check reads the Postgres catalog only.
	if err := RequireAgentContain(s.db); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Scope) == "" {
		return nil, govErr(http.StatusBadRequest, GovCodeStopScopeRequired,
			"Choose the stop's scope explicitly: key, sessions_before or identity.", map[string]any{"field": "scope",
				"scopes": []string{StopScopeKey, StopScopeSessionsBefore, StopScopeIdentity}})
	}
	level := normaliseStopScope(req.Scope)
	if level == "" {
		return nil, GovBadParam("scope", "scope must be key, sessions_before or identity (role).")
	}
	src, err := s.readStopSource(ctx, ws, kind, id)
	if err != nil {
		return nil, err
	}
	ids := src.identities()
	if len(ids) == 0 {
		return nil, govConflict(GovCodeStopSubjectUnknown, "No principal this "+kind+" cites is in the inventory: there is no identity to stop.",
			map[string]any{"unresolved": src.unknown})
	}
	var identity uuid.UUID
	if raw := strings.TrimSpace(req.IdentityID); raw != "" {
		pid, perr := uuid.Parse(raw)
		if perr != nil {
			return nil, GovBadParam("identity_id", "identity_id must be a uuid.")
		}
		if src.keys[pid] == nil {
			return nil, govUnprocessable(GovCodeStopIdentityNotCite, "That identity is not one this "+kind+" cites.",
				map[string]any{"identity_ids": ids})
		}
		identity = pid
	} else if len(ids) == 1 && len(src.unknown) == 0 {
		identity = ids[0]
	} else if len(ids) == 1 {
		// Another caller cited here has no identity in the inventory (an
		// anonymous one never has): the stop must not fall on the one that has.
		return nil, govUnprocessable(GovCodeStopIdentityChoose, "This "+kind+" also cites a caller with no identity to stop: name the identity to stop (identity_id).",
			map[string]any{"identity_ids": ids, "unresolved": src.unknown})
	} else {
		return nil, govUnprocessable(GovCodeStopIdentityChoose, "This "+kind+" cites several identities: name one (identity_id).",
			map[string]any{"identity_ids": ids})
	}
	target := ""
	if level == agentcontain.LevelKey {
		keys := stopSortedKeys(src.keys[identity])
		k := strings.TrimSpace(req.AccessKeyID)
		switch {
		case k != "" && !src.keys[identity][k]:
			return nil, govUnprocessable(GovCodeStopKeyNotCited, "That access key is not one this "+kind+" cites for the identity.",
				map[string]any{"access_key_ids": keys})
		case k != "":
			target = k
		case len(keys) == 1:
			target = keys[0]
		default:
			return nil, govUnprocessable(GovCodeStopKeyChoose, "Name the access key to stop (access_key_id).", map[string]any{"access_key_ids": keys})
		}
	}
	creq := AgentContainRequest{IdentityID: identity.String(), Level: level, Reason: req.Reason, Target: target}
	if src.caseID != nil {
		creq.CaseID = src.caseID.String()
	}
	if kind == "alert" {
		aid := id
		creq.OriginAlertID = &aid
	} else {
		cid := id
		creq.OriginCaseID = &cid
	}
	v, err := s.Contain(ctx, ws, actor, creq)
	if err != nil {
		return nil, err
	}
	if err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		kindActor, aid := userActor(actor)
		return appendGovEvent(tx, ws, GovEventContainmentFromSource, kindActor, aid, govEventRefs{}, map[string]any{
			"containment_id": v.ID, "from_kind": kind, "from_id": id, "scope": req.Scope, "level": level, "identity_id": identity,
			"access_key_id": target, "alert_ids": src.alertIDs})
	}); err != nil {
		return nil, err
	}
	out := containView(v.AgentContainment)
	return &out, nil
}

// GovEventContainmentFromSource records a stop started from an alert or case.
const GovEventContainmentFromSource = "containment.started_from"

func init() {
	GovEventVocabulary = append(GovEventVocabulary,
		GovEventKind{GovEventContainmentFromSource, GovCatAgentContainment, GovObjContainment, "A stop was started from an alert or a case with its scope chosen explicitly (key, sessions before T, or identity), on an identity and key the alert or case cites."})
}
