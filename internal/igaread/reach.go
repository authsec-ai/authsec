package igaread

// GET /api/iga/v1/identities/:id/reach (SPEC-authsec-iga-backend.md §6.3,
// C3): for one AWS principal -- a role, a user, or an access key (resolved to
// its user) -- the resources its CONFIGURED paths reach, each with the
// allowed actions and their class (internal/awsactions: read, write, delete,
// permissions, credentials, unknown), whether the resource is a crown jewel
// and how sensitive it is, and every path that reaches it.
//
// A path is configured, never proven (DECISION C3-9): the response's claim
// is "configured_path", and what is not evaluated is stated as limitations
// (conditions, resource policies, SCPs, session policies). What IS collected
// is kept on every path: the statement's Condition (verbatim), the explicit
// Deny statements of the principal and its groups that cover the path, and
// the principal's permissions boundary. A path an unconditional explicit Deny
// covers entirely is still listed, with state denied; one outside the
// boundary, with state outside_boundary.
//
// The walk (C3-10):
//
//	the identity and, for a user, its groups (member_of, live)
//	-> the roles it may assume, transitively, up to assume_hops (default 2,
//	   ceiling DefaultGraphBudgets.AssumeHops), through can_assume:
//	     a trust naming the principal (or an external principal resolved to
//	     it), followed as the graph follows it -- the caller's own
//	     sts:AssumeRole is not evaluated (caller_permission_not_evaluated);
//	     a trust naming the principal's ACCOUNT (or any AWS principal),
//	     followed only when one of the principal's own Allow statements
//	     covers sts:AssumeRole on the role's ARN -- the account trust
//	     delegates the decision to that policy.
//	-> every Allow grant of each principal and its groups -> each statement's
//	   positive targets. An exact ARN is one resource; a selector (arn:aws:s3:::*,
//	   *) is one row of its own AND every classified resource AuthSec knows
//	   (cloud_resource: crown jewel, sensitivity med/high, a data category, a
//	   person's or a tag's classification) that it matches and that no
//	   NotResource of the statement excludes.
//
// Actions are classified as they apply to the resource's service: s3:* on a
// bucket is S3's actions, never IAM's; a NotAction statement is "everything of
// the service except" (awsactions.ClassifyExcept).
//
// Budgets (fail closed, like the graph reads): at most
// DefaultGraphBudgets.Nodes principals, ReachRowCap resources and
// ReachPathsPerRow paths per resource; a level is not started with less than
// graphReserve of the request budget left. A bound budget is truncated
// {bound_by}, never a silent cut. Everything runs in the request's one
// snapshot under row-level security for the token's workspace: another
// workspace's identity is 404.

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/awsactions"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
)

// Reach limits.
const (
	ReachRowCap           = 1000
	ReachPathsPerRow      = 5
	ReachKnownResourceCap = 5000
)

// ReachClaim is what every reach response claims: a configured path.
const ReachClaim = "configured_path"

// ReachClaimText says so in words.
const ReachClaimText = "Each resource is reached by a configured path: what the identity's policies, its groups' " +
	"and the roles it may assume declare. It is not proven access: conditions, resource policies, " +
	"session policies and service control policies are not evaluated."

// Path and row states.
const (
	ReachConfigured      = "configured"
	ReachDenied          = "denied"
	ReachOutsideBoundary = "outside_boundary"
	// ReachRestricted: every path is denied or outside the boundary, not all
	// the same way.
	ReachRestricted = "restricted"
)

// ReachOptions are the walk's parameters.
type ReachOptions struct {
	// AssumeHops bounds the role chain (0: DefaultAssumeHops; capped at
	// DefaultGraphBudgets.AssumeHops).
	AssumeHops int
}

// ReachView is the data of GET /identities/:id/reach.
type ReachView struct {
	Identity    IdentityHeader    `json:"identity"`
	AccessKey   *ReachAccessKey   `json:"access_key"`
	Claim       string            `json:"claim"`
	ClaimText   string            `json:"claim_text"`
	AssumeHops  int               `json:"assume_hops"`
	Principals  []ReachPrincipal  `json:"principals"`
	Resources   []ReachResource   `json:"resources"`
	Summary     ReachSummary      `json:"summary"`
	Truncated   *ReachTruncated   `json:"truncated"`
	Limitations []ReachLimitation `json:"limitations"`
}

// ReachAccessKey is the key a reach was asked for by.
type ReachAccessKey struct {
	ID         string `json:"id"`
	Lifecycle  string `json:"lifecycle"`
	LastUsedAt any    `json:"last_used_at"`
}

// ReachPrincipal is one identity the walk acts as: the root, or a role it may
// assume (depth = assume hops from the root).
type ReachPrincipal struct {
	Ref     string      `json:"ref"`
	Name    string      `json:"name"`
	Kind    string      `json:"kind"`
	ARN     string      `json:"arn"`
	Account string      `json:"account"`
	Depth   int         `json:"depth"`
	Path    []ReachStep `json:"path"`
	// Groups are the user's live groups whose grants it holds.
	Groups []ReachGroup `json:"groups"`
	// Boundary names the principal's permissions boundary, if any.
	Boundary *ReachPolicyRef `json:"boundary"`
}

// ReachGroup is one group a user is a live member of.
type ReachGroup struct {
	Ref   string `json:"ref"`
	Name  string `json:"name"`
	Claim string `json:"claim"`
}

// ReachStep is one hop of a principal chain: the start, or a can_assume.
type ReachStep struct {
	Ref   string `json:"ref"`
	Name  string `json:"name"`
	Kind  string `json:"kind"`
	Edge  string `json:"edge"` // start | can_assume
	Claim string `json:"claim,omitempty"`
	// Mechanism is the trust's (sts_assume_role, oidc_federation, ...).
	Mechanism string `json:"mechanism,omitempty"`
	// Via says what the trust names: the principal, an external principal
	// resolved to it, or its account (then PermittedBy is the principal's
	// statement allowing sts:AssumeRole on the role).
	Via         string `json:"via,omitempty"`
	PermittedBy string `json:"permitted_by,omitempty"`
}

// ReachPolicyRef names a policy.
type ReachPolicyRef struct {
	Ref  string `json:"ref"`
	Name string `json:"name"`
	Kind string `json:"kind"`
}

// ReachClassification is a resource's classification (cloud_resource, 179/260).
type ReachClassification struct {
	CrownJewel        bool   `json:"crown_jewel"`
	Sensitivity       string `json:"sensitivity"`
	SensitivitySource string `json:"sensitivity_source"`
	DataCategory      string `json:"data_category"`
	Residency         string `json:"residency"`
}

// ReachAction is one allowed action (as the statement wrote it, or
// "NotAction:<list>") and its class.
type ReachAction struct {
	Action string           `json:"action"`
	Class  awsactions.Class `json:"class"`
	Source string           `json:"source"`
}

// ReachResource is one resource reached.
type ReachResource struct {
	// Ref is the canonical resource node, when one exists (a resource known
	// only from cloud_resource and reached through a selector has none).
	Ref      *string `json:"ref"`
	Text     string  `json:"text"`
	Kind     string  `json:"kind"`
	Service  string  `json:"service"`
	Account  string  `json:"account"`
	Selector bool    `json:"selector"`
	// MatchedBy is exact (a statement names it) or selector (a statement's
	// selector matches it; Selectors lists which).
	MatchedBy      string               `json:"matched_by"`
	Selectors      []string             `json:"selectors,omitempty"`
	Classification *ReachClassification `json:"classification"`
	// Class is the highest class of the allowed actions; Highlight is true
	// for write, delete, permissions and credentials.
	Class       awsactions.Class         `json:"class"`
	Highlight   bool                     `json:"highlight"`
	ClassCounts map[awsactions.Class]int `json:"class_counts"`
	Actions     []ReachAction            `json:"actions"`
	State       string                   `json:"state"`
	Conditional bool                     `json:"conditional"`
	Paths       []ReachPath              `json:"paths"`
	PathsMore   int                      `json:"paths_more"`
}

// ReachPath is one configured path to a resource: the principal chain, the
// grant, and what restricts it.
type ReachPath struct {
	Principal string         `json:"principal"`
	Steps     []ReachStep    `json:"steps"`
	ViaGroup  *ReachGroup    `json:"via_group"`
	Grant     string         `json:"grant"`
	Policy    ReachPolicyRef `json:"policy"`
	Statement ReachStatement `json:"statement"`
	Actions   []ReachAction  `json:"actions"`
	State     string         `json:"state"`
	Denies    []ReachDeny    `json:"denies"`
	Boundary  *ReachBoundary `json:"boundary"`
	Target    string         `json:"target"`
}

// ReachStatement is the Allow statement of a path; Condition is verbatim
// (recorded, never evaluated).
type ReachStatement struct {
	Ref         string          `json:"ref"`
	Sid         string          `json:"sid"`
	Index       *int            `json:"index"`
	Conditional bool            `json:"conditional"`
	Negated     bool            `json:"negated"`
	Condition   json.RawMessage `json:"condition"`
}

// ReachDeny is an explicit Deny of the acting principal or its groups that
// covers the path: all of its actions, or some; conditional when it has a
// Condition (then it may not apply).
type ReachDeny struct {
	Statement   string         `json:"statement"`
	Policy      ReachPolicyRef `json:"policy"`
	Covers      string         `json:"covers"` // all | some
	Conditional bool           `json:"conditional"`
}

// ReachBoundary is the acting principal's boundary against the path:
// inside (every action), partly, outside (none), or unknown when none of its
// statements were read: it still limits the path, but not how is known.
type ReachBoundary struct {
	Policy ReachPolicyRef `json:"policy"`
	Allows string         `json:"allows"` // inside | partly | outside | unknown
}

// ReachSummary counts the rows.
type ReachSummary struct {
	Resources       int                      `json:"resources"`
	CrownJewels     int                      `json:"crown_jewels"`
	Highlighted     int                      `json:"highlighted"`
	ByClass         map[awsactions.Class]int `json:"by_class"`
	Denied          int                      `json:"denied"`
	OutsideBoundary int                      `json:"outside_boundary"`
	Restricted      int                      `json:"restricted"`
}

// ReachTruncated names the budget that bound.
type ReachTruncated struct {
	BoundBy string `json:"bound_by"` // assume_hops | nodes | resources | time
}

// ReachLimitation is a limitation every row carries.
type ReachLimitation struct {
	Code string `json:"code"`
	Text string `json:"text"`
}

// reachLimitations are stated on every response (DECISION C3-9).
var reachLimitations = []ReachLimitation{
	{LimConditionsNotEvaluated, "Statement conditions are recorded on each path, never evaluated: a conditional path may not apply."},
	{"resource_policies_not_evaluated", "Resource-based policies (bucket, key, queue, topic policies) are not evaluated: they can allow more or deny a path."},
	{LimOrganizationsNotCollected, "Service control policies are not collected: an SCP can deny a configured path."},
	{"session_policies_not_evaluated", "Session policies and session tags of an assumed role are not evaluated."},
	{LimCallerPermissionNotEvaluated, "A trust that names the principal is followed without evaluating the principal's own sts:AssumeRole permission (needed across accounts)."},
	{"selector_known_resources_only", "A selector (a wildcard Resource) is matched against the resources AuthSec knows -- named by a statement or tagged -- and listed as a row of its own."},
}

/* -------------------------------- entry points ----------------------------- */

var accessKeyIDPattern = regexp.MustCompile(`^(AKIA|ASIA)[A-Z0-9]{16}$`)

// IdentityReach serves GET /identities/:id/reach: :id is an identity ref or
// id, or an AWS access key id (resolved to its identity). Parameters: rev,
// assume_hops (1..DefaultGraphBudgets.AssumeHops).
func (r *Reader) IdentityReach(ctx context.Context, rawID string, vals url.Values) (any, error) {
	rev, perr := idetailParams(vals, "rev", "assume_hops")
	if perr != nil {
		return nil, perr
	}
	opts := ReachOptions{}
	if v := vals.Get("assume_hops"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > DefaultGraphBudgets.AssumeHops {
			return nil, InvalidParameter("assume_hops", "assume_hops must be 0 to "+strconv.Itoa(DefaultGraphBudgets.AssumeHops))
		}
		if n == 0 {
			n = -1 // 0 asked explicitly: the identity alone
		}
		opts.AssumeHops = n
	}
	var out Envelope
	err := r.Read(ctx, Pin{Rev: rev}, func(q *Query) error {
		view, err := reachOf(q, rawID, opts)
		if err != nil {
			return err
		}
		meta := IdentityTabMeta{DetailMeta: NewDetailMeta(q)}
		accts, err := q.LoadAccounts()
		if err != nil {
			return err
		}
		ident, err := idetailLoadIdentity(q, mustParseRef(view.Identity.Ref))
		if err != nil {
			return err
		}
		if meta.Coverage, err = idetailCoverage(q, accts, idetailSupportPairs, []any{q.WS, ident.ID},
			idetailPermissionSurfaces(ident.AccountKind)); err != nil {
			return err
		}
		out = Envelope{Data: view, Meta: meta}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ReachFor is the Go API (C5 attacker reach, C6 exposures): the reach of one
// identity of workspace ws, in its own snapshot under row-level security for
// ws. A ctx that already carries another workspace is refused. NotFound when
// the identity is not an AWS identity of ws.
func (r *Reader) ReachFor(ctx context.Context, ws, identityID uuid.UUID, opts ReachOptions) (*ReachView, error) {
	return r.reachFor(ctx, ws, identityID.String(), opts)
}

// ReachForAccessKey is ReachFor for an AWS access key id (AKIA...): the key's
// identity, with the key on the view. A key AuthSec has not inventoried (an
// ASIA session key, another account's key) is NotFound.
func (r *Reader) ReachForAccessKey(ctx context.Context, ws uuid.UUID, keyID string, opts ReachOptions) (*ReachView, error) {
	if !accessKeyIDPattern.MatchString(keyID) {
		return nil, NotFound()
	}
	return r.reachFor(ctx, ws, keyID, opts)
}

func (r *Reader) reachFor(ctx context.Context, ws uuid.UUID, raw string, opts ReachOptions) (*ReachView, error) {
	if ws == uuid.Nil {
		return nil, Unauthenticated()
	}
	if tc, err := tenancy.FromContext(ctx); err == nil {
		if tc.WorkspaceID != ws {
			return nil, errors.New("igaread: reach asked for a workspace other than the context's")
		}
	} else {
		ctx = tenancy.WithContext(ctx, tenancy.Context{WorkspaceID: ws, PrincipalKind: "service"})
	}
	var out *ReachView
	err := r.Read(ctx, Pin{}, func(q *Query) error {
		v, err := reachOf(q, raw, opts)
		out = v
		return err
	})
	return out, err
}

func mustParseRef(ref string) uuid.UUID {
	_, id, _ := strings.Cut(ref, ":")
	u, _ := uuid.Parse(id)
	return u
}

/* ---------------------------------- walk ----------------------------------- */

type reachStmt struct {
	ID           uuid.UUID
	Holder       uuid.UUID
	GrantID      uuid.UUID
	Effect       string
	Kind         string // assignment kind (deny/boundary rows)
	State        string // of the grant or assignment: current, or stale when the last scan didn't confirm it
	Sid          string
	Index        *int
	Conditional  bool
	Negated      bool
	NativeRights json.RawMessage
	PolicyID     uuid.UUID
	PolicyName   string
	PolicyKind   string

	actions, notActions []string
	condition           json.RawMessage
	pos, neg            []reachTarget
}

type reachTarget struct {
	EntitlementID uuid.UUID
	ResourceID    uuid.UUID
	Mode          string
	Text          string
	Kind          string
}

type reachNode struct {
	ReachPrincipal
	id       uuid.UUID
	groups   []uuid.UUID
	allows   []*reachStmt // own and groups' Allow grants
	denies   []*reachStmt // own and groups' Deny statements
	boundary []*reachStmt // own boundary's Allow statements
	// boundaryDenies are its Deny statements; boundaryUnread: none of its
	// statements is on record (AWS wouldn't show its document).
	boundaryDenies []*reachStmt
	boundaryUnread bool
	boundaryID     uuid.UUID
}

func reachOf(q *Query, raw string, opts ReachOptions) (*ReachView, error) {
	if !q.Published() {
		return nil, NotFound()
	}
	view := &ReachView{Claim: ReachClaim, ClaimText: ReachClaimText, Principals: []ReachPrincipal{},
		Resources: []ReachResource{}, Limitations: reachLimitations,
		Summary: ReachSummary{ByClass: map[awsactions.Class]int{}}}

	var rootID uuid.UUID
	if accessKeyIDPattern.MatchString(strings.TrimSpace(raw)) {
		var keys []struct {
			IdentityAccountID uuid.UUID
			Lifecycle         string
			LastUsedAt        *time.Time
		}
		if err := q.DB().Raw(`SELECT identity_account_id, lifecycle, last_used_at FROM iga_credentials
		        WHERE workspace_id = ? AND provider = 'aws' AND key_identifier = ?
		        ORDER BY (lifecycle = 'active') DESC, last_seen_at DESC LIMIT 1`, q.WS, strings.TrimSpace(raw)).Scan(&keys).Error; err != nil {
			return nil, err
		}
		if len(keys) == 0 {
			return nil, NotFound()
		}
		rootID = keys[0].IdentityAccountID
		view.AccessKey = &ReachAccessKey{ID: strings.TrimSpace(raw), Lifecycle: keys[0].Lifecycle, LastUsedAt: TS(keys[0].LastUsedAt)}
	} else {
		id, nerr := RouteID(RefIdentity, raw)
		if nerr != nil {
			return nil, nerr
		}
		rootID = id
	}
	ident, err := idetailLoadIdentity(q, rootID)
	if err != nil {
		return nil, err
	}
	if ident == nil {
		return nil, NotFound()
	}
	view.Identity = ident.header()

	hops := DefaultAssumeHops
	switch {
	case opts.AssumeHops < 0:
		hops = 0
	case opts.AssumeHops > 0:
		hops = opts.AssumeHops
	}
	if hops > DefaultGraphBudgets.AssumeHops {
		hops = DefaultGraphBudgets.AssumeHops
	}
	view.AssumeHops = hops
	reserve := graphReserve(q.Remaining())
	truncate := func(by string) {
		if view.Truncated == nil {
			view.Truncated = &ReachTruncated{BoundBy: by}
		}
	}

	root := &reachNode{id: ident.ID, ReachPrincipal: ReachPrincipal{Ref: R(RefIdentity, ident.ID), Name: ident.DisplayName,
		Kind: ident.AccountKind, ARN: NativeOfKey(ident.SourceKey), Account: ident.AccountID}}
	root.Path = []ReachStep{{Ref: root.Ref, Name: root.Name, Kind: root.Kind, Edge: "start"}}
	nodes := []*reachNode{root}
	seen := map[uuid.UUID]bool{root.id: true}
	frontier := []*reachNode{root}
	for depth := 0; ; depth++ {
		if err := reachLoadAccess(q, frontier); err != nil {
			return nil, err
		}
		if depth >= hops || len(frontier) == 0 {
			if len(frontier) > 0 && hops > 0 {
				more, err := reachMoreAssumable(q, frontier, seen)
				if err != nil {
					return nil, err
				}
				if more {
					truncate(GraphBoundAssumeHops)
				}
			}
			break
		}
		if q.Remaining() < reserve {
			truncate(GraphBoundTime)
			break
		}
		next, err := reachAssumable(q, frontier, seen, depth+1)
		if err != nil {
			return nil, err
		}
		var added []*reachNode
		for _, n := range next {
			if len(nodes) >= DefaultGraphBudgets.Nodes {
				truncate(GraphBoundNodes)
				break
			}
			seen[n.id] = true
			nodes = append(nodes, n)
			added = append(added, n)
		}
		frontier = added
	}
	for _, n := range nodes {
		view.Principals = append(view.Principals, n.ReachPrincipal)
	}

	rows, err := reachRows(q, nodes, truncate)
	if err != nil {
		return nil, err
	}
	view.Resources = rows
	for _, r := range rows {
		view.Summary.Resources++
		view.Summary.ByClass[r.Class]++
		if r.Highlight {
			view.Summary.Highlighted++
		}
		switch r.State {
		case ReachDenied:
			view.Summary.Denied++
		case ReachOutsideBoundary:
			view.Summary.OutsideBoundary++
		case ReachRestricted:
			view.Summary.Restricted++
		}
		if r.Classification != nil && r.Classification.CrownJewel && r.State == ReachConfigured {
			view.Summary.CrownJewels++
		}
	}
	return view, nil
}

// reachLoadAccess reads, for each node, its live groups, the Allow grants of
// it and its groups, their Deny statements, its own boundary, and every
// statement's targets -- one query per piece for the whole level.
func reachLoadAccess(q *Query, nodes []*reachNode) error {
	if len(nodes) == 0 {
		return nil
	}
	live := idetailEdgeStates(false)
	ids := make([]uuid.UUID, 0, len(nodes))
	byID := map[uuid.UUID]*reachNode{}
	for _, n := range nodes {
		ids = append(ids, n.id)
		byID[n.id] = n
	}
	var groups []struct {
		Member uuid.UUID
		Group  uuid.UUID
		Name   string
		Claim  uuid.UUID
	}
	if err := q.DB().Raw(`SELECT r.source_identity_account_id AS member, ia.id AS "group", ia.display_name AS name, r.id AS claim
	        FROM iga_relationship r
	        JOIN iga_identity_accounts ia ON ia.workspace_id = r.workspace_id AND ia.id = r.target_identity_account_id
	       WHERE r.workspace_id = ? AND r.relationship_type = ? AND r.source_identity_account_id IN ? AND r.state IN ?
	         AND ia.provider = 'aws'
	       ORDER BY lower(ia.display_name), ia.id`, q.WS, models.RelTypeMemberOf, ids, live).Scan(&groups).Error; err != nil {
		return err
	}
	holders := append([]uuid.UUID{}, ids...)
	holderOf := map[uuid.UUID][]*reachNode{}
	for _, n := range nodes {
		holderOf[n.id] = append(holderOf[n.id], n)
	}
	for _, g := range groups {
		n := byID[g.Member]
		n.groups = append(n.groups, g.Group)
		n.Groups = append(n.Groups, ReachGroup{Ref: R(RefIdentity, g.Group), Name: g.Name, Claim: R(RefRelationship, g.Claim)})
		if len(holderOf[g.Group]) == 0 {
			holders = append(holders, g.Group)
		}
		holderOf[g.Group] = append(holderOf[g.Group], n)
	}

	var allows []*reachStmt
	if err := q.DB().Raw(`SELECT e.id, g.subject_identity_account_id AS holder, g.id AS grant_id, e.effect, '' AS kind, g.state,
	                             e.sid, e.statement_index AS "index", e.conditional, e.negated, e.native_rights,
	                             p.id AS policy_id, p.display_name AS policy_name, p.policy_kind
	        FROM iga_access_edges g
	        JOIN iga_entitlements e ON e.workspace_id = g.workspace_id AND e.id = g.entitlement_id AND e.effect = 'allow'
	        JOIN iga_policy p ON p.workspace_id = e.workspace_id AND p.id = e.policy_id
	       WHERE g.workspace_id = ? AND g.provider = 'aws' AND g.subject_identity_account_id IN ? AND g.state IN ?
	       ORDER BY lower(p.display_name), p.id, e.statement_index NULLS LAST, e.id, g.state, g.id`, q.WS, holders, live).Scan(&allows).Error; err != nil {
		return err
	}
	// The boundary in force (current before stale, newest first), from its
	// assignment: one whose document wasn't read, or that only denies, has no
	// Allow statement and is a ceiling all the same.
	var bounds []struct {
		Holder, Policy uuid.UUID
		Name, Kind     string
		Stated         bool
	}
	if err := q.DB().Raw(`SELECT a.holder_identity_account_id AS holder, p.id AS policy, p.display_name AS name, p.policy_kind AS kind,
	                             EXISTS (SELECT 1 FROM iga_entitlements e
	                                      WHERE e.workspace_id = p.workspace_id AND e.policy_id = p.id AND e.lifecycle = 'active') AS stated
	        FROM iga_policy_assignment a
	        JOIN iga_policy p ON p.workspace_id = a.workspace_id AND p.id = a.policy_id AND p.provider = 'aws'
	       WHERE a.workspace_id = ? AND a.holder_identity_account_id IN ? AND a.state IN ? AND a.assignment_kind = ?
	       ORDER BY a.state, a.valid_from DESC, p.id`, q.WS, ids, live, models.AssignmentBoundary).Scan(&bounds).Error; err != nil {
		return err
	}
	for _, b := range bounds {
		if n := byID[b.Holder]; n.Boundary == nil {
			n.Boundary = &ReachPolicyRef{Ref: R(RefPolicy, b.Policy), Name: b.Name, Kind: b.Kind}
			n.boundaryID, n.boundaryUnread = b.Policy, !b.Stated
		}
	}
	var restricts []*reachStmt
	if err := q.DB().Raw(`SELECT DISTINCT e.id, a.holder_identity_account_id AS holder, e.effect, a.assignment_kind AS kind, a.state,
	                             e.sid, e.statement_index AS "index", e.conditional, e.negated, e.native_rights,
	                             p.id AS policy_id, p.display_name AS policy_name, p.policy_kind
	        FROM iga_policy_assignment a
	        JOIN iga_policy p ON p.workspace_id = a.workspace_id AND p.id = a.policy_id AND p.provider = 'aws'
	        JOIN iga_entitlements e ON e.workspace_id = p.workspace_id AND e.policy_id = p.id AND e.lifecycle = 'active'
	       WHERE a.workspace_id = ? AND a.holder_identity_account_id IN ? AND a.state IN ?
	         AND (a.assignment_kind = ? OR e.effect = 'deny')
	       ORDER BY a.state, e.id`,
		q.WS, holders, live, models.AssignmentBoundary).Scan(&restricts).Error; err != nil {
		return err
	}
	stmtIDs := map[uuid.UUID]bool{}
	for _, s := range append(append([]*reachStmt{}, allows...), restricts...) {
		stmtIDs[s.ID] = true
	}
	targets, err := reachTargets(q, stmtIDs)
	if err != nil {
		return err
	}
	prep := func(s *reachStmt) {
		s.actions, s.notActions, s.condition = StatementContent(s.NativeRights)
		for _, t := range targets[s.ID] {
			if t.Mode == models.TargetNotResource {
				s.neg = append(s.neg, t)
			} else {
				s.pos = append(s.pos, t)
			}
		}
	}
	for _, s := range allows {
		prep(s)
		for _, n := range holderOf[s.Holder] {
			n.allows = append(n.allows, s)
		}
	}
	for _, s := range restricts {
		prep(s)
		if s.Kind == models.AssignmentBoundary {
			// A boundary is the holder's own; a group's (which AWS does not
			// allow) is never a member's ceiling, and neither is one replaced.
			if n := byID[s.Holder]; n != nil && n.boundaryID == s.PolicyID {
				if s.Effect == models.EffectDeny {
					n.boundaryDenies = append(n.boundaryDenies, s)
				} else {
					n.boundary = append(n.boundary, s)
				}
			}
			continue
		}
		for _, n := range holderOf[s.Holder] {
			n.denies = append(n.denies, s)
		}
	}
	for _, n := range nodes {
		if n.Groups == nil {
			n.Groups = []ReachGroup{}
		}
	}
	return nil
}

func reachTargets(q *Query, stmtIDs map[uuid.UUID]bool) (map[uuid.UUID][]reachTarget, error) {
	out := map[uuid.UUID][]reachTarget{}
	if len(stmtIDs) == 0 {
		return out, nil
	}
	ids := make([]uuid.UUID, 0, len(stmtIDs))
	for id := range stmtIDs {
		ids = append(ids, id)
	}
	var rows []reachTarget
	if err := q.DB().Raw(`SELECT t.entitlement_id, t.resource_id, t.target_mode AS mode, rs.display_name AS text, rs.resource_kind AS kind
	        FROM iga_entitlement_target t
	        JOIN iga_resources rs ON rs.workspace_id = t.workspace_id AND rs.id = t.resource_id
	       WHERE t.workspace_id = ? AND t.entitlement_id IN ?
	       ORDER BY t.entitlement_id, t.target_mode, t.ordinal`, q.WS, ids).Scan(&rows).Error; err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.EntitlementID] = append(out[r.EntitlementID], r)
	}
	return out, nil
}

type reachAssumeRow struct {
	ID           uuid.UUID
	Src          *uuid.UUID
	Resolved     *uuid.UUID
	ExtKind      *string
	SubjectClaim *string
	Role         uuid.UUID
	Mechanism    string
	Name         string
	Kind         string
	SourceKey    string
}

const reachAssumeSQL = `SELECT r.id, r.source_identity_account_id AS src, ep.resolved_identity_account_id AS resolved,
	       ep.mechanism AS ext_kind, ep.subject_claim, r.target_identity_account_id AS role, r.mechanism,
	       ia.display_name AS name, ia.account_kind AS kind, ia.source_key
	  FROM iga_relationship r
	  LEFT JOIN iga_external_principal ep ON ep.workspace_id = r.workspace_id AND ep.id = r.source_external_principal_id
	  JOIN iga_identity_accounts ia ON ia.workspace_id = r.workspace_id AND ia.id = r.target_identity_account_id
	                                AND ia.provider = 'aws' AND ia.lifecycle = 'active'
	 WHERE r.workspace_id = ? AND r.relationship_type = ? AND r.state IN ?
	   AND (r.source_identity_account_id IN ?
	        OR (ep.resolved_identity_account_id IN ? AND ep.resolution_state = 'active')
	        OR (ep.mechanism = 'aws_account' AND ep.subject_claim IN ?))`

func reachAssumeRows(q *Query, frontier []*reachNode) ([]reachAssumeRow, error) {
	ids := make([]uuid.UUID, 0, len(frontier))
	accounts := []string{"*"}
	for _, n := range frontier {
		ids = append(ids, n.id)
		if n.Account != "" {
			accounts = append(accounts, n.Account)
		}
	}
	var rows []reachAssumeRow
	if err := q.DB().Raw(reachAssumeSQL+` ORDER BY ia.source_key, r.id`, q.WS, models.RelTypeCanAssume,
		idetailEdgeStates(false), ids, ids, accounts).Scan(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}

// reachAssumable is the next level: the roles the frontier may assume, each
// reached first by its first (ordered) edge.
func reachAssumable(q *Query, frontier []*reachNode, seen map[uuid.UUID]bool, depth int) ([]*reachNode, error) {
	rows, err := reachAssumeRows(q, frontier)
	if err != nil {
		return nil, err
	}
	var out []*reachNode
	added := map[uuid.UUID]bool{}
	for _, row := range rows {
		if seen[row.Role] || added[row.Role] {
			continue
		}
		roleARN := NativeOfKey(row.SourceKey)
		for _, n := range frontier {
			via, permitted := reachTrustFrom(n, row, roleARN)
			if via == "" || n.id == row.Role {
				continue
			}
			step := ReachStep{Ref: R(RefIdentity, row.Role), Name: row.Name, Kind: row.Kind, Edge: GraphEdgeCanAssume,
				Claim: R(RefRelationship, row.ID), Mechanism: row.Mechanism, Via: via, PermittedBy: permitted}
			node := &reachNode{id: row.Role, ReachPrincipal: ReachPrincipal{Ref: step.Ref, Name: row.Name, Kind: row.Kind,
				ARN: roleARN, Account: ARNAccount(roleARN), Depth: depth,
				Path: append(append([]ReachStep{}, n.Path...), step)}}
			out = append(out, node)
			added[row.Role] = true
			break
		}
	}
	return out, nil
}

// reachMoreAssumable reports whether the frontier could assume a role not
// yet walked: the hop budget bound.
func reachMoreAssumable(q *Query, frontier []*reachNode, seen map[uuid.UUID]bool) (bool, error) {
	rows, err := reachAssumeRows(q, frontier)
	if err != nil {
		return false, err
	}
	for _, row := range rows {
		if seen[row.Role] {
			continue
		}
		for _, n := range frontier {
			if via, _ := reachTrustFrom(n, row, NativeOfKey(row.SourceKey)); via != "" && n.id != row.Role {
				return true, nil
			}
		}
	}
	return false, nil
}

// reachTrustFrom says whether the trust edge row lets principal n assume the
// role, and how: names_principal, resolved_principal, or account_trust (then
// only with n's own Allow covering sts:AssumeRole on the role).
func reachTrustFrom(n *reachNode, row reachAssumeRow, roleARN string) (via, permittedBy string) {
	switch {
	case row.Src != nil && *row.Src == n.id:
		return "names_principal", ""
	case row.Resolved != nil && *row.Resolved == n.id:
		return "resolved_principal", ""
	case row.ExtKind != nil && *row.ExtKind == "aws_account" && row.SubjectClaim != nil &&
		(*row.SubjectClaim == "*" || (*row.SubjectClaim == n.Account && n.Account != "")):
		for _, s := range n.allows {
			// A conditional statement still configures the path; its
			// condition is not evaluated (conditions_not_evaluated).
			if reachActionCovers(s, "sts:AssumeRole") && reachResourceCovers(s, roleARN) {
				return "account_trust", R(RefStatement, s.ID)
			}
		}
	}
	return "", ""
}

// reachActionCovers: the statement allows the concrete action.
func reachActionCovers(s *reachStmt, action string) bool {
	if len(s.notActions) > 0 {
		for _, na := range s.notActions {
			if awsactions.Matches(na, action) {
				return false
			}
		}
		return true
	}
	for _, a := range s.actions {
		if awsactions.Matches(a, action) {
			return true
		}
	}
	return false
}

// reachResourceCovers: a positive target matches the ARN and no NotResource
// excludes it.
func reachResourceCovers(s *reachStmt, arn string) bool {
	for _, t := range s.neg {
		if awsactions.MatchARN(t.Text, arn) {
			return false
		}
	}
	for _, t := range s.pos {
		if awsactions.MatchARN(t.Text, arn) {
			return true
		}
	}
	return false
}

/* ---------------------------------- rows ----------------------------------- */

type reachKnown struct {
	NativeID          string
	Kind              string
	CrownJewel        bool
	Sensitivity       string
	SensitivitySource string
	DataCategory      string
	Residency         string
}

func (k reachKnown) classification() *ReachClassification {
	return &ReachClassification{CrownJewel: k.CrownJewel, Sensitivity: k.Sensitivity, SensitivitySource: k.SensitivitySource,
		DataCategory: k.DataCategory, Residency: k.Residency}
}

func isSelector(text string) bool { return strings.ContainsAny(text, "*?") }

// reachApplicable classifies a statement's actions as they apply to one
// resource: its service's actions (service "" for a selector or non-ARN
// text: every action as written). nil when none applies.
func reachApplicable(s *reachStmt, service string) []ReachAction {
	var out []ReachAction
	if len(s.notActions) > 0 {
		svc := service
		if svc == "" {
			svc = "*"
		}
		r := awsactions.ClassifyExcept(svc, s.notActions)
		if r.Matched == 0 && svc != "*" && awsactions.Vendored(svc) {
			return nil // every action of the service is excluded
		}
		return []ReachAction{{Action: "NotAction:" + strings.Join(s.notActions, ","), Class: r.Class, Source: r.Source}}
	}
	for _, a := range s.actions {
		if service == "" {
			r := awsactions.Classify(a)
			out = append(out, ReachAction{Action: a, Class: r.Class, Source: r.Source})
			continue
		}
		var best *awsactions.Result
		for _, svc := range reachActionServices(service) {
			if r, ok := awsactions.ClassifyOn(a, svc); ok && (best == nil || awsactions.Higher(r.Class, best.Class)) {
				rr := r
				best = &rr
			}
		}
		if best != nil {
			out = append(out, ReachAction{Action: a, Class: best.Class, Source: best.Source})
		}
	}
	return out
}

// reachActionServices are the action prefixes whose actions can name a
// resource of the ARN's service: its own, and STS for an IAM role (an
// sts:AssumeRole statement names the role's iam ARN).
func reachActionServices(arnService string) []string {
	if arnService == "iam" {
		return []string{"iam", "sts"}
	}
	return []string{arnService}
}

// reachHit is one resource one Allow statement reaches: the text it names, or
// a classified resource its pattern matches.
type reachHit struct {
	node      *reachNode
	stmt      *reachStmt
	target    string // the statement's own text
	text      string // the resource's
	kind      string
	ref       *uuid.UUID // nil for a pattern's match
	matchedBy string
	acts      reachActs
}

// reachActs are a statement's actions on one service, and the worst class.
type reachActs struct {
	actions []ReachAction
	class   awsactions.Class
}

type reachActsKey struct {
	stmt    *reachStmt
	service string
}

// reachWalk visits every hit of the principals' Allow statements. It is
// walked twice (rank, then build), so what a pattern matches and what a
// statement's actions are on a service are worked out once.
type reachWalk struct {
	nodes      []*reachNode
	classified []reachKnown
	matches    map[string][]reachKnown
	acts       map[reachActsKey]reachActs
}

func (w *reachWalk) actsOn(s *reachStmt, service string) reachActs {
	key := reachActsKey{s, service}
	a, ok := w.acts[key]
	if !ok {
		a = reachActs{actions: reachApplicable(s, service), class: awsactions.ClassUnknown}
		for _, act := range a.actions {
			a.class = awsactions.Max(a.class, act.Class)
		}
		w.acts[key] = a
	}
	return a
}

func (w *reachWalk) matching(pattern string) []reachKnown {
	m, ok := w.matches[pattern]
	if !ok {
		for _, k := range w.classified {
			if awsactions.MatchARN(pattern, k.NativeID) {
				m = append(m, k)
			}
		}
		w.matches[pattern] = m
	}
	return m
}

// each visits the hits in the order the statements were read.
func (w *reachWalk) each(visit func(reachHit)) {
	for _, n := range w.nodes {
		for _, s := range n.allows {
			for _, t := range s.pos {
				id := t.ResourceID
				h := reachHit{node: n, stmt: s, target: t.Text, text: t.Text, kind: t.Kind, ref: &id, matchedBy: "exact"}
				if !isSelector(t.Text) {
					if h.acts = w.actsOn(s, awsactions.ServiceOfARN(t.Text)); len(h.acts.actions) > 0 {
						visit(h)
					}
					continue
				}
				// The selector itself, then the classified resources it matches.
				h.acts = w.actsOn(s, "")
				visit(h)
				for _, k := range w.matching(t.Text) {
					if reachExcluded(s, k.NativeID) {
						continue
					}
					m := reachHit{node: n, stmt: s, target: t.Text, text: k.NativeID, kind: k.Kind, matchedBy: "selector",
						acts: w.actsOn(s, awsactions.ServiceOfARN(k.NativeID))}
					if len(m.acts.actions) > 0 {
						visit(m)
					}
				}
			}
		}
	}
}

// reachRank is a row's place in the answer: crown jewels first, then the
// worst class, then the sensitivity, then the text.
type reachRank struct {
	text        string
	crownJewel  bool
	class       awsactions.Class
	sensitivity int
}

func (a *reachRank) before(b *reachRank) bool {
	switch {
	case a.crownJewel != b.crownJewel:
		return a.crownJewel
	case a.class != b.class:
		return awsactions.Higher(a.class, b.class)
	case a.sensitivity != b.sensitivity:
		return a.sensitivity > b.sensitivity
	}
	return a.text < b.text
}

// reachRanked is every resource the walk reaches, in the answer's order. The
// cap is applied to this, never while reading, so what is cut is what matters
// least (AS-504).
func reachRanked(w *reachWalk, known map[string]reachKnown) []*reachRank {
	sensRank := map[string]int{models.SensitivityHigh: 2, models.SensitivityMedium: 1}
	byText := map[string]*reachRank{}
	var out []*reachRank
	w.each(func(h reachHit) {
		r, ok := byText[h.text]
		if !ok {
			k := known[h.text]
			r = &reachRank{text: h.text, crownJewel: k.CrownJewel, class: awsactions.ClassUnknown, sensitivity: sensRank[k.Sensitivity]}
			byText[h.text] = r
			out = append(out, r)
		}
		r.class = awsactions.Max(r.class, h.acts.class)
	})
	sort.Slice(out, func(i, j int) bool { return out[i].before(out[j]) })
	return out
}

func reachRows(q *Query, nodes []*reachNode, truncate func(string)) ([]ReachResource, error) {
	// Exact texts and whether any selector is held.
	exact := map[string]uuid.UUID{}
	anySelector := false
	for _, n := range nodes {
		for _, s := range n.allows {
			for _, t := range s.pos {
				if isSelector(t.Text) {
					anySelector = true
				} else {
					exact[t.Text] = t.ResourceID
				}
			}
		}
	}
	known := map[string]reachKnown{}
	if len(exact) > 0 {
		texts := make([]string, 0, len(exact))
		for t := range exact {
			texts = append(texts, t)
		}
		var rows []reachKnown
		if err := q.DB().Raw(`SELECT native_id, kind, crown_jewel, sensitivity, sensitivity_source, data_category, residency
		        FROM cloud_resource WHERE workspace_id = ? AND native_id IN ?`, q.WS, texts).Scan(&rows).Error; err != nil {
			return nil, err
		}
		for _, r := range rows {
			known[r.NativeID] = r
		}
	}
	var classified []reachKnown
	if anySelector {
		if err := q.DB().Raw(`SELECT native_id, kind, crown_jewel, sensitivity, sensitivity_source, data_category, residency
		        FROM cloud_resource
		       WHERE workspace_id = ? AND native_id LIKE 'arn:%'
		         AND (crown_jewel OR sensitivity IN ('high', 'med') OR data_category <> ''
		              OR sensitivity_source IN (?, ?))
		       ORDER BY crown_jewel DESC, (sensitivity = 'high') DESC, (sensitivity = 'med') DESC, native_id LIMIT ?`,
			q.WS, models.SensitivityFromCustomer, models.SensitivityFromAWSTag, ReachKnownResourceCap+1).Scan(&classified).Error; err != nil {
			return nil, err
		}
		if len(classified) > ReachKnownResourceCap {
			classified = classified[:ReachKnownResourceCap]
			truncate("resources")
		}
		for _, k := range classified {
			if _, ok := known[k.NativeID]; !ok {
				known[k.NativeID] = k
			}
		}
	}

	walk := &reachWalk{nodes: nodes, classified: classified, matches: map[string][]reachKnown{}, acts: map[reachActsKey]reachActs{}}
	ranked := reachRanked(walk, known)
	if len(ranked) > ReachRowCap {
		ranked = ranked[:ReachRowCap]
		truncate("resources")
	}
	rows := make(map[string]*ReachResource, len(ranked)) // nil until its first hit
	for _, r := range ranked {
		rows[r.text] = nil
	}
	states := map[string][3]int{} // configured, denied, outside paths per row
	newRow := func(h reachHit) *ReachResource {
		r := &ReachResource{Text: h.text, Kind: h.kind, Service: ARNService(h.text), Account: ARNAccount(h.text),
			Selector: isSelector(h.text), MatchedBy: h.matchedBy, ClassCounts: map[awsactions.Class]int{},
			Actions: []ReachAction{}, Paths: []ReachPath{}, Class: awsactions.ClassUnknown, State: ReachConfigured}
		if r.Selector {
			r.Service = ""
		}
		if h.ref != nil {
			s := R(RefResource, *h.ref)
			r.Ref = &s
		} else if id, ok := exact[h.text]; ok {
			s := R(RefResource, id)
			r.Ref = &s
		}
		if k, ok := known[h.text]; ok {
			r.Classification = k.classification()
			if r.Kind == "" {
				r.Kind = k.Kind
			}
		}
		return r
	}
	addPath := func(r *ReachResource, n *reachNode, s *reachStmt, target string, actions []ReachAction) {
		path := ReachPath{Principal: n.Ref, Steps: n.Path, Grant: R(RefGrant, s.GrantID),
			Policy:    ReachPolicyRef{Ref: R(RefPolicy, s.PolicyID), Name: s.PolicyName, Kind: s.PolicyKind},
			Statement: ReachStatement{Ref: R(RefStatement, s.ID), Sid: s.Sid, Index: StatementIndexOf(s.Index), Conditional: s.Conditional, Negated: s.Negated, Condition: s.condition},
			Actions:   actions, Target: target, Denies: []ReachDeny{}}
		if s.Holder != n.id {
			for _, g := range n.Groups {
				if g.Ref == R(RefIdentity, s.Holder) {
					gg := g
					path.ViaGroup = &gg
				}
			}
		}
		path.Denies = reachDenies(n, r, actions)
		path.Boundary = reachBoundaryOf(n, r, actions)
		path.State = ReachConfigured
		switch {
		case reachFullyDenied(path.Denies):
			path.State = ReachDenied
		case path.Boundary != nil && path.Boundary.Allows == "outside":
			path.State = ReachOutsideBoundary
		}
		if s.Conditional {
			r.Conditional = true
		}
		seenAct := map[string]bool{}
		for _, a := range r.Actions {
			seenAct[a.Action] = true
		}
		for _, a := range actions {
			if !seenAct[a.Action] {
				seenAct[a.Action] = true
				r.Actions = append(r.Actions, a)
			}
		}
		if len(r.Paths) < ReachPathsPerRow {
			r.Paths = append(r.Paths, path)
		} else {
			r.PathsMore++
		}
		// The row's state counts every path, kept or not.
		c := states[r.Text]
		switch path.State {
		case ReachDenied:
			c[1]++
		case ReachOutsideBoundary:
			c[2]++
		default:
			c[0]++
		}
		states[r.Text] = c
		r.State = reachRowState(c[0], c[1], c[2])
	}

	walk.each(func(h reachHit) {
		r, kept := rows[h.text]
		if !kept {
			return
		}
		if r == nil {
			r = newRow(h)
			rows[h.text] = r
		}
		if h.matchedBy == "selector" && r.MatchedBy == "selector" && !contains(r.Selectors, h.target) {
			r.Selectors = append(r.Selectors, h.target)
		}
		addPath(r, h.node, h.stmt, h.target, h.acts.actions)
	})

	out := make([]ReachResource, 0, len(ranked))
	for _, rank := range ranked {
		r := rows[rank.text]
		for _, a := range r.Actions {
			r.ClassCounts[a.Class]++
		}
		r.Class = rank.class
		r.Highlight = awsactions.Highlighted(r.Class)
		sort.SliceStable(r.Actions, func(i, j int) bool {
			if r.Actions[i].Class != r.Actions[j].Class {
				return awsactions.Higher(r.Actions[i].Class, r.Actions[j].Class)
			}
			return r.Actions[i].Action < r.Actions[j].Action
		})
		out = append(out, *r)
	}
	return out, nil
}

func reachExcluded(s *reachStmt, arn string) bool {
	for _, t := range s.neg {
		if awsactions.MatchARN(t.Text, arn) {
			return true
		}
	}
	return false
}

// reachRowState is a row's state from its paths' states: configured when
// any path is; denied or outside_boundary when every path is that;
// restricted when every path is one or the other.
func reachRowState(configured, denied, outside int) string {
	switch {
	case configured > 0:
		return ReachConfigured
	case denied > 0 && outside == 0:
		return ReachDenied
	case outside > 0 && denied == 0:
		return ReachOutsideBoundary
	case denied+outside > 0:
		return ReachRestricted
	}
	return ReachConfigured
}

// reachResourceMatch: how a restricting statement's resources cover a row.
func reachResourceMatch(s *reachStmt, r *ReachResource) string {
	for _, t := range s.neg {
		if r.Selector {
			if t.Text == "*" || t.Text == r.Text {
				return "none"
			}
			continue
		}
		if awsactions.MatchARN(t.Text, r.Text) {
			return "none"
		}
	}
	best := "none"
	for _, t := range s.pos {
		switch {
		case t.Text == "*" || t.Text == r.Text:
			return "all"
		case !r.Selector && awsactions.MatchARN(t.Text, r.Text):
			return "all"
		case r.Selector:
			best = "some"
		}
	}
	if len(s.neg) > 0 && best == "all" {
		return "some"
	}
	return best
}

// reachActionMatch: how a restricting statement's actions cover one path
// action (all, some, none).
func reachActionMatch(s *reachStmt, a ReachAction) string {
	if strings.HasPrefix(a.Action, "NotAction:") {
		if len(s.notActions) == 0 {
			for _, da := range s.actions {
				if da == "*" {
					return "all"
				}
			}
		}
		return "some"
	}
	if len(s.notActions) > 0 {
		for _, n := range s.notActions {
			switch awsactions.Covers(n, a.Action) {
			case "all":
				return "none"
			case "some":
				return "some"
			}
		}
		return "all"
	}
	best := "none"
	for _, da := range s.actions {
		switch awsactions.Covers(da, a.Action) {
		case "all":
			return "all"
		case "some":
			best = "some"
		}
	}
	return best
}

func reachDenies(n *reachNode, r *ReachResource, actions []ReachAction) []ReachDeny {
	out := []ReachDeny{}
	// A boundary's own Deny refuses like any other: AWS evaluates an explicit
	// Deny in every policy that applies, whatever the boundary allows.
	for _, d := range slices.Concat(n.denies, n.boundaryDenies) {
		rm := reachResourceMatch(d, r)
		if rm == "none" {
			continue
		}
		all, any := true, false
		for _, a := range actions {
			switch reachActionMatch(d, a) {
			case "all":
				any = true
			case "some":
				any, all = true, false
			default:
				all = false
			}
		}
		if !any {
			continue
		}
		covers := "some"
		if all && rm == "all" && len(actions) > 0 {
			covers = "all"
		}
		out = append(out, ReachDeny{Statement: R(RefStatement, d.ID), Covers: covers, Conditional: d.Conditional,
			Policy: ReachPolicyRef{Ref: R(RefPolicy, d.PolicyID), Name: d.PolicyName, Kind: d.PolicyKind}})
	}
	return out
}

func reachFullyDenied(ds []ReachDeny) bool {
	for _, d := range ds {
		if d.Covers == "all" && !d.Conditional {
			return true
		}
	}
	return false
}

func reachBoundaryOf(n *reachNode, r *ReachResource, actions []ReachAction) *ReachBoundary {
	if n.Boundary == nil {
		return nil
	}
	if n.boundaryUnread {
		return &ReachBoundary{Policy: *n.Boundary, Allows: "unknown"}
	}
	inside, outside := 0, 0
	for _, a := range actions {
		best := "none"
		for _, b := range n.boundary {
			rm := reachResourceMatch(b, r)
			if rm == "none" {
				continue
			}
			am := reachActionMatch(b, a)
			switch {
			case am == "all" && rm == "all":
				best = "all"
			case am != "none" && best == "none":
				best = "some"
			}
		}
		switch best {
		case "all":
			inside++
		case "none":
			outside++
		}
	}
	allows := "partly"
	switch {
	case len(actions) > 0 && inside == len(actions):
		allows = "inside"
	case len(actions) > 0 && outside == len(actions):
		allows = "outside"
	}
	return &ReachBoundary{Policy: *n.Boundary, Allows: allows}
}
