package igaread

// GET /api/iga/v1/identities/:id/permission-check?resource=<ARN>&action=<svc:Name>
// (AS-486): what one identity's configured policies say about one action on
// one exact resource, at one published revision.
//
// It answers the question a recorded call raises ("AWS refused this; is that
// configured?"), which the other reads can't settle: the graph path needs the
// resource to be a node and matches no pattern, /resources/:id/access lists
// exact references a page at a time, and /resources/:id/policies caps holders.
// Here the work is bounded by the identity's own statements, so nothing is
// paged: every statement of its own, its groups' and its permissions boundary
// is compared, by the reach's own loader and matchers.
//
// It is a comparison of configured policies, never an access decision:
//
//	explicit_deny     an unconditional Deny it holds names this action and resource
//	possible_deny     a Deny does, but its condition or policy variable isn't evaluated
//	outside_boundary  an Allow does, but its permissions boundary allows no such action here
//	allow             an Allow does, and no Deny that was read
//	no_match          every statement was read and none names them
//	incomplete        none names them (or its boundary doesn't), but some of its policies weren't read
//	unsupported       the comparison can't be made (unsupported[] says why)
//
// A match stands whatever else wasn't read; "none" is said only when the
// identity's own coverage is complete.

import (
	"context"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/awsactions"
	"github.com/authsec-ai/authsec/internal/igagov"
	"github.com/authsec-ai/authsec/models"
)

// Outcomes.
const (
	PermissionExplicitDeny    = "explicit_deny"
	PermissionPossibleDeny    = "possible_deny"
	PermissionOutsideBoundary = "outside_boundary"
	PermissionAllow           = "allow"
	PermissionNoMatch         = "no_match"
	PermissionIncomplete      = "incomplete"
	PermissionUnsupported     = "unsupported"
)

// PermissionCheckStatementCap bounds the statements listed; counts are whole.
const PermissionCheckStatementCap = 25

// PermissionCheckClaim is what the response claims.
const PermissionCheckClaim = "configured_policy_match"

var permissionCheckLimitations = []ReachLimitation{
	{LimConditionsNotEvaluated, "Statement conditions are recorded verbatim, never evaluated: a conditional Allow or Deny may not apply to a given call."},
	{"resource_policies_not_evaluated", "The resource's own policy is not evaluated: it can allow more or deny."},
	{LimOrganizationsNotCollected, "Service control policies are not collected: an SCP can deny what a statement allows."},
	{"session_policies_not_evaluated", "Session policies of an assumed role are not evaluated."},
	{"assumable_roles_not_followed", "Only this identity's own policies are compared. What a role it may assume allows is in its reach."},
	{"current_policies", "These are the policies of the published revision, which can be later than the call they are compared with."},
}

// PermissionCheckView is data of the response.
type PermissionCheckView struct {
	Identity IdentityHeader          `json:"identity"`
	Resource PermissionCheckResource `json:"resource"`
	Action   PermissionCheckAction   `json:"action"`
	Claim    string                  `json:"claim"`
	Outcome  string                  `json:"outcome"`
	Counts   PermissionCheckCounts   `json:"counts"`
	// Statements are the matching ones, a Deny before an Allow and a certain
	// one before one that may not apply; at most PermissionCheckStatementCap.
	Statements     []PermissionCheckStatement `json:"statements"`
	StatementsMore bool                       `json:"statements_more"`
	Boundary       *PermissionCheckBoundary   `json:"boundary"`
	// Compared: how many statements were compared, matching or not.
	Compared int `json:"compared"`
	// Complete: every surface this identity's policies come from was read at
	// the revision (meta.coverage names the ones that weren't).
	Complete    bool              `json:"complete"`
	Unsupported []ReachLimitation `json:"unsupported"`
	Limitations []ReachLimitation `json:"limitations"`
}

// PermissionCheckResource is the resource asked about. Ref is null when no
// policy AuthSec has read names exactly it: patterns are still compared.
type PermissionCheckResource struct {
	ARN string  `json:"arn"`
	Ref *string `json:"ref"`
}

// PermissionCheckAction is the action asked about. IAM is the action that
// authorises it (s3:HeadObject is s3:GetObject); Known: AWS lists it.
type PermissionCheckAction struct {
	Asked string `json:"asked"`
	IAM   string `json:"iam"`
	Known bool   `json:"known"`
}

// PermissionCheckCounts are distinct statements. The conditional ones are
// included in their total: they may not apply.
type PermissionCheckCounts struct {
	Allow          int `json:"allow"`
	AllowUncertain int `json:"allow_uncertain"`
	Deny           int `json:"deny"`
	DenyUncertain  int `json:"deny_uncertain"`
}

// PermissionCheckStatement is one matching statement.
type PermissionCheckStatement struct {
	Effect    string                  `json:"effect"` // allow | deny
	Basis     string                  `json:"basis"`  // exact | pattern | policy_variable
	Statement PermissionCheckStmtRef  `json:"statement"`
	Policy    ReachPolicyRef          `json:"policy"`
	Via       string                  `json:"via"` // identity | group | boundary
	Group     *PermissionCheckGroup   `json:"group"`
	Resource  PermissionCheckResource `json:"matched_resource"`
	// Conditional: its Condition is stated, not evaluated. Certain: neither a
	// condition nor a policy variable decides whether it applies.
	Conditional bool            `json:"conditional"`
	Condition   json.RawMessage `json:"condition"`
	Certain     bool            `json:"certain"`
}

// PermissionCheckStmtRef names the statement.
type PermissionCheckStmtRef struct {
	Ref   string `json:"ref"`
	Sid   string `json:"sid"`
	Index *int   `json:"index"`
}

// PermissionCheckGroup is the group a statement is inherited through.
type PermissionCheckGroup struct {
	Ref  string `json:"ref"`
	Name string `json:"name"`
}

// PermissionCheckBoundary is the identity's permissions boundary. Allows:
// inside, outside, or conditionally when a condition or variable decides.
type PermissionCheckBoundary struct {
	Policy ReachPolicyRef `json:"policy"`
	Allows string         `json:"allows"`
}

var permissionActionPattern = regexp.MustCompile(`^[a-z0-9-]{2,64}:[A-Za-z0-9_]{1,128}$`)

// PermissionCheck serves GET /identities/:id/permission-check. Parameters:
// resource (an exact ARN) and action (an IAM action, or a CloudTrail call as
// the activity list names it), both required; rev.
func (r *Reader) PermissionCheck(ctx context.Context, rawID string, vals url.Values) (any, error) {
	rev, perr := idetailParams(vals, "rev", "resource", "action")
	if perr != nil {
		return nil, perr
	}
	id, perr := RouteID(RefIdentity, rawID)
	if perr != nil {
		return nil, perr
	}
	arn, action := strings.TrimSpace(vals.Get("resource")), strings.TrimSpace(vals.Get("action"))
	if arn == "" || len(arn) > 2048 {
		return nil, InvalidParameter("resource", "resource must be one ARN")
	}
	if !permissionActionPattern.MatchString(action) {
		return nil, InvalidParameter("action", `action must be one action, "service:Name"`)
	}
	var out Envelope
	err := r.Read(ctx, Pin{Rev: rev}, func(q *Query) error {
		if !q.Published() {
			return NotFound()
		}
		ident, err := idetailLoadIdentity(q, id)
		if err != nil {
			return err
		}
		if ident == nil {
			return NotFound()
		}
		accts, err := q.LoadAccounts()
		if err != nil {
			return err
		}
		meta := IdentityTabMeta{DetailMeta: NewDetailMeta(q)}
		surfaces := idetailPermissionSurfaces(ident.AccountKind)
		delete(surfaces.exact, models.SurfaceActivity) // when it was last used says nothing about what is configured
		if meta.Coverage, err = idetailCoverage(q, accts, idetailSupportPairs, []any{q.WS, ident.ID}, surfaces); err != nil {
			return err
		}
		view, err := permissionCheckOf(q, ident, arn, action, len(meta.Coverage) == 0)
		if err != nil {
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

// permissionActionOf is the action asked about, as IAM authorises it.
func permissionActionOf(asked string) PermissionCheckAction {
	a := PermissionCheckAction{Asked: asked, IAM: asked}
	if svc, name, ok := strings.Cut(asked, ":"); ok {
		if iam, ok := igagov.ActionForEventR1B(svc+".amazonaws.com", name); ok {
			a.IAM = iam
		}
	}
	a.Known = awsactions.Classify(a.IAM).Matched > 0
	return a
}

func permissionCheckOf(q *Query, ident *idetailIdentityRow, arn, action string, complete bool) (*PermissionCheckView, error) {
	v := &PermissionCheckView{Identity: ident.header(), Resource: PermissionCheckResource{ARN: arn}, Action: permissionActionOf(action),
		Claim: PermissionCheckClaim, Statements: []PermissionCheckStatement{}, Complete: complete,
		Unsupported: []ReachLimitation{}, Limitations: permissionCheckLimitations}
	if !strings.HasPrefix(arn, "arn:") || isSelector(arn) || strings.Contains(arn, "${") {
		v.Unsupported = append(v.Unsupported, ReachLimitation{"not_an_exact_arn", "The resource isn't one exact ARN, so no statement can be compared with it."})
	}
	if ident.Lifecycle != models.IGALifecycleActive {
		v.Unsupported = append(v.Unsupported, ReachLimitation{"identity_not_current", "This identity is no longer in the inventory, so it holds no current policies to compare."})
	}
	if len(v.Unsupported) > 0 {
		v.Outcome = PermissionUnsupported
		return v, nil
	}
	var refs []uuid.UUID
	if err := q.DB().Raw(`SELECT r.id FROM iga_resources r WHERE r.workspace_id = ? AND r.provider = 'aws' AND r.display_name = ?
	         AND `+SupportedSQL("r", "resource_id")+` ORDER BY (r.lifecycle = 'active') DESC, r.last_seen_at DESC, r.id LIMIT 1`,
		q.WS, arn).Scan(&refs).Error; err != nil {
		return nil, err
	}
	if len(refs) > 0 {
		ref := R(RefResource, refs[0])
		v.Resource.Ref = &ref
	}

	n := &reachNode{id: ident.ID, ReachPrincipal: ReachPrincipal{Ref: R(RefIdentity, ident.ID), Name: ident.DisplayName, Kind: ident.AccountKind}}
	if err := reachLoadAccess(q, []*reachNode{n}); err != nil {
		return nil, err
	}
	boundaryDenies, err := permissionBoundaryDenies(q, ident.ID)
	if err != nil {
		return nil, err
	}
	v.compare(n, boundaryDenies)
	return v, nil
}

// permissionBoundaryDenies are the Deny statements of the identity's own
// boundary: reachLoadAccess reads a boundary's Allows only.
func permissionBoundaryDenies(q *Query, identity uuid.UUID) ([]*reachStmt, error) {
	var out []*reachStmt
	if err := q.DB().Raw(`SELECT DISTINCT e.id, a.holder_identity_account_id AS holder, e.effect, a.assignment_kind AS kind,
	                             e.sid, e.statement_index AS "index", e.conditional, e.negated, e.native_rights,
	                             p.id AS policy_id, p.display_name AS policy_name, p.policy_kind
	        FROM iga_policy_assignment a
	        JOIN iga_policy p ON p.workspace_id = a.workspace_id AND p.id = a.policy_id AND p.provider = 'aws'
	        JOIN iga_entitlements e ON e.workspace_id = p.workspace_id AND e.policy_id = p.id AND e.lifecycle = 'active' AND e.effect = 'deny'
	       WHERE a.workspace_id = ? AND a.holder_identity_account_id = ? AND a.state IN ? AND a.assignment_kind = ?`,
		q.WS, identity, idetailEdgeStates(false), models.AssignmentBoundary).Scan(&out).Error; err != nil {
		return nil, err
	}
	ids := map[uuid.UUID]bool{}
	for _, s := range out {
		ids[s.ID] = true
	}
	targets, err := reachTargets(q, ids)
	if err != nil {
		return nil, err
	}
	for _, s := range out {
		s.actions, s.notActions, s.condition = StatementContent(s.NativeRights)
		for _, t := range targets[s.ID] {
			if t.Mode == models.TargetNotResource {
				s.neg = append(s.neg, t)
			} else {
				s.pos = append(s.pos, t)
			}
		}
	}
	return out, nil
}

// permissionMatch is how a statement's resources match the ARN: the target
// that does and its basis, "" when none. A NotResource entry that matches only
// once a policy variable is read as a wildcard may exclude it: the match is
// then a policy variable's too.
func permissionMatch(s *reachStmt, arn string) (reachTarget, string) {
	uncertain := false
	for _, t := range s.neg {
		switch rpMatchBasis(t.Text, arn) {
		case "":
		case ResourceMatchPolicyVariable:
			uncertain = true
		default:
			return reachTarget{}, ""
		}
	}
	var best reachTarget
	basis := ""
	for _, t := range s.pos {
		if b := rpMatchBasis(t.Text, arn); b != "" && (basis == "" || rpBasisRank[b] < rpBasisRank[basis]) {
			best, basis = t, b
		}
	}
	if basis != "" && uncertain {
		basis = ResourceMatchPolicyVariable
	}
	return best, basis
}

// compare sets the matching statements, the counts, the boundary and the outcome.
func (v *PermissionCheckView) compare(n *reachNode, boundaryDenies []*reachStmt) {
	groups := map[uuid.UUID]*PermissionCheckGroup{}
	for i, g := range n.groups {
		groups[g] = &PermissionCheckGroup{Ref: n.Groups[i].Ref, Name: n.Groups[i].Name}
	}
	type key struct{ stmt, holder uuid.UUID }
	seen := map[key]bool{}
	counted := map[uuid.UUID]bool{}
	var certain, uncertain []PermissionCheckStatement
	add := func(s *reachStmt, via string) {
		k := key{s.ID, s.Holder}
		if seen[k] {
			return // one statement granted twice to one holder
		}
		seen[k] = true
		v.Compared++
		t, basis := permissionMatch(s, v.Resource.ARN)
		if basis == "" || !reachActionCovers(s, v.Action.IAM) {
			return
		}
		ref := R(RefResource, t.ResourceID)
		item := PermissionCheckStatement{Effect: s.Effect, Basis: basis, Via: via, Group: groups[s.Holder],
			Statement: PermissionCheckStmtRef{Ref: R(RefStatement, s.ID), Sid: s.Sid, Index: StatementIndexOf(s.Index)},
			Policy:    ReachPolicyRef{Ref: R(RefPolicy, s.PolicyID), Name: s.PolicyName, Kind: s.PolicyKind},
			Resource:  PermissionCheckResource{ARN: t.Text, Ref: &ref}, Conditional: s.Conditional, Condition: s.condition,
			Certain: !s.Conditional && basis != ResourceMatchPolicyVariable}
		if item.Group != nil {
			item.Via = "group"
		}
		if !counted[s.ID] {
			counted[s.ID] = true
			v.count(item)
		}
		if item.Certain {
			certain = append(certain, item)
		} else {
			uncertain = append(uncertain, item)
		}
	}
	for _, s := range n.denies {
		add(s, "identity")
	}
	for _, s := range boundaryDenies {
		add(s, "boundary")
	}
	for _, s := range n.allows {
		add(s, "identity")
	}
	for _, effect := range []string{models.EffectDeny, models.EffectAllow} {
		for _, list := range [][]PermissionCheckStatement{certain, uncertain} {
			for _, it := range list {
				if it.Effect == effect {
					v.Statements = append(v.Statements, it)
				}
			}
		}
	}
	if len(v.Statements) > PermissionCheckStatementCap {
		v.Statements, v.StatementsMore = v.Statements[:PermissionCheckStatementCap], true
	}
	v.Boundary = permissionBoundaryOf(n, v.Resource.ARN, v.Action.IAM)
	v.decide()
}

func (v *PermissionCheckView) count(it PermissionCheckStatement) {
	total, unsure := &v.Counts.Allow, &v.Counts.AllowUncertain
	if it.Effect == models.EffectDeny {
		total, unsure = &v.Counts.Deny, &v.Counts.DenyUncertain
	}
	*total++
	if !it.Certain {
		*unsure++
	}
}

func permissionBoundaryOf(n *reachNode, arn, action string) *PermissionCheckBoundary {
	if n.Boundary == nil {
		return nil
	}
	b := &PermissionCheckBoundary{Policy: *n.Boundary, Allows: "outside"}
	for _, s := range n.boundary {
		_, basis := permissionMatch(s, arn)
		if basis == "" || !reachActionCovers(s, action) {
			continue
		}
		if !s.Conditional && basis != ResourceMatchPolicyVariable {
			b.Allows = "inside"
			return b
		}
		b.Allows = "conditionally"
	}
	return b
}

func (v *PermissionCheckView) decide() {
	switch {
	case v.Counts.Deny > v.Counts.DenyUncertain:
		v.Outcome = PermissionExplicitDeny
	case v.Counts.Deny > 0:
		v.Outcome = PermissionPossibleDeny
	case v.Counts.Allow > 0 && v.Boundary != nil && v.Boundary.Allows == "outside":
		v.Outcome = PermissionOutsideBoundary
		if !v.Complete {
			v.Outcome = PermissionIncomplete // the boundary's other statements may be the unread ones
		}
	case v.Counts.Allow > 0:
		v.Outcome = PermissionAllow
	case !v.Action.Known:
		// A name AWS lists no action for could be authorised under another.
		v.Outcome = PermissionUnsupported
		v.Unsupported = append(v.Unsupported, ReachLimitation{"action_unknown", "The IAM action this call needs isn't known, so a statement naming it could be missed."})
	case !v.Complete:
		v.Outcome = PermissionIncomplete
	default:
		v.Outcome = PermissionNoMatch
	}
}
