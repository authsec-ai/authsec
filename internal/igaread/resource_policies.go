package igaread

// GET /api/iga/v1/resources/:id/policies (SPEC-2026-12-28-iga-backend.md B1,
// AS-476): which policy statements COULD affect this resource, at one
// published revision -- the statements that name it directly, and the ones
// that name it through a pattern (a wildcard selector, or a policy variable),
// each with the identities holding its policy.
//
// It is the reverse of /identities/:id/reach and the complement of
// /resources/:id/access, whose exact counts it never changes:
//
//	/access     who holds a GRANT on a statement naming this exact reference
//	            (exact references only; one row per (holder, grant); paged by
//	            holder; group grants expanded to members)
//	/policies   which STATEMENTS name it directly or by pattern (paged by
//	            statement; holders per statement, capped; groups listed as the
//	            group, never expanded)
//
// The rules (B1 "Minimum deliverable"):
//
//   - A pattern is never proof of access: every statement says how it matched
//     (basis exact / pattern / policy_variable) and the response claims only
//     could_affect. Conditions are recorded verbatim, never evaluated.
//   - NotResource and NotAction are EXCLUSIONS, never denies. A statement
//     whose NotResource matches the resource is category exclusion, whatever
//     its effect; a Deny is category deny only when its Resource names the
//     resource and no NotResource excludes it.
//   - A Deny restricts only the identities holding its policy
//     (applies_to = holders_only); nothing here is ever a deny for the
//     resource as a whole.
//   - Statement totals and holder totals are separate. Totals count distinct
//     statements; every matching expression is kept as evidence in matches.
//   - Bounded: at most ResourcePoliciesSelectorCap patterns are matched and
//     ResourcePoliciesTargetCap (statement, target) rows read; a bound budget
//     is truncated {bound_by} and the totals become lower bounds. Pages are cut
//     on statements with a signed cursor bound to the workspace, the revision,
//     the resource and the filters (D-62). Holders are capped per statement.
//
// Matching reuses the identity reach's own rules -- awsactions.MatchARN for a
// Resource glob, reachApplicable for which of a statement's actions apply to
// the resource's service (NotAction through awsactions.ClassifyExcept) -- so
// the two directions cannot disagree on what a pattern matches.
//
// Everything runs in the request's one snapshot under row-level security for
// the token's workspace; another workspace's resource is 404 (D-6).

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsactions"
	"github.com/authsec-ai/authsec/models"
)

// /policies bounds.
const (
	// ResourcePoliciesSelectorCap bounds the pattern references matched
	// against the resource (iga_resources rows of kind selector, or with a
	// policy variable).
	ResourcePoliciesSelectorCap = 5000
	// ResourcePoliciesTargetCap bounds the (statement, matching target) rows
	// read: every candidate statement is classified in memory, so this is the
	// work bound of one request.
	ResourcePoliciesTargetCap = 20000
	// ResourcePoliciesHolderCap bounds the holders listed per statement.
	ResourcePoliciesHolderCap = 25
)

// Categories of a statement against the resource.
const (
	ResourcePolicyAllow     = "allow"
	ResourcePolicyDeny      = "deny"
	ResourcePolicyExclusion = "exclusion"
)

// Match bases.
const (
	ResourceMatchExact          = "exact"
	ResourceMatchPattern        = "pattern"
	ResourceMatchPolicyVariable = "policy_variable"
)

// ResourcePoliciesClaim is what every /policies response claims.
const ResourcePoliciesClaim = "could_affect"

// ResourcePoliciesClaimText says so in words.
const ResourcePoliciesClaimText = "Each statement names this resource directly or through a pattern in an identity " +
	"policy AuthSec has read. That it could affect the resource is all it shows: a pattern is not proof of access, " +
	"conditions are recorded and not evaluated, and resource policies, service control policies, session policies " +
	"and permissions boundaries are not combined into an access decision."

// Truncation reasons.
const (
	ResourcePoliciesBoundSelectors  = "selectors"
	ResourcePoliciesBoundStatements = "statements"
)

// Per-statement limitation codes.
const (
	limPatternNotProof          = "pattern_not_proof_of_access"
	limPolicyVariableUnresolved = "policy_variable_unresolved"
	limDenyHoldersOnly          = "deny_applies_to_holders_only"
	limExclusionNotDeny         = "exclusion_is_not_deny"
	limGroupMembersNotExpanded  = "group_members_not_expanded"
	limBoundaryIsCeiling        = "boundary_is_a_ceiling"
	limActionsNotApplicable     = "actions_not_applicable_to_resource"
	limCrossAccount             = "cross_account_needs_resource_policy"
)

// resourcePoliciesLimitations are stated on every response.
var resourcePoliciesLimitations = []ReachLimitation{
	{limPatternNotProof, "A statement matched through a pattern names the resource only by the pattern; it is listed because it could apply, never as proof of access."},
	{LimConditionsNotEvaluated, "Statement conditions are recorded verbatim on each statement, never evaluated: a conditional Allow or Deny may not apply."},
	{limExclusionNotDeny, "A NotResource or NotAction entry excludes; it is never a deny. A statement whose NotResource matches the resource is listed as an exclusion."},
	{limDenyHoldersOnly, "A Deny restricts only the identities holding its policy. No statement here denies the resource to anyone else."},
	{"resource_policies_not_evaluated", "Resource-based policies (bucket, key, queue, topic policies) are not evaluated: they can allow more or deny."},
	{LimOrganizationsNotCollected, "Service control policies are not collected: an SCP can deny what a statement allows."},
	{"identity_policies_only", "Only identity policies of connected accounts that AuthSec has read are listed. A policy in an account that is not connected, or that a scan could not read (meta.coverage), is missing."},
	{limGroupMembersNotExpanded, "A group holding a policy is listed as the group; its members are not expanded here (Access expands them for exact references)."},
	{"assumable_roles_not_followed", "Holders are the identities a policy is attached to. Who may assume a holding role is not followed here (identity reach follows it)."},
	{limPolicyVariableUnresolved, "A Resource with a policy variable (${...}) is matched with each variable as a wildcard: whether it names this resource depends on the request."},
	{"glob_matching_whole_arn", "Patterns are matched with IAM's * and ? over the whole ARN text, case-sensitively, as identity reach matches them."},
}

// ResourcePoliciesView is data of GET /resources/:id/policies.
type ResourcePoliciesView struct {
	Resource    ResourcePoliciesAnchor  `json:"resource"`
	Claim       string                  `json:"claim"`
	ClaimText   string                  `json:"claim_text"`
	Statements  []ResourcePolicyItem    `json:"statements"`
	Summary     ResourcePoliciesSummary `json:"summary"`
	Truncated   *ReachTruncated         `json:"truncated"`
	Unsupported []ReachLimitation       `json:"unsupported"`
	Limitations []ReachLimitation       `json:"limitations"`
}

// ResourcePoliciesAnchor is the resource the statements are matched against.
type ResourcePoliciesAnchor struct {
	Ref             string   `json:"ref"`
	Text            string   `json:"text"`
	Kind            string   `json:"kind"`
	Type            string   `json:"type"`
	Service         *string  `json:"service"`
	Account         *Account `json:"account"`
	Region          *string  `json:"region"`
	Lifecycle       string   `json:"lifecycle"`
	State           string   `json:"state"`
	LastConfirmedAt any      `json:"last_confirmed_at"`
	// PatternsMatched says whether patterns were matched against it at all:
	// false for an anchor that is itself a pattern (unsupported, see
	// unsupported[]).
	PatternsMatched bool `json:"patterns_matched"`
}

// ResourcePolicyItem is one statement that could affect the resource.
type ResourcePolicyItem struct {
	Category string `json:"category"` // allow | deny | exclusion
	Effect   string `json:"effect"`   // allow | deny
	// Basis is the strongest match: exact when any expression names the
	// resource's own text, else pattern, else policy_variable.
	Basis       string                    `json:"basis"`
	Statement   ResourcePolicyStatement   `json:"statement"`
	Policy      ResourcePolicyRef         `json:"policy"`
	ActionScope ResourcePolicyActionScope `json:"action_scope"`
	Matches     []ResourcePolicyMatch     `json:"matches"`
	Exclusions  ResourcePolicyExclusions  `json:"exclusions"`
	Conditions  ResourcePolicyConditions  `json:"conditions"`
	Freshness   ResourcePolicyFreshness   `json:"freshness"`
	AppliesTo   string                    `json:"applies_to"` // holders_only
	Holders     []ResourcePolicyHolder    `json:"holders"`
	HoldersMore bool                      `json:"holders_more"`
	HoldersTot  Exact                     `json:"holders_total"`
	Limitations []string                  `json:"limitations"`
}

// ResourcePolicyStatement is the statement as the document wrote it.
type ResourcePolicyStatement struct {
	Ref         string   `json:"ref"`
	Sid         string   `json:"sid"`
	Index       *int     `json:"index"`
	Actions     []string `json:"actions"`
	NotActions  []string `json:"not_actions"`
	Conditional bool     `json:"conditional"`
	Negated     bool     `json:"negated"`
	Lifecycle   string   `json:"lifecycle"`
}

// ResourcePolicyRef is the statement's policy.
type ResourcePolicyRef struct {
	Ref       string `json:"ref"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Lifecycle string `json:"lifecycle"`
}

// ResourcePolicyActionScope is which of the statement's actions apply to the
// resource's service, classified (reachApplicable): Mode actions or
// not_actions (then one entry "NotAction:<list>", everything of the service
// except). Applies is false when none does (then the statement is listed only
// because it names the resource directly).
type ResourcePolicyActionScope struct {
	Mode    string        `json:"mode"` // actions | not_actions
	Service string        `json:"service"`
	Applies bool          `json:"applies"`
	Actions []ReachAction `json:"actions"`
}

// ResourcePolicyMatch is one expression of the statement that matches the
// resource: evidence, every one kept even when several match.
type ResourcePolicyMatch struct {
	Expression string `json:"expression"`
	Mode       string `json:"mode"` // resource | not_resource
	Basis      string `json:"basis"`
	// Implicit: the "*" every NotResource statement is scoped by -- the
	// document names no Resource.
	Implicit bool   `json:"implicit"`
	Target   string `json:"target"`
	State    string `json:"state"`
}

// ResourcePolicyExclusions are the statement's own exclusions: every
// NotResource entry (excludes_this: whether it matches this resource) and its
// NotAction list. Exclusions narrow the statement; they never deny.
type ResourcePolicyExclusions struct {
	NotResource []ResourcePolicyNotResource `json:"not_resource"`
	NotAction   []string                    `json:"not_action"`
}

// ResourcePolicyNotResource is one NotResource entry.
type ResourcePolicyNotResource struct {
	Expression   string `json:"expression"`
	ExcludesThis bool   `json:"excludes_this"`
}

// ResourcePolicyConditions is the Condition block, verbatim and never
// evaluated.
type ResourcePolicyConditions struct {
	Conditional bool            `json:"conditional"`
	Condition   json.RawMessage `json:"condition"`
	Evaluated   bool            `json:"evaluated"`
}

// ResourcePolicyFreshness is the statement's D-1 state at the revision.
type ResourcePolicyFreshness struct {
	State           string `json:"state"`
	LastConfirmedAt any    `json:"last_confirmed_at"`
}

// ResourcePolicyHolder is one identity holding the statement's policy.
type ResourcePolicyHolder struct {
	Ref         string   `json:"ref"`
	Name        string   `json:"name"`
	Kind        string   `json:"kind"`
	ARN         string   `json:"arn"`
	Account     *Account `json:"account"`
	Assignments []string `json:"assignments"` // attached | inline | boundary
	State       string   `json:"state"`
	// CrossAccount: the resource states an account and the holder is in
	// another; such access also needs the resource's own policy.
	CrossAccount bool `json:"cross_account"`
}

// ResourcePoliciesSummary counts statements and holders, separately.
type ResourcePoliciesSummary struct {
	Statements ResourcePoliciesStatementCounts `json:"statements"`
	// Matches counts matching expressions (evidence), >= statements.
	Matches Exact `json:"matches"`
	// NotApplicable counts statements that name the resource only through a
	// pattern and none of whose actions apply to its service: left out.
	NotApplicable Exact                        `json:"not_applicable"`
	Holders       ResourcePoliciesHolderCounts `json:"holders"`
}

// ResourcePoliciesStatementCounts are distinct statements, by category.
type ResourcePoliciesStatementCounts struct {
	Total     Exact `json:"total"`
	Allow     Exact `json:"allow"`
	Deny      Exact `json:"deny"`
	Exclusion Exact `json:"exclusion"`
	Exact     Exact `json:"exact"`
	Pattern   Exact `json:"pattern"`
}

// ResourcePoliciesHolderCounts are distinct identities holding a listed
// statement's policy (groups counted as one identity): any assignment, a
// non-boundary assignment of an Allow's policy, any assignment of a Deny's.
// value null when the optional count timed out.
type ResourcePoliciesHolderCounts struct {
	Total Exact `json:"total"`
	Allow Exact `json:"allow"`
	Deny  Exact `json:"deny"`
}

// ResourcePoliciesRoute is the cursor route of one resource's /policies.
func ResourcePoliciesRoute(resourceID uuid.UUID) string {
	return "resources/" + resourceID.String() + "/policies"
}

const resourcePoliciesSort = "category,basis,policy,index"

var resourcePoliciesParams = map[string]bool{"limit": true, "cursor": true, "rev": true, "include_ended": true, "category": true}

// resourcePoliciesKey is Cursor.Key: the last statement's sort key.
type resourcePoliciesKey struct {
	Cat    int    `json:"c"`
	Basis  int    `json:"b"`
	Name   string `json:"n"`
	Policy string `json:"p"`
	Index  int    `json:"x"`
}

/* ---------------------------------- route ---------------------------------- */

// ResourcePolicies serves GET /resources/:id/policies. Parameters: limit
// (1..MaxLimit statements), cursor, rev, include_ended (retired statements and
// ended assignments too), category (allow | deny | exclusion).
func (r *Reader) ResourcePolicies(ctx context.Context, rawID string, vals url.Values) (any, error) {
	ws := workspaceIn(ctx)
	for name := range vals {
		if !resourcePoliciesParams[name] {
			return nil, InvalidParameter(name, name+" is not a parameter of this route")
		}
	}
	limit := DefaultLimit
	if l := vals.Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 1 || n > MaxLimit {
			return nil, InvalidParameter("limit", fmt.Sprintf("limit must be 1-%d", MaxLimit))
		}
		limit = n
	}
	includeEnded := false
	switch vals.Get("include_ended") {
	case "", "false":
	case "true":
		includeEnded = true
	default:
		return nil, InvalidParameter("include_ended", "include_ended must be true or false")
	}
	category := vals.Get("category")
	switch category {
	case "", ResourcePolicyAllow, ResourcePolicyDeny, ResourcePolicyExclusion:
	default:
		return nil, InvalidParameter("category", "category must be allow, deny or exclusion")
	}
	rev, perr := ParseRev(vals)
	if perr != nil {
		return nil, perr
	}
	id, perr := RouteID(RefResource, rawID)
	if perr != nil {
		return nil, perr
	}
	filterHash := FilterHash(vals)
	pin := Pin{Rev: rev}
	var after *resourcePoliciesAfter
	if tok := vals.Get("cursor"); tok != "" {
		c, cerr := r.OpenCursor(tok, CursorContext{WS: ws, Route: ResourcePoliciesRoute(id), Filter: filterHash, Sort: resourcePoliciesSort})
		if cerr != nil {
			return nil, cerr
		}
		var k resourcePoliciesKey
		if err := json.Unmarshal(c.Key, &k); err != nil {
			return nil, CursorInvalid("Malformed cursor.")
		}
		after = &resourcePoliciesAfter{key: k, id: c.ID}
		pin.CursorRev = &c.Rev
	}

	var out Envelope
	err := r.Read(ctx, pin, func(q *Query) error {
		if !q.Published() {
			return NotFound()
		}
		rec, err := ResourceByID(q, id)
		if err != nil {
			return err
		}
		if rec == nil {
			return NotFound()
		}
		accts, err := q.LoadAccounts()
		if err != nil {
			return err
		}
		view, items, err := resourcePoliciesCompute(q, rec, accts, includeEnded)
		if err != nil {
			return err
		}
		if category != "" {
			kept := items[:0]
			for _, it := range items {
				if it.cat == category {
					kept = append(kept, it)
				}
			}
			items = kept
		}

		meta := NewListMeta(q, limit)
		page, more := resourcePoliciesPage(items, after, limit)
		if more {
			last := page[len(page)-1]
			raw, err := json.Marshal(last.key)
			if err != nil {
				return err
			}
			tok := r.SignCursor(Cursor{WS: ws, Rev: q.Rev.Rev, Route: ResourcePoliciesRoute(rec.ID),
				Filter: filterHash, Sort: resourcePoliciesSort, Key: raw, ID: last.id})
			meta.NextCursor = &tok
		}
		if view.Statements, err = resourcePoliciesRender(q, rec, accts, page, includeEnded); err != nil {
			return err
		}
		if meta.Coverage, err = ResourceAccessCoverage(q, accts, rec); err != nil {
			return err
		}
		// meta.total counts the statements the page is cut on (after the
		// category filter); a truncated read knows only a lower bound.
		n := int64(len(items))
		if view.Truncated != nil {
			atLeast := n
			meta.TotalKnown, meta.Total, meta.TotalAtLeast = false, nil, &atLeast
		} else {
			meta.SetTotal(n, true)
		}
		out = Envelope{Data: view, Meta: meta}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

/* --------------------------------- compute --------------------------------- */

// rpTarget is one candidate target reference: the anchor itself, a reference
// with the same text, or a pattern that matches the anchor's text.
type rpTarget struct {
	ID          uuid.UUID
	DisplayName string
	State       string
	basis       string
}

// rpRow is one (statement, matching target) row.
type rpRow struct {
	StatementID    uuid.UUID
	Effect         string
	Sid            string
	StatementIndex *int
	Conditional    bool
	Negated        bool
	NativeRights   json.RawMessage
	Lifecycle      string
	PolicyID       uuid.UUID
	PolicyName     string
	PolicyKind     string
	PolicyLife     string
	ResourceID     uuid.UUID
	TargetMode     string
}

// rpItem is one classified statement.
type rpItem struct {
	row     rpRow
	cat     string
	basis   string
	matches []ResourcePolicyMatch
	scope   ResourcePolicyActionScope
	cond    json.RawMessage
	acts    []string
	notActs []string
	key     resourcePoliciesKey
	id      uuid.UUID
}

type resourcePoliciesAfter struct {
	key resourcePoliciesKey
	id  uuid.UUID
}

var policyVariablePattern = regexp.MustCompile(`\$\{[^}]*\}`)

// rpMatchBasis is how a candidate reference's text matches the anchor text:
// exact (same text), pattern (an IAM glob that matches), policy_variable (a
// text with ${...} that matches once every variable is read as *), or "".
func rpMatchBasis(text, anchor string) string {
	switch {
	case text == anchor:
		return ResourceMatchExact
	case strings.Contains(text, "${"):
		if awsactions.MatchARN(policyVariablePattern.ReplaceAllString(text, "*"), anchor) {
			return ResourceMatchPolicyVariable
		}
		return ""
	case isSelector(text) && awsactions.MatchARN(text, anchor):
		return ResourceMatchPattern
	}
	return ""
}

var rpBasisRank = map[string]int{ResourceMatchExact: 0, ResourceMatchPattern: 1, ResourceMatchPolicyVariable: 2}
var rpCategoryRank = map[string]int{ResourcePolicyDeny: 0, ResourcePolicyAllow: 1, ResourcePolicyExclusion: 2}

// resourcePoliciesCompute reads every candidate statement and classifies it.
// It returns the view (without its page of statements) and every listed item
// in page order.
func resourcePoliciesCompute(q *Query, rec *ResourceRecord, accts *Accounts, includeEnded bool) (ResourcePoliciesView, []rpItem, error) {
	view := ResourcePoliciesView{
		Resource: ResourcePoliciesAnchor{
			Ref: R(RefResource, rec.ID), Text: rec.DisplayName, Kind: rec.Kind, Type: ResourceType(rec.DisplayName),
			Service: strPtr(rec.Service), Account: ResourceAccount(accts, rec.AccountID, rec.AccountConnected),
			Region: strPtr(rec.Region), Lifecycle: rec.Lifecycle, State: rec.State, LastConfirmedAt: TS(rec.LastConfirmedAt),
		},
		Claim: ResourcePoliciesClaim, ClaimText: ResourcePoliciesClaimText,
		Statements: []ResourcePolicyItem{}, Unsupported: []ReachLimitation{}, Limitations: resourcePoliciesLimitations,
	}
	truncate := func(by string) {
		if view.Truncated == nil {
			view.Truncated = &ReachTruncated{BoundBy: by}
		}
	}
	anchorIsPattern := rec.ResourceKind == "selector" || isSelector(rec.DisplayName)
	view.Resource.PatternsMatched = !anchorIsPattern
	if anchorIsPattern {
		view.Unsupported = append(view.Unsupported, ReachLimitation{"anchor_is_pattern",
			"This reference is itself a pattern. Only statements naming the same pattern text are listed: which other patterns overlap it is not computed."})
	}
	if !strings.HasPrefix(rec.DisplayName, "arn:") && rec.DisplayName != "*" {
		view.Unsupported = append(view.Unsupported, ReachLimitation{"not_an_arn",
			"This reference is not an ARN: patterns are matched against its text as written."})
	}
	if rec.AccountID != "" && !rec.AccountConnected {
		view.Unsupported = append(view.Unsupported, ReachLimitation{LimAccountNotConnected,
			"The resource's account is not connected: policies in that account (including its resource's own policy) are not read."})
	}

	// 1. The candidate targets: the anchor, references with the same text
	// (a retired anchor's text named again by a newer reference), and every
	// pattern reference -- matched in Go by the reach's own glob.
	targets := map[uuid.UUID]rpTarget{rec.ID: {ID: rec.ID, DisplayName: rec.DisplayName, State: rec.State, basis: ResourceMatchExact}}
	var cands []rpTarget
	patternArm := `OR r.resource_kind = 'selector' OR r.display_name LIKE '%${%'`
	if anchorIsPattern {
		patternArm = ""
	}
	if err := q.DB().Raw(`SELECT r.id, r.display_name, COALESCE(sup.state, 'ended') AS state
	                        FROM `+ResourceFrom+`
	                       WHERE r.workspace_id = ? AND r.provider = 'aws' AND r.id <> ?
	                         AND (r.display_name = ? `+patternArm+`)
	                       ORDER BY (r.display_name = ?) DESC, r.display_name, r.id
	                       LIMIT ?`,
		q.WS, rec.ID, rec.DisplayName, rec.DisplayName, ResourcePoliciesSelectorCap+1).Scan(&cands).Error; err != nil {
		return view, nil, err
	}
	if len(cands) > ResourcePoliciesSelectorCap {
		cands = cands[:ResourcePoliciesSelectorCap]
		truncate(ResourcePoliciesBoundSelectors)
	}
	for _, c := range cands {
		if b := rpMatchBasis(c.DisplayName, rec.DisplayName); b != "" {
			c.basis = b
			targets[c.ID] = c
		}
	}
	ids := make([]uuid.UUID, 0, len(targets))
	for id := range targets {
		ids = append(ids, id)
	}

	// 2. Every statement naming one of them, one row per (statement, target).
	lifecycles := []string{models.IGALifecycleActive}
	if includeEnded {
		lifecycles = append(lifecycles, models.IGALifecycleRetired)
	}
	// Two statements, each served by an index: the targets by
	// idx_iga_et_resource, then their statements by id. One join let the
	// planner hash a sequential scan of every statement of the workspace
	// (B1 EXPLAIN: 29 ms of 5,000 statements for 304 rows).
	var trows []struct {
		EntitlementID uuid.UUID
		ResourceID    uuid.UUID
		TargetMode    string
	}
	if err := q.DB().Raw(`SELECT t.entitlement_id, t.resource_id, t.target_mode
	                        FROM iga_entitlement_target t
	                       WHERE t.workspace_id = ? AND t.resource_id IN ?
	                       ORDER BY t.entitlement_id, t.target_mode, t.ordinal
	                       LIMIT ?`,
		q.WS, ids, ResourcePoliciesTargetCap+1).Scan(&trows).Error; err != nil {
		return view, nil, err
	}
	if len(trows) > ResourcePoliciesTargetCap {
		// The last statement's rows may be cut: drop it whole.
		trows = trows[:ResourcePoliciesTargetCap]
		lastID := trows[len(trows)-1].EntitlementID
		for len(trows) > 0 && trows[len(trows)-1].EntitlementID == lastID {
			trows = trows[:len(trows)-1]
		}
		truncate(ResourcePoliciesBoundStatements)
	}
	stmtIDs := []uuid.UUID{}
	for i, tr := range trows {
		if i == 0 || trows[i-1].EntitlementID != tr.EntitlementID {
			stmtIDs = append(stmtIDs, tr.EntitlementID)
		}
	}
	var stmts []rpRow
	if len(stmtIDs) > 0 {
		if err := q.DB().Raw(`SELECT e.id AS statement_id, e.effect, e.sid, e.statement_index, e.conditional, e.negated,
		                             e.native_rights, e.lifecycle,
		                             p.id AS policy_id, p.display_name AS policy_name, p.policy_kind, p.lifecycle AS policy_life
		                        FROM iga_entitlements e
		                        JOIN iga_policy p ON p.workspace_id = e.workspace_id AND p.id = e.policy_id
		                       WHERE e.workspace_id = ? AND e.id IN ?
		                         AND e.provider = 'aws' AND p.provider = 'aws' AND e.lifecycle IN ?`,
			q.WS, stmtIDs, lifecycles).Scan(&stmts).Error; err != nil {
			return view, nil, err
		}
	}
	stmtOf := make(map[uuid.UUID]rpRow, len(stmts))
	for _, st := range stmts {
		stmtOf[st.StatementID] = st
	}
	rows := make([]rpRow, 0, len(trows))
	for _, tr := range trows {
		st, ok := stmtOf[tr.EntitlementID]
		if !ok {
			continue // another lifecycle, or not an AWS statement
		}
		st.ResourceID, st.TargetMode = tr.ResourceID, tr.TargetMode
		rows = append(rows, st)
	}

	// 3. Classify each statement.
	service := awsactions.ServiceOfARN(rec.DisplayName)
	if anchorIsPattern {
		service = ""
	}
	var items []rpItem
	notApplicable, matches := int64(0), int64(0)
	for i := 0; i < len(rows); {
		j := i
		for j < len(rows) && rows[j].StatementID == rows[i].StatementID {
			j++
		}
		it := rpClassify(rows[i:j], targets, service)
		i = j
		if it == nil {
			notApplicable++
			continue
		}
		matches += int64(len(it.matches))
		items = append(items, *it)
	}
	sort.Slice(items, func(a, b int) bool { return rpLess(items[a].key, items[a].id, items[b].key, items[b].id) })

	exact := func(n int64) Exact {
		if view.Truncated != nil {
			return Exact{Value: &n, Exact: false}
		}
		return ExactOf(n)
	}
	var nAllow, nDeny, nExcl, nExact, nPattern int64
	for _, it := range items {
		switch it.cat {
		case ResourcePolicyAllow:
			nAllow++
		case ResourcePolicyDeny:
			nDeny++
		default:
			nExcl++
		}
		if it.basis == ResourceMatchExact {
			nExact++
		} else {
			nPattern++
		}
	}
	view.Summary = ResourcePoliciesSummary{
		Statements: ResourcePoliciesStatementCounts{Total: exact(int64(len(items))), Allow: exact(nAllow), Deny: exact(nDeny),
			Exclusion: exact(nExcl), Exact: exact(nExact), Pattern: exact(nPattern)},
		Matches: exact(matches), NotApplicable: exact(notApplicable),
	}
	var err error
	if view.Summary.Holders, err = resourcePoliciesHolderCounts(q, items, includeEnded, view.Truncated != nil); err != nil {
		return view, nil, err
	}
	return view, items, nil
}

// rpClassify classifies one statement's rows (same statement, every matching
// target). nil when the statement names the resource only through a pattern
// and none of its actions apply to the resource's service.
func rpClassify(rows []rpRow, targets map[uuid.UUID]rpTarget, service string) *rpItem {
	first := rows[0]
	actions, notActions, cond := StatementContent(first.NativeRights)
	it := &rpItem{row: first, id: first.StatementID, cond: cond, acts: actions, notActs: notActions, matches: []ResourcePolicyMatch{}}
	excluded, positive := false, false
	best := ""
	for _, rw := range rows {
		t := targets[rw.ResourceID]
		m := ResourcePolicyMatch{Expression: t.DisplayName, Mode: rw.TargetMode, Basis: t.basis,
			Target: R(RefResource, t.ID), State: t.State}
		it.matches = append(it.matches, m)
		if rw.TargetMode == models.TargetNotResource {
			excluded = true
			continue
		}
		positive = true
		if best == "" || rpBasisRank[t.basis] < rpBasisRank[best] {
			best = t.basis
		}
	}
	if excluded {
		// The exclusion's own basis: how the NotResource entry matched.
		best = ""
		for _, m := range it.matches {
			if m.Mode == models.TargetNotResource && (best == "" || rpBasisRank[m.Basis] < rpBasisRank[best]) {
				best = m.Basis
			}
		}
		it.cat = ResourcePolicyExclusion
	} else if positive {
		it.cat = first.Effect
	}
	it.basis = best

	rs := &reachStmt{actions: actions, notActions: notActions}
	acts := reachApplicable(rs, service)
	it.scope = ResourcePolicyActionScope{Mode: "actions", Service: service, Applies: len(acts) > 0, Actions: acts}
	if len(notActions) > 0 {
		it.scope.Mode = "not_actions"
	}
	if it.scope.Actions == nil {
		it.scope.Actions = []ReachAction{}
	}
	if !it.scope.Applies && it.basis != ResourceMatchExact {
		return nil
	}
	idx := math.MaxInt32
	if first.StatementIndex != nil {
		idx = *first.StatementIndex
	}
	it.key = resourcePoliciesKey{Cat: rpCategoryRank[it.cat], Basis: rpBasisRank[it.basis],
		Name: strings.ToLower(first.PolicyName), Policy: first.PolicyID.String(), Index: idx}
	return it
}

// rpLess is the page order: category (deny, allow, exclusion), basis (exact,
// pattern, policy variable), policy name, policy id, statement index, id.
func rpLess(a resourcePoliciesKey, aid uuid.UUID, b resourcePoliciesKey, bid uuid.UUID) bool {
	switch {
	case a.Cat != b.Cat:
		return a.Cat < b.Cat
	case a.Basis != b.Basis:
		return a.Basis < b.Basis
	case a.Name != b.Name:
		return a.Name < b.Name
	case a.Policy != b.Policy:
		return a.Policy < b.Policy
	case a.Index != b.Index:
		return a.Index < b.Index
	}
	return aid.String() < bid.String()
}

// resourcePoliciesPage is the limit items after the cursor, and whether more
// follow.
func resourcePoliciesPage(items []rpItem, after *resourcePoliciesAfter, limit int) ([]rpItem, bool) {
	start := 0
	if after != nil {
		start = sort.Search(len(items), func(i int) bool { return rpLess(after.key, after.id, items[i].key, items[i].id) })
	}
	rest := items[start:]
	if len(rest) > limit {
		return rest[:limit], true
	}
	return rest, false
}

/* --------------------------------- holders --------------------------------- */

// resourcePoliciesHolderCounts counts distinct holders in ONE pass over the
// listed policies' assignments (optional work: a timeout is {value: null,
// exact: false}): any assignment; a non-boundary assignment of an Allow's
// policy; any assignment of a Deny's. Above TotalCap a count is a lower bound.
func resourcePoliciesHolderCounts(q *Query, items []rpItem, includeEnded, truncated bool) (ResourcePoliciesHolderCounts, error) {
	unknown := Exact{Value: nil, Exact: false}
	out := ResourcePoliciesHolderCounts{Total: unknown, Allow: unknown, Deny: unknown}
	seen := map[uuid.UUID]bool{}
	var all, allow, deny []uuid.UUID
	for _, it := range items {
		id := it.row.PolicyID
		if !seen[id] {
			seen[id] = true
			all = append(all, id)
		}
		switch it.cat {
		case ResourcePolicyAllow:
			allow = append(allow, id)
		case ResourcePolicyDeny:
			deny = append(deny, id)
		}
	}
	if len(all) == 0 {
		z := ExactOf(0)
		return ResourcePoliciesHolderCounts{Total: z, Allow: z, Deny: z}, nil
	}
	// An empty IN list is never sent: a nil uuid matches no policy.
	if len(allow) == 0 {
		allow = []uuid.UUID{uuid.Nil}
	}
	if len(deny) == 0 {
		deny = []uuid.UUID{uuid.Nil}
	}
	render := func(n int64) Exact {
		if n > TotalCap {
			v := int64(TotalCap)
			return Exact{Value: &v, Exact: false}
		}
		if truncated {
			return Exact{Value: &n, Exact: false}
		}
		return ExactOf(n)
	}
	var n struct{ Total, Allow, Deny int64 }
	ok, err := q.Optional(func(tx *gorm.DB) error {
		return tx.Raw(`SELECT count(DISTINCT a.holder_identity_account_id) AS total,
		                      count(DISTINCT a.holder_identity_account_id)
		                            FILTER (WHERE a.policy_id IN ? AND a.assignment_kind <> '`+models.AssignmentBoundary+`') AS allow,
		                      count(DISTINCT a.holder_identity_account_id) FILTER (WHERE a.policy_id IN ?) AS deny
		                 FROM iga_policy_assignment a
		                 JOIN iga_identity_accounts ia
		                   ON ia.workspace_id = a.workspace_id AND ia.id = a.holder_identity_account_id AND ia.provider = 'aws'
		                WHERE a.workspace_id = ? AND a.policy_id IN ? AND a.state IN ?`,
			allow, deny, q.WS, all, rpAssignmentStates(includeEnded)).Scan(&n).Error
	})
	if err != nil {
		return out, err
	}
	if !ok {
		return out, nil
	}
	return ResourcePoliciesHolderCounts{Total: render(n.Total), Allow: render(n.Allow), Deny: render(n.Deny)}, nil
}

func rpAssignmentStates(includeEnded bool) []string {
	states := []string{StateCurrent, StateStale}
	if includeEnded {
		states = append(states, StateEnded)
	}
	return states
}

// rpHolderRow is one (policy, holder) of the page's policies.
type rpHolderRow struct {
	PolicyID     uuid.UUID
	HolderID     uuid.UUID
	Name         string
	AccountKind  string
	SourceKey    string
	Account      string
	Kinds        string
	StateRank    int
	HoldersTotal int64
}

/* --------------------------------- render ---------------------------------- */

// resourcePoliciesRender renders one page: each statement's exclusions (all
// of its NotResource entries), freshness and holders -- one statement each,
// for the page only.
func resourcePoliciesRender(q *Query, rec *ResourceRecord, accts *Accounts, page []rpItem, includeEnded bool) ([]ResourcePolicyItem, error) {
	out := make([]ResourcePolicyItem, 0, len(page))
	if len(page) == 0 {
		return out, nil
	}
	stmtIDs := map[uuid.UUID]bool{}
	ids := make([]uuid.UUID, 0, len(page))
	pols := map[uuid.UUID]bool{}
	polIDs := []uuid.UUID{}
	for _, it := range page {
		stmtIDs[it.id] = true
		ids = append(ids, it.id)
		if !pols[it.row.PolicyID] {
			pols[it.row.PolicyID] = true
			polIDs = append(polIDs, it.row.PolicyID)
		}
	}
	targets, err := reachTargets(q, stmtIDs)
	if err != nil {
		return nil, err
	}
	var fresh []struct {
		ID              uuid.UUID
		State           *string
		LastConfirmedAt *time.Time
	}
	if err := q.DB().Raw(`SELECT e.id, sup.state, sup.last_confirmed_at
	                        FROM iga_entitlements e `+SupportLateral("e", "entitlement_id")+`
	                       WHERE e.workspace_id = ? AND e.id IN ?`, q.WS, ids).Scan(&fresh).Error; err != nil {
		return nil, err
	}
	freshOf := map[uuid.UUID]ResourcePolicyFreshness{}
	for _, f := range fresh {
		st := StateEnded
		if f.State != nil {
			st = *f.State
		}
		freshOf[f.ID] = ResourcePolicyFreshness{State: st, LastConfirmedAt: TS(f.LastConfirmedAt)}
	}

	k := rdetailHolderKeySQL
	var hrows []rpHolderRow
	if err := q.DB().Raw(`SELECT x.policy_id, x.holder_id, x.name, x.account_kind, x.source_key, x.account, x.kinds,
	                             x.state_rank, x.holders_total
	                        FROM (
	                          SELECT d.policy_id, ia.id AS holder_id, ia.display_name AS name, ia.account_kind,
	                                 ia.source_key, `+k[2]+` AS account, d.kinds, d.state_rank,
	                                 count(*) OVER (PARTITION BY d.policy_id) AS holders_total,
	                                 row_number() OVER (PARTITION BY d.policy_id
	                                                    ORDER BY `+k[0]+`, `+k[1]+`, `+k[2]+`, ia.id) AS n
	                            FROM (SELECT a.policy_id, a.holder_identity_account_id AS holder_id,
	                                         string_agg(DISTINCT a.assignment_kind, ',' ORDER BY a.assignment_kind) AS kinds,
	                                         min(CASE a.state WHEN 'current' THEN 0 WHEN 'stale' THEN 1 ELSE 2 END) AS state_rank
	                                    FROM iga_policy_assignment a
	                                   WHERE a.workspace_id = ? AND a.policy_id IN ? AND a.state IN ?
	                                   GROUP BY a.policy_id, a.holder_identity_account_id) d
	                            JOIN iga_identity_accounts ia
	                              ON ia.workspace_id = ? AND ia.id = d.holder_id AND ia.provider = 'aws') x
	                       WHERE x.n <= ?
	                       ORDER BY x.policy_id, x.n`,
		q.WS, polIDs, rpAssignmentStates(includeEnded), q.WS, ResourcePoliciesHolderCap+1).Scan(&hrows).Error; err != nil {
		return nil, err
	}
	holdersOf := map[uuid.UUID][]rpHolderRow{}
	totalOf := map[uuid.UUID]int64{}
	for _, h := range hrows {
		holdersOf[h.PolicyID] = append(holdersOf[h.PolicyID], h)
		totalOf[h.PolicyID] = h.HoldersTotal
	}
	stateNames := []string{StateCurrent, StateStale, StateEnded}

	for _, it := range page {
		s := it.row
		item := ResourcePolicyItem{
			Category: it.cat, Effect: s.Effect, Basis: it.basis,
			Statement: ResourcePolicyStatement{Ref: R(RefStatement, s.StatementID), Sid: s.Sid, Index: StatementIndexOf(s.StatementIndex),
				Actions: it.acts, NotActions: it.notActs, Conditional: s.Conditional, Negated: s.Negated, Lifecycle: s.Lifecycle},
			Policy:      ResourcePolicyRef{Ref: R(RefPolicy, s.PolicyID), Name: s.PolicyName, Kind: s.PolicyKind, Lifecycle: s.PolicyLife},
			ActionScope: it.scope,
			Matches:     it.matches,
			Exclusions:  ResourcePolicyExclusions{NotResource: []ResourcePolicyNotResource{}, NotAction: it.notActs},
			Conditions:  ResourcePolicyConditions{Conditional: s.Conditional, Condition: it.cond, Evaluated: false},
			Freshness:   freshOf[s.StatementID],
			AppliesTo:   "holders_only",
			Holders:     []ResourcePolicyHolder{},
			Limitations: []string{},
		}
		if item.Freshness.State == "" {
			item.Freshness.State = StateEnded
		}
		hasNeg := false
		for _, t := range targets[s.StatementID] {
			if t.Mode == models.TargetNotResource {
				hasNeg = true
				item.Exclusions.NotResource = append(item.Exclusions.NotResource,
					ResourcePolicyNotResource{Expression: t.Text, ExcludesThis: rpMatchBasis(t.Text, rec.DisplayName) != ""})
			}
		}
		for i := range item.Matches {
			if hasNeg && item.Matches[i].Mode == models.TargetResource && item.Matches[i].Expression == "*" {
				item.Matches[i].Implicit = true
			}
		}
		hs := holdersOf[s.PolicyID]
		item.HoldersTot = CappedCount(totalOf[s.PolicyID])
		if len(hs) > ResourcePoliciesHolderCap {
			hs = hs[:ResourcePoliciesHolderCap]
			item.HoldersMore = true
		}
		group, boundary, cross := false, false, false
		for _, h := range hs {
			kinds := strings.Split(h.Kinds, ",")
			holder := ResourcePolicyHolder{Ref: R(RefIdentity, h.HolderID), Name: h.Name, Kind: h.AccountKind,
				ARN: NativeOfKey(h.SourceKey), Account: accts.Of(h.Account), Assignments: kinds,
				State:        stateNames[h.StateRank],
				CrossAccount: rec.AccountID != "" && h.Account != "" && h.Account != rec.AccountID}
			if h.AccountKind == "iam_group" {
				group = true
			}
			if contains(kinds, models.AssignmentBoundary) {
				boundary = true
			}
			if holder.CrossAccount {
				cross = true
			}
			item.Holders = append(item.Holders, holder)
		}
		lims := []string{}
		if it.basis != ResourceMatchExact {
			lims = append(lims, limPatternNotProof)
		}
		if it.basis == ResourceMatchPolicyVariable {
			lims = append(lims, limPolicyVariableUnresolved)
		}
		if s.Conditional {
			lims = append(lims, LimConditionsNotEvaluated)
		}
		if it.cat == ResourcePolicyDeny {
			lims = append(lims, limDenyHoldersOnly)
		}
		if it.cat == ResourcePolicyExclusion || len(it.notActs) > 0 {
			lims = append(lims, limExclusionNotDeny)
		}
		if !it.scope.Applies {
			lims = append(lims, limActionsNotApplicable)
		}
		if group {
			lims = append(lims, limGroupMembersNotExpanded)
		}
		if boundary && s.Effect == models.EffectAllow {
			lims = append(lims, limBoundaryIsCeiling)
		}
		if cross {
			lims = append(lims, limCrossAccount)
		}
		item.Limitations = lims
		out = append(out, item)
	}
	return out, nil
}
