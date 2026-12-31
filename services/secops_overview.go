package services

import (
	"context"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/tenancy"
)

// Overview (SecOps A2, SPEC-authsec-iga-backend.md §7.4 "Overview read",
// GET /api/iga/v1/overview): what needs a person now -- open cases by
// severity and confidence, inconclusive stops, pending approvals, new
// exposures, silent sources and unavailable rules. Read-only, workspace
// scoped, every statement in ONE RLS transaction for the token's workspace,
// every query bounded (counts over indexed predicates, lists capped).
//
// DECISION A2-4: each part fails closed on its own. A part whose schema is
// not verified reads exactly {available: false, reason, code} -- code being
// the 503 code its own routes answer -- and carries no counts, so
// "unavailable" can never read as "nothing to do". The page answers 200
// while any part is available, and 503 overview_unavailable (with every
// part's reason) only when none is.
//
// DECISION A2-5: "new" exposures are open exposures first seen in the last
// 7 days; the part also carries every open exposure by severity.
//
// DECISION A2-6: an inconclusive stop is a stop not released whose
// proof_state is unproven or cannot_verify and that is not known to have
// failed (effective is not false). This is C7's scope result
// (stopScopeOf, agent_runtime_contain_scope.go): there a stop with
// effective = false reads "failed", never "inconclusive", so the overview
// does not count a failed stop as an inconclusive one (batch 3
// integration).
//
// DECISION A2-7: silent sources are connection-level sources (an AWS
// connection's event stream, scan read and GuardDuty, and W1's other
// heartbeats) in state silent; a quiet region is not a silent source (an
// unused region delivers nothing). never_seen is counted apart: a source
// that was never set up is not one that went quiet.

// Overview part names and limits.
const (
	OverviewPartCases     = "cases"
	OverviewPartStops     = "stops"
	OverviewPartApprovals = "approvals"
	OverviewPartExposures = "exposures"
	OverviewPartSources   = "sources"
	OverviewPartRules     = "rules"

	GovCodeOverviewUnavailable = "overview_unavailable"
	// GovCodeApprovalsUnavailable is the approvals part's code: the inbox
	// route has no gate of its own (its tables predate batch 3), so the
	// overview names the reason itself.
	GovCodeApprovalsUnavailable = "approvals_unavailable"

	overviewNewExposureDays = 7
	overviewItems           = 20
	overviewMaxOpenCases    = 10000
	// overviewMaxHeartbeats bounds the other (non-AWS) heartbeats read.
	overviewMaxHeartbeats = 1000
)

// OverviewParts lists the parts in response order.
var OverviewParts = []string{OverviewPartCases, OverviewPartStops, OverviewPartApprovals, OverviewPartExposures,
	OverviewPartSources, OverviewPartRules}

// Inconclusive proof states (DECISION A2-6).
var overviewInconclusive = []string{"unproven", "cannot_verify"}

// agentStopsSchemaHead names what the stops part reads: the stops (151) and
// their proof state (193).
const agentStopsSchemaHead = "151, 193"

var overviewStopsGate = &agentSchemaGate{head: agentStopsSchemaHead, relations: []string{"agent_containment"},
	columns: [][2]string{{"agent_containment", "proof_state"}, {"agent_containment", "target"}}}

// approvalsInboxGate verifies every table the inbox reads (each kind's).
var approvalsInboxGate = func() *agentSchemaGate {
	seen := map[string]bool{}
	var rels []string
	for _, k := range approvalKindOrder {
		if t := approvalKinds[k].table; !seen[t] {
			seen[t] = true
			rels = append(rels, t)
		}
	}
	return &agentSchemaGate{head: "163-280 (the approvals inbox)", relations: rels,
		columns: [][2]string{{"agent_containment_release_request", "review_due_at"}}}
}()

// ApprovalsInboxStatus is whether every kind of the approvals inbox can be read.
func ApprovalsInboxStatus(db *gorm.DB) (bool, string) { return approvalsInboxGate.status(db) }

// ApprovalsCapabilities is /capabilities' approvals block (SecOps A2): the
// inbox (A1, containment_release included), available once every table it
// reads verifies, and its kinds.
func ApprovalsCapabilities(db *gorm.DB) map[string]any {
	ok, reason := ApprovalsInboxStatus(db)
	return map[string]any{"available": ok, "reason": nullable(reason), "route": approvalsBase + "/approvals",
		"kinds": ApprovalKinds()}
}

type overviewGate struct {
	part string
	code string
	stat func(*gorm.DB) (bool, string)
}

// overviewGates: each part's own schema verification and its routes' 503 code.
var overviewGates = []overviewGate{
	{OverviewPartCases, GovCodeAgentCasesUnavailable, AgentCasesStatus},
	{OverviewPartStops, GovCodeContainUnavailable, overviewStopsGate.status},
	{OverviewPartApprovals, GovCodeApprovalsUnavailable, ApprovalsInboxStatus},
	{OverviewPartExposures, GovCodeExposureUnavail, ExposuresStatus},
	{OverviewPartSources, GovCodeAgentEvidenceUnavailable, AgentEvidenceStatus},
	{OverviewPartRules, GovCodeAgentAlertsUnavailable, func(db *gorm.DB) (bool, string) {
		if ok, reason := AgentEvidenceStatus(db); !ok {
			return false, reason
		}
		return AgentAlertsStatus(db)
	}},
}

// OverviewPartStatus is one part's availability.
type OverviewPartStatus struct {
	Available bool
	Reason    string
	Code      string
}

// OverviewStatus is every part's availability (catalog reads only).
func OverviewStatus(db *gorm.DB) map[string]OverviewPartStatus {
	out := map[string]OverviewPartStatus{}
	for _, g := range overviewGates {
		ok, reason := g.stat(db)
		out[g.part] = OverviewPartStatus{Available: ok, Reason: reason, Code: g.code}
	}
	return out
}

// OverviewView is GET /overview's data: generated_at and one object per part.
type OverviewView map[string]any

func overviewUnavailable(st OverviewPartStatus) map[string]any {
	return map[string]any{"available": false, "reason": nullable(st.Reason), "code": st.Code}
}

func overviewAvailable(fields map[string]any) map[string]any {
	fields["available"], fields["reason"], fields["code"] = true, nil, nil
	return fields
}

// Overview reads ws's overview at now. An error is a database failure; a
// part that cannot be read for want of schema is reported inside the view.
// allDown reports that no part is available (the route answers 503).
// viewer is the person asking (uuid.Nil: not a person).
func Overview(ctx context.Context, db *gorm.DB, ws, viewer uuid.UUID, now time.Time) (OverviewView, bool, error) {
	now = now.UTC()
	// TENANT-EXEMPT: the schema checks read the Postgres catalog only.
	st := OverviewStatus(db)
	view := OverviewView{"generated_at": now}
	up := false
	for _, p := range OverviewParts {
		if !st[p].Available {
			view[p] = overviewUnavailable(st[p])
		} else {
			up = true
		}
	}
	if !up {
		return view, true, nil
	}
	var facts ruleCoverageFacts
	err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		parts := []struct {
			name string
			read func(*gorm.DB) (map[string]any, error)
		}{
			{OverviewPartCases, func(tx *gorm.DB) (map[string]any, error) { return overviewCases(tx, ws) }},
			{OverviewPartStops, func(tx *gorm.DB) (map[string]any, error) { return overviewStops(tx, ws) }},
			{OverviewPartApprovals, func(tx *gorm.DB) (map[string]any, error) { return overviewApprovals(ctx, tx, ws, viewer, now) }},
			{OverviewPartExposures, func(tx *gorm.DB) (map[string]any, error) { return overviewExposures(tx, ws, now) }},
		}
		for _, p := range parts {
			if !st[p.name].Available {
				continue
			}
			v, err := p.read(tx)
			if err != nil {
				return err
			}
			view[p.name] = overviewAvailable(v)
		}
		if !st[OverviewPartSources].Available {
			return nil
		}
		conns, truncated, err := readAWSSources(tx, ws, coverageMaxConnectors)
		if err != nil {
			return err
		}
		src, err := overviewSources(tx, ws, conns, truncated, now)
		if err != nil {
			return err
		}
		view[OverviewPartSources] = overviewAvailable(src)
		if st[OverviewPartRules].Available {
			facts, err = ruleCoverageNeedsWith(tx, ws, conns, now)
			return err
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	if st[OverviewPartRules].Available {
		// The indicator feed is platform data (no workspace), read outside.
		is, ir, err := indicatorCoverage(ctx, db, now)
		if err != nil {
			return nil, false, err
		}
		view[OverviewPartRules] = overviewAvailable(overviewRules(ruleCoverageOrdered(ruleCoverageFrom(facts, is, ir))))
	}
	return view, false, nil
}

/* ---------------------------------- cases --------------------------------- */

// overviewCases: open cases by severity and C5's confidence (the weakest
// automatic join, agentCaseConfidenceSQL), over at most the newest 10 000
// open cases (truncated says when there are more), and how many of them nobody
// is assigned.
func overviewCases(tx *gorm.DB, ws uuid.UUID) (map[string]any, error) {
	var rows []struct {
		Severity   string
		Confidence string
		N          int64
		Unassigned int64
	}
	if err := tx.Raw(`WITH open AS (
	                     SELECT c.id, c.severity, c.workspace_id, c.opened_by, c.assignee_user_id FROM agent_case c
	                      WHERE c.workspace_id = ? AND c.state = 'open' AND `+caseCurrentSQL("c", "id")+`
	                      ORDER BY c.opened_at DESC LIMIT ?)
	                  SELECT o.severity, `+agentCaseConfidenceSQL("o")+` AS confidence, count(*) AS n,
	                         count(*) FILTER (WHERE o.assignee_user_id IS NULL) AS unassigned
	                    FROM open o GROUP BY 1, 2`, ws, overviewMaxOpenCases+1).Scan(&rows).Error; err != nil {
		return nil, err
	}
	severities := []string{"high", "medium", "low"}
	confidences := []string{AgentCaseConfidenceStrong, AgentCaseConfidenceMedium, AgentCaseConfidenceOperator, AgentCaseConfidenceUnrecorded}
	bySev, byConf := zeroCounts(severities), zeroCounts(confidences)
	matrix := map[string]map[string]int64{}
	for _, s := range severities {
		matrix[s] = zeroCounts(confidences)
	}
	var total, unassigned int64
	for _, r := range rows {
		total += r.N
		unassigned += r.Unassigned
		bySev[r.Severity] += r.N
		byConf[r.Confidence] += r.N
		if m, ok := matrix[r.Severity]; ok {
			m[r.Confidence] += r.N
		}
	}
	byAssignee, err := overviewCaseLoad(tx, ws)
	if err != nil {
		return nil, err
	}
	truncated := total > overviewMaxOpenCases
	return map[string]any{"open": total, "by_severity": bySev, "by_confidence": byConf, "matrix": matrix,
		"unassigned": unassigned, "by_assignee": byAssignee, "truncated": truncated}, nil
}

// OverviewCaseLoad is one person's open cases; UserID nil is the cases nobody has.
type OverviewCaseLoad struct {
	UserID         *uuid.UUID `json:"user_id"`
	Open           int64      `json:"open"`
	High           int64      `json:"high"`
	OldestOpenedAt time.Time  `json:"oldest_opened_at"`
}

// overviewCaseLoad: the open cases per assignee, nobody's first, then the
// most loaded; at most overviewItems rows. Over the same cases as the counts.
func overviewCaseLoad(tx *gorm.DB, ws uuid.UUID) ([]OverviewCaseLoad, error) {
	out := []OverviewCaseLoad{}
	if err := tx.Raw(`WITH open AS (
	                     SELECT c.severity, c.opened_at, c.assignee_user_id FROM agent_case c
	                      WHERE c.workspace_id = ? AND c.state = 'open' AND `+caseCurrentSQL("c", "id")+`
	                      ORDER BY c.opened_at DESC LIMIT ?)
	                  SELECT o.assignee_user_id AS user_id, count(*) AS open,
	                         count(*) FILTER (WHERE o.severity = 'high') AS high, min(o.opened_at) AS oldest_opened_at
	                    FROM open o GROUP BY 1
	                   ORDER BY (o.assignee_user_id IS NULL) DESC, 2 DESC, 1 LIMIT ?`,
		ws, overviewMaxOpenCases+1, overviewItems).Scan(&out).Error; err != nil {
		return nil, err
	}
	for i := range out {
		out[i].OldestOpenedAt = out[i].OldestOpenedAt.UTC()
	}
	return out, nil
}

func zeroCounts(keys []string) map[string]int64 {
	m := make(map[string]int64, len(keys))
	for _, k := range keys {
		m[k] = 0
	}
	return m
}

/* ---------------------------------- stops --------------------------------- */

// OverviewStop is one inconclusive stop.
type OverviewStop struct {
	ID         uuid.UUID `json:"id"`
	Level      string    `json:"level"`
	State      string    `json:"state"`
	ProofState string    `json:"proof_state"`
	IdentityID uuid.UUID `json:"identity_id"`
	// IdentityARN names the stop when Target is empty: an identity or
	// older-sessions stop is on the identity itself.
	IdentityARN string    `json:"identity_arn"`
	Target      string    `json:"target"`
	CreatedAt   time.Time `json:"created_at"`
}

// overviewStops: stops not released whose proof is unproven or
// cannot_verify and that have not failed (DECISION A2-6), counted per proof
// state, the newest 20 listed.
func overviewStops(tx *gorm.DB, ws uuid.UUID) (map[string]any, error) {
	var counts []struct {
		ProofState string
		N          int64
	}
	if err := tx.Raw(`SELECT proof_state, count(*) AS n FROM agent_containment
	                   WHERE workspace_id = ? AND state NOT IN ('released', 'ended') AND proof_state IN ? AND effective IS NOT FALSE
	                     AND `+notRemovedConnectorSQL("agent_containment", "connector_id")+`
	                   GROUP BY proof_state`, ws, overviewInconclusive).Scan(&counts).Error; err != nil {
		return nil, err
	}
	items := []OverviewStop{}
	if err := tx.Raw(`SELECT id, level, state, proof_state, identity_id, identity_arn, target, created_at FROM agent_containment
	                   WHERE workspace_id = ? AND state NOT IN ('released', 'ended') AND proof_state IN ? AND effective IS NOT FALSE
	                     AND `+notRemovedConnectorSQL("agent_containment", "connector_id")+`
	                   ORDER BY created_at DESC, id DESC LIMIT ?`, ws, overviewInconclusive, overviewItems).Scan(&items).Error; err != nil {
		return nil, err
	}
	by := zeroCounts(overviewInconclusive)
	var total int64
	for _, c := range counts {
		by[c.ProofState] += c.N
		total += c.N
	}
	for i := range items {
		items[i].CreatedAt = items[i].CreatedAt.UTC()
	}
	return map[string]any{"inconclusive": total, "by_proof_state": by, "items": items}, nil
}

/* -------------------------------- approvals ------------------------------- */

// overviewApprovals: A1's inbox counted per kind (containment_release
// included) with the oldest request, break-glass reviews overdue, and what of
// it viewer can decide (null when the caller is not a person).
func overviewApprovals(ctx context.Context, tx *gorm.DB, ws, viewer uuid.UUID, now time.Time) (map[string]any, error) {
	// The inbox's own statements: one per kind, bound to ws.
	pending, err := pendingApprovalRows(tx, ws, approvalKindOrder, now)
	if err != nil {
		return nil, err
	}
	reviews, err := breakGlassRows(tx, ws, approvalKindOrder)
	if err != nil {
		return nil, err
	}
	reviews = slices.DeleteFunc(reviews, func(r approvalRow) bool { return !r.ReviewDueAt.Before(now) })
	byKind := zeroCounts(approvalKindOrder)
	for _, r := range pending {
		byKind[r.Kind]++
	}
	var oldest *time.Time
	if len(pending) > 0 {
		t := pending[0].RequestedAt.UTC()
		oldest = &t
	}
	out := map[string]any{"pending": len(pending), "by_kind": byKind, "oldest_requested_at": oldest, "overdue_reviews": len(reviews),
		"for_you": nil, "route": approvalsBase + "/approvals"}
	if viewer == uuid.Nil {
		return out, nil
	}
	toApprove, err := approvalDecisions(ctx, tx, ws, viewer, pending)
	if err != nil {
		return nil, err
	}
	toReview, err := approvalDecisions(ctx, tx, ws, viewer, reviews)
	if err != nil {
		return nil, err
	}
	out["for_you"] = overviewApprovalsForYou(toApprove, toReview)
	return out, nil
}

// OverviewYourApprovals splits the inbox for one person: Decide and
// ReviewsOverdue wait for them, Yours are their own requests, which wait for
// someone else, and Others are requests they can't decide either.
type OverviewYourApprovals struct {
	Decide         int `json:"decide"`
	ReviewsOverdue int `json:"reviews_overdue"`
	Yours          int `json:"yours"`
	Others         int `json:"others"`
	// NoApprover is how many of Yours and Others nobody else can approve
	// either, so waiting for another administrator would never end (AS-471).
	NoApprover int `json:"no_approver"`
}

func overviewApprovalsForYou(pending, reviews []*ApprovalDecision) OverviewYourApprovals {
	var v OverviewYourApprovals
	for _, d := range pending {
		switch {
		case d.CanApprove:
			v.Decide++
		case d.Yours:
			v.Yours++
		default:
			v.Others++
		}
		if !d.CanApprove && d.OtherApprovers == 0 {
			v.NoApprover++
		}
	}
	for _, d := range reviews {
		if d.CanApprove {
			v.ReviewsOverdue++
		}
	}
	return v
}

/* -------------------------------- exposures ------------------------------- */

// overviewExposures: open exposures by severity, and those first seen in the
// last 7 days (DECISION A2-5).
func overviewExposures(tx *gorm.DB, ws uuid.UUID, now time.Time) (map[string]any, error) {
	since := now.Add(-overviewNewExposureDays * 24 * time.Hour)
	var rows []struct {
		Severity string
		N        int64
		New      int64
	}
	if err := tx.Raw(`SELECT severity, count(*) AS n, count(*) FILTER (WHERE first_seen_at >= ?) AS new
	                    FROM exposure WHERE workspace_id = ? AND status = ?
	                     AND `+notRemovedConnectorSQL("exposure", "connector_id")+` GROUP BY severity`,
		since, ws, ExposureOpen).Scan(&rows).Error; err != nil {
		return nil, err
	}
	sev := []string{"critical", "high", "medium", "low"}
	open, newBy := zeroCounts(sev), zeroCounts(sev)
	var total, fresh int64
	for _, r := range rows {
		open[r.Severity] += r.N
		newBy[r.Severity] += r.New
		total += r.N
		fresh += r.New
	}
	return map[string]any{"new": fresh, "new_since": since, "new_by_severity": newBy, "open": total, "open_by_severity": open}, nil
}

/* --------------------------------- sources -------------------------------- */

// OverviewSource is one silent source.
type OverviewSource struct {
	Source      string     `json:"source"`
	ConnectorID *uuid.UUID `json:"connector_id"`
	AccountID   string     `json:"account_id"`
	SourceRef   string     `json:"source_ref"`
	SilentSince *time.Time `json:"silent_since"`
}

// overviewSources counts connection-level sources by state (DECISION A2-7):
// each AWS connection's stream, scan read and GuardDuty as Coverage judges
// them, and W1's other heartbeats by their own silence rule.
func overviewSources(tx *gorm.DB, ws uuid.UUID, conns []awsSourceConnector, truncated bool, now time.Time) (map[string]any, error) {
	states := zeroCounts(CoverageSourceStates)
	silent := []OverviewSource{}
	for i := range conns {
		c := &conns[i]
		id := c.ID
		for _, s := range []CoverageSource{c.streamSource(now), c.pollSource(now), c.guardDutySource(now)} {
			states[s.State]++
			if s.State == StreamRegionSilent {
				silent = append(silent, OverviewSource{Source: s.Source, ConnectorID: &id, AccountID: c.AccountID,
					SourceRef: HeartbeatRef(id), SilentSince: s.SilentSince})
			}
		}
	}
	// W1's other heartbeats (the AWS ones are judged per connection above),
	// bounded: truncated says when there are more.
	var hbs []SourceHeartbeat
	if err := tx.Raw(`SELECT `+sourceHeartbeatColumns+` FROM source_heartbeat h
	                   WHERE workspace_id = ? AND source_kind NOT IN (?, ?, ?, ?)
	                     AND `+notRemovedConnectorSQL("h", "connector_id")+`
	                   ORDER BY source_kind, source_ref LIMIT ?`,
		ws, CoverageSourceStream, CoverageSourcePoll, CoverageSourceGuardDuty, agentruntime.DeliveryTrailBackfill,
		overviewMaxHeartbeats+1).Scan(&hbs).Error; err != nil {
		return nil, err
	}
	if len(hbs) > overviewMaxHeartbeats {
		hbs, truncated = hbs[:overviewMaxHeartbeats], true
	}
	for _, h := range hbs {
		isSilent, since := heartbeatSilence(h, now)
		switch {
		case isSilent:
			states[StreamRegionSilent]++
			silent = append(silent, OverviewSource{Source: h.SourceKind, ConnectorID: h.ConnectorID, SourceRef: h.SourceRef, SilentSince: utcPtr(since)})
		case h.LastReceivedAt == nil:
			states[StreamRegionNeverSeen]++
		default:
			states[StreamRegionReceiving]++
		}
	}
	sort.SliceStable(silent, func(i, j int) bool {
		a, b := silent[i].SilentSince, silent[j].SilentSince
		if a == nil || b == nil {
			return a != nil
		}
		return a.Before(*b)
	})
	n := int64(len(silent))
	// Counted over every silent source, not the listed ones: GuardDuty sends
	// only what it finds, so its silence is not a source that stopped.
	guardDuty := int64(0)
	for i := range silent {
		if silent[i].Source == CoverageSourceGuardDuty {
			guardDuty++
		}
	}
	if len(silent) > overviewItems {
		silent = silent[:overviewItems]
	}
	return map[string]any{"silent": n, "silent_guardduty": guardDuty, "by_state": states, "items": silent, "truncated": truncated,
		"route": "/api/iga/v1/coverage/sources"}, nil
}

/* ---------------------------------- rules --------------------------------- */

// OverviewRule is one rule that is not available.
type OverviewRule struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	State  string `json:"state"`
	Reason string `json:"reason"`
}

func overviewRules(rules []RuleCoverage) map[string]any {
	by := zeroCounts(CoverageRuleStates)
	items := []OverviewRule{}
	for _, r := range rules {
		by[r.State]++
		if r.State != detect.CoverageAvailable {
			items = append(items, OverviewRule{ID: r.ID, Name: r.Name, State: r.State, Reason: r.Reason})
		}
	}
	// Unavailable first, then degraded, each in detect.All order.
	sort.SliceStable(items, func(i, j int) bool { return coverageRank(items[i].State) > coverageRank(items[j].State) })
	return map[string]any{"unavailable": by[detect.CoverageUnavailable], "degraded": by[detect.CoverageDegraded],
		"by_state": by, "items": items, "route": "/api/iga/v1/coverage/sources"}
}

/* ------------------------------ capabilities ------------------------------ */

// OverviewCapabilities is /capabilities' overview block: available while any
// part is (DECISION A2-4), and each part's own state.
func OverviewCapabilities(db *gorm.DB) map[string]any {
	st := OverviewStatus(db)
	parts := map[string]any{}
	up := false
	var down []string
	for _, p := range OverviewParts {
		s := st[p]
		parts[p] = map[string]any{"available": s.Available, "reason": nullable(s.Reason)}
		if s.Available {
			up = true
		} else {
			down = append(down, p)
		}
	}
	reason := ""
	if !up {
		reason = "no part of the overview is available: " + strings.Join(down, ", ")
	}
	return map[string]any{"available": up, "reason": nullable(reason), "route": "/api/iga/v1/overview", "parts": parts,
		"new_exposure_days": overviewNewExposureDays}
}

// ErrOverviewUnavailable is the 503 of GET /overview when no part is
// available, with every part's reason.
func ErrOverviewUnavailable(view OverviewView) error {
	reasons := map[string]any{}
	for _, p := range OverviewParts {
		if m, ok := view[p].(map[string]any); ok {
			reasons[p] = m["reason"]
		}
	}
	return govErr(http.StatusServiceUnavailable, GovCodeOverviewUnavailable, "The overview is not available on this server.",
		map[string]any{"parts": reasons})
}
