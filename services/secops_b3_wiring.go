package services

// SecOps batch 3 cross-track wiring (secops/b3-integration). Each track left
// a hook with a fallback until the track it depends on merged; installed
// here, once, from InstallSecOpsWiring (cmd/main.go):
//
//   - C4's detections class actions with C3's classifier
//     (detect.SetActionClassifier <- secopsActionClassifier over
//     internal/awsactions). INTEGRATION DECISION B3-1: C3's class wins
//     whenever C3 knows the action; an action C3 cannot class (a service
//     neither vendored nor curated) keeps C4's minimal class, so no rule
//     loses an action it classed before.
//   - C6's exposures read what an identity reaches from C3's reach service
//     (SetExposureReachSource <- c3ExposureReach over IdentityReach): denies,
//     permissions boundaries and assumable roles are C3's. INTEGRATION
//     DECISION B3-2: an identity the graph's identity table holds but the
//     published snapshot does not (404) is left out (unknown), as C6's
//     interface allows; an identity the graph has no row for (graph off, not
//     projected yet) or whose read is unavailable (not published, budget)
//     keeps C6's policy-document fallback, named as such in the reach.
//   - C6's log-group exposures read C4's R-LOG-SECRET-SEARCH alerts
//     (SetLogSecretSearchSource <- C4LogSecretSearchSource,
//     secops_b3_logsearch.go). C4's alert evidence
//     cites event ids only; the log group, query class and outcome are in
//     the cited evidence records (agent_evidence_event.body, §5.1), so the
//     source reads them there. A record the retention purge removed is
//     skipped.
//   - C1's stream ingest hands GuardDuty findings to C4
//     (SetGuardDutyFindingSink <- NewGuardDutyFindingSink).

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/awsactions"
	"github.com/authsec-ai/authsec/internal/igagraph"
	"github.com/authsec-ai/authsec/internal/igaread"
)

// installSecOpsBatch3Wiring installs the batch 3 hooks (see the file comment).
func installSecOpsBatch3Wiring(db *gorm.DB) {
	detect.SetActionClassifier(secopsActionClassifier{})
	SetExposureReachSource(NewC3ExposureReachSource(db))
	SetLogSecretSearchSource(C4LogSecretSearchSource{})
	SetGuardDutyFindingSink(NewGuardDutyFindingSink(db))
}

/* ------------------------------ classifier -------------------------------- */

// secopsActionClassifier is detect.ActionClassifier over C3's awsactions.
type secopsActionClassifier struct{}

// iamPrefixOfEventSource maps the CloudTrail eventSource prefixes that differ
// from the service's IAM prefix.
var iamPrefixOfEventSource = map[string]string{
	"monitoring": "cloudwatch",
}

// ClassOf implements detect.ActionClassifier (DECISION B3-1).
func (secopsActionClassifier) ClassOf(eventSource, action string) string {
	svc := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(eventSource)), ".amazonaws.com")
	if p, ok := iamPrefixOfEventSource[svc]; ok {
		svc = p
	}
	if svc != "" && action != "" {
		if r := awsactions.Classify(svc + ":" + action); r.Class != awsactions.ClassUnknown {
			return string(r.Class)
		}
	}
	return detect.MinimalClassifier{}.ClassOf(eventSource, action)
}

/* ---------------------------------- reach ---------------------------------- */

// ExposureReachC3Name names C3's reach in every exposure reach it returns.
const ExposureReachC3Name = "c3_identity_reach"

// c3ExposureReach is ExposureReachSource over C3's IdentityReach.
type c3ExposureReach struct{ db *gorm.DB }

// NewC3ExposureReachSource returns C6's reach source backed by C3's reach
// service on db (the walk reads one published graph snapshot under ws's
// row-level security in its own transaction).
func NewC3ExposureReachSource(db *gorm.DB) ExposureReachSource { return c3ExposureReach{db: db} }

func (c3ExposureReach) Name() string { return ExposureReachC3Name }

// Reach implements ExposureReachSource (DECISION B3-2).
func (s c3ExposureReach) Reach(tx *gorm.DB, ws uuid.UUID, arns []string) (map[string]ExposureReach, error) {
	out := map[string]ExposureReach{}
	if len(arns) == 0 {
		return out, nil
	}
	ctx := context.Background()
	if tx != nil && tx.Statement != nil && tx.Statement.Context != nil {
		ctx = tx.Statement.Context
	}
	var fallbackARNs []string
	for _, arn := range arns {
		var ids []uuid.UUID
		if err := tx.Raw(`SELECT id FROM iga_identity_accounts
		                   WHERE workspace_id = ? AND provider = 'aws' AND source_key = ?
		                   ORDER BY (lifecycle = 'active') DESC, last_seen_at DESC LIMIT 1`,
			ws, igagraph.IdentityARNKey(arn)).Scan(&ids).Error; err != nil {
			return nil, err
		}
		if len(ids) == 0 {
			fallbackARNs = append(fallbackARNs, arn)
			continue
		}
		// TENANT-EXEMPT: not a statement here: C3's reach reads one published graph snapshot under RLS for ws (igaread.Reader.Read).
		view, err := IdentityReach(ctx, s.db, ws, ids[0], igaread.ReachOptions{})
		var ge *igaread.Error
		switch {
		case err != nil && !errors.As(err, &ge):
			return nil, err
		case err != nil && ge.Status == 404:
			// Not in the published snapshot: unknown.
		case err != nil:
			fallbackARNs = append(fallbackARNs, arn)
		case view != nil:
			out[arn] = exposureReachFromC3(view)
		}
	}
	if len(fallbackARNs) > 0 {
		// The identity is not in the graph's identity table (graph off or not
		// projected yet) or the graph read is unavailable: C6's fallback,
		// which names itself in the reach.
		fb, err := fallbackReach{}.Reach(tx, ws, fallbackARNs)
		if err != nil {
			return nil, err
		}
		for arn, r := range fb {
			out[arn] = r
		}
	}
	return out, nil
}

// exposureReachFromC3 turns C3's view into C6's reach: only configured rows
// count (a row every path of which an explicit Deny or the permissions
// boundary removes is left out, and said so in the notes).
func exposureReachFromC3(v *igaread.ReachView) ExposureReach {
	r := ExposureReach{Known: true, Source: ExposureReachC3Name, Statement: reachStatement,
		Classes: []string{}, Resources: []ExposureReachResource{}, CrownJewels: []ExposureReachResource{},
		Truncated: v.Truncated != nil}
	classes := map[string]bool{}
	notes := map[string]bool{}
	denied, outside := 0, 0
	for _, row := range v.Resources {
		switch row.State {
		case igaread.ReachConfigured:
		case igaread.ReachDenied:
			denied++
			continue
		case igaread.ReachOutsideBoundary:
			outside++
			continue
		default:
			denied++
			continue
		}
		rowClasses := map[string]bool{}
		for c, n := range row.ClassCounts {
			if n > 0 {
				rowClasses[string(c)] = true
			}
		}
		if len(rowClasses) == 0 && row.Class != "" {
			rowClasses[string(row.Class)] = true
		}
		cl := sortedKeys(rowClasses)
		for _, c := range cl {
			classes[c] = true
		}
		if row.Conditional {
			notes["conditions are recorded on the path, not evaluated"] = true
		}
		res := ExposureReachResource{Ref: row.Text, Classes: cl, Path: c3ReachPathText(row)}
		if row.Classification != nil && row.Classification.CrownJewel {
			res.CrownJewel = true
			r.CrownJewels = append(r.CrownJewels, res)
		}
		if len(r.Resources) == reachMaxResources {
			r.Truncated = true
			continue
		}
		r.Resources = append(r.Resources, res)
	}
	if denied > 0 {
		notes["resources removed by an explicit deny are left out (C3 reach)"] = true
	}
	if outside > 0 {
		notes["resources outside the permissions boundary are left out (C3 reach)"] = true
	}
	for _, l := range v.Limitations {
		if l.Text != "" {
			notes[l.Text] = true
		}
	}
	r.Classes = sortedKeys(classes)
	r.Notes = sortedKeys(notes)
	return r
}

// c3ReachPathText is the first configured path of a row, in words.
func c3ReachPathText(row igaread.ReachResource) string {
	for _, p := range row.Paths {
		if p.State != igaread.ReachConfigured {
			continue
		}
		text := "policy " + p.Policy.Name
		if p.ViaGroup != nil {
			text = "group " + p.ViaGroup.Name + " " + text
		}
		if n := len(p.Steps); n > 1 {
			text = "as " + p.Steps[n-1].Name + ", " + text
		}
		return text
	}
	return ""
}
