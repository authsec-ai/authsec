package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"slices"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/tenancy"
)

// Batch analysis over stored history: R-SLOW-SPREAD (detect/slow_spread.go).
//
// The AWS part; agent_slow_spread_azure.go and agent_slow_spread_gcp.go have
// Azure's and Google Cloud's.
//
// Once a day, per workspace, the job reads which AWS services each role and
// IAM user called in the last SlowSpreadHistory + SlowSpreadWindow of the
// evidence store, and raises an alert for one that spread slowly to services
// it had not called in SlowSpreadHistory. The alert is written as every other rule's
// (upsertAgentAlert): settings, suppressions, cases and delivery apply.
//
// What AuthSec could not see is not new. A region of a connection counts only
// when, from the start of the read to the window, it brought ordinary events
// that the stream's selection leaves out with no break over slowSpreadMaxGap:
// a sign that every management event reached AuthSec all that time
// (ForwardAllManagementEvents, a scan or a backfill). Without this check,
// turning the forwarding on would make every service new for everybody. A quiet
// region doesn't count, and a shorter break is not noticed. Where a scan's read
// of CloudTrail is known to have left part of that time out, what it did bring
// proves nothing: only what the stream delivered counts.
// A workload that moves here from a region AuthSec doesn't read still looks new.
//
// Nor is what AuthSec has deleted: with a retention shorter than the read, an
// ordinary call from before it is gone while rarer, longer-kept ones remain, so
// the workspace is skipped. After the retention is raised, the deleted days are
// a break as above.
//
// Left out: calls AWS makes for an identity (invokedBy), service-linked roles,
// console sessions, IAM Identity Center roles, declared automation and AuthSec's
// roles. A person with an IAM user or a SAML role on the command line is not
// told apart from a program: suppress the rule for them.
//
// The job keeps no state: a second run finds the alert of the first and counts
// only what came after it.

const (
	// slowSpreadMaxGap is in calendar days (UTC): Friday to Monday is 3.
	slowSpreadMaxGap = 3
	slowSpreadEvery  = 24 * time.Hour
	// slowSpreadKeep is how many days of ordinary events the read needs.
	slowSpreadKeep = int((detect.SlowSpreadHistory + detect.SlowSpreadWindow) / (24 * time.Hour))
	// slowSpreadStartDelay keeps the read out of a restart's first minutes.
	slowSpreadStartDelay = 10 * time.Minute
)

// SlowSpreadService runs the analysis.
type SlowSpreadService struct {
	db  *gorm.DB
	now func() time.Time
}

// NewSlowSpreadService builds the service over db.
func NewSlowSpreadService(db *gorm.DB) *SlowSpreadService {
	return &SlowSpreadService{db: db, now: time.Now}
}

// WithClock replaces the wall clock (tests).
func (s *SlowSpreadService) WithClock(now func() time.Time) *SlowSpreadService {
	s.now = now
	return s
}

// slowSpreadKept is how many days ws keeps ordinary events.
func slowSpreadKept(tx *gorm.DB, ws uuid.UUID) (int, error) {
	keep, err := readEvidenceRetention(tx, ws)
	return keep.Days[EvidenceClassDefault], err
}

func historyAnalysisDisabled() bool { return os.Getenv("AUTHSEC_DISABLE_HISTORY_ANALYSIS") == "true" }

// historyNeed is the state of detect.NeedHistory: whether the analysis can say
// anything about ws.
func historyNeed(tx *gorm.DB, ws uuid.UUID) (string, string, error) {
	if historyAnalysisDisabled() {
		return detect.CoverageUnavailable, "The daily analysis of stored events is switched off on this server (AUTHSEC_DISABLE_HISTORY_ANALYSIS).", nil
	}
	kept, err := slowSpreadKept(tx, ws)
	if err != nil {
		return "", "", err
	}
	if kept < slowSpreadKeep {
		return detect.CoverageUnavailable, fmt.Sprintf("Ordinary events are kept for %d days; the rule reads the last %d.", kept, slowSpreadKeep), nil
	}
	return detect.CoverageAvailable, "", nil
}

type slowSpreadCandidate struct {
	connector uuid.UUID
	principal string
	firsts    []detect.ServiceFirst
	calls     string // the SQL that selects the identity's own calls
}

// slowSpreadCallsSQL selects the calls an identity made itself.
const slowSpreadCallsSQL = `provider = 'aws' AND principal_kind IN ('AssumedRole', 'IAMUser') AND principal <> ''
	AND COALESCE(body->>'event_type', 'AwsApiCall') = 'AwsApiCall' AND COALESCE(body->>'invoked_by', '') = ''
	AND COALESCE(body->>'from_console', 'false') <> 'true'
	AND principal NOT LIKE '%/aws-service-role/%' AND principal NOT LIKE '%AWSReservedSSO\_%'`

// Run analyses ws and returns how many alerts it raised.
func (s *SlowSpreadService) Run(ctx context.Context, ws uuid.UUID) (int, error) {
	// TENANT-EXEMPT: the schema checks read the Postgres catalog only.
	if ok, reason := AgentAlertsStatus(s.db); !ok {
		agentAlertsGate.logWait("history analysis", reason)
		return 0, nil
	}
	// TENANT-EXEMPT: as above.
	if ok, reason := AgentEvidenceStatus(s.db); !ok {
		agentEvidenceGate.logWait("history analysis", reason)
		return 0, nil
	}
	resolver := agentruntime.Resolver()
	if resolver == nil {
		return 0, nil
	}
	now := s.now().UTC()
	var st AgentAlertSettings
	var found []slowSpreadCandidate
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		var err error
		if st, err = readAgentAlertSettings(tx, ws); err != nil || !st.DetectConfig().Enabled(detect.RSlowSpread) {
			return err
		}
		if kept, err := slowSpreadKept(tx, ws); err != nil || kept < slowSpreadKeep {
			return err
		}
		if found, err = slowSpreadCandidates(tx, ws, now); err != nil {
			return err
		}
		for _, cloud := range []slowSpreadCloud{slowSpreadAzure, slowSpreadGCP} {
			more, err := slowSpreadCloudCandidates(tx, ws, now, cloud)
			if err != nil {
				return err
			}
			found = append(found, more...)
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("history analysis: %w", err)
	}
	envs := map[uuid.UUID]*agentDetectEnv{}
	raised := 0
	var errs []error
	for _, c := range found {
		if ctx.Err() != nil {
			return raised, ctx.Err()
		}
		env := envs[c.connector]
		if env == nil {
			// TENANT-EXEMPT: not a statement here: loadAgentDetectEnv reads in its own workspace transaction.
			if env, err = loadAgentDetectEnv(ctx, s.db, ws, c.connector, now); err != nil {
				errs = append(errs, fmt.Errorf("detection context of %s: %w", c.connector, err))
				continue
			}
			envs[c.connector] = env
		}
		ok, err := s.raise(ctx, ws, c, st, env, resolver, now)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", c.principal, err))
		} else if ok {
			raised++
		}
	}
	return raised, errors.Join(errs...)
}

// slowSpreadCandidates reads the identities of ws that spread slowly, before
// earlier alerts are taken into account.
func slowSpreadCandidates(tx *gorm.DB, ws uuid.UUID, now time.Time) ([]slowSpreadCandidate, error) {
	sel, args, ok := streamSelectionSQL()
	if !ok {
		return nil, errors.New("the event stream's selection cannot be read")
	}
	from, start := now.Add(-detect.SlowSpreadHistory-detect.SlowSpreadWindow), now.Add(-detect.SlowSpreadWindow)
	var seen []struct {
		ConnectorID uuid.UUID
		Region      string
		Day         time.Time
		Streamed    bool
	}
	if err := tx.Raw(`SELECT DISTINCT connector_id, region, (event_time AT TIME ZONE 'UTC')::date AS day, source = ? AS streamed FROM agent_evidence_event
	                   WHERE workspace_id = ? AND provider = 'aws' AND connector_id IS NOT NULL AND event_time >= ? AND event_time < ?
	                     AND record_class = 'default' AND `+notRemovedConnectorSQL("agent_evidence_event", "connector_id")+` AND NOT `+sel+`
	                   ORDER BY 1, 2, 3`,
		append([]any{agentruntime.DeliveryAWSStream, ws, from, start}, args...)...).Scan(&seen).Error; err != nil {
		return nil, err
	}
	type place struct {
		connector uuid.UUID
		region    string
	}
	var cut []struct {
		ConnectorID uuid.UUID
		Region      string
	}
	if err := tx.Raw(`SELECT connector_id, region FROM cloud_trail_cursor
	                   WHERE workspace_id = ? AND stream = 'general' AND partial AND covered_from > ? AND window_from < ?`, ws, from, start).Scan(&cut).Error; err != nil {
		return nil, err
	}
	unread := map[place]bool{}
	for _, x := range cut {
		unread[place{x.ConnectorID, x.Region}] = true
	}
	days := map[place][]time.Time{}
	for _, x := range seen {
		if k := (place{x.ConnectorID, x.Region}); x.Streamed || !unread[k] {
			days[k] = append(days[k], x.Day)
		}
	}
	visible := map[place]bool{}
	connectors := map[uuid.UUID]bool{}
	for k, d := range days {
		if slowSpreadUnbroken(d, from, start) {
			visible[k], connectors[k.connector] = true, true
		}
	}
	if len(visible) == 0 {
		return nil, nil
	}
	var rows []struct {
		ConnectorID uuid.UUID
		Principal   string
		EventSource string
		Region      string
		First       time.Time
	}
	// The first call to each service wherever it was, then where that was: one
	// from a region that doesn't count says nothing about what is new.
	if err := tx.Raw(`SELECT DISTINCT ON (connector_id, principal, event_source) connector_id, principal, event_source, region, event_time AS first
	                   FROM agent_evidence_event
	                   WHERE workspace_id = ? AND connector_id IN ? AND event_time >= ? AND event_time <= ? AND event_source <> ''
	                     AND `+slowSpreadCallsSQL+`
	                   ORDER BY connector_id, principal, event_source, event_time, region`, ws, slices.Collect(maps.Keys(connectors)), from, now).Scan(&rows).Error; err != nil {
		return nil, err
	}
	var out []slowSpreadCandidate
	for i := 0; i < len(rows); {
		c := slowSpreadCandidate{connector: rows[i].ConnectorID, principal: rows[i].Principal, calls: slowSpreadCallsSQL}
		for ; i < len(rows) && rows[i].ConnectorID == c.connector && rows[i].Principal == c.principal; i++ {
			if !rows[i].First.Before(start) && !visible[place{c.connector, rows[i].Region}] {
				continue
			}
			c.firsts = append(c.firsts, detect.ServiceFirst{Service: rows[i].EventSource, First: rows[i].First})
		}
		if detect.SlowSpread(c.firsts, now, time.Time{}) != nil {
			out = append(out, c)
		}
	}
	return out, nil
}

// slowSpreadUnbroken reports whether the days (UTC, ascending) reach from from
// to start with no break over slowSpreadMaxGap.
func slowSpreadUnbroken(days []time.Time, from, start time.Time) bool {
	last := from.UTC().Truncate(24 * time.Hour)
	for _, d := range append(slices.Clone(days), start.UTC().Truncate(24*time.Hour)) {
		if d.Sub(last) > slowSpreadMaxGap*24*time.Hour {
			return false
		}
		last = d
	}
	return true
}

// raise writes c's alert unless an earlier one already counted its services.
func (s *SlowSpreadService) raise(ctx context.Context, ws uuid.UUID, c slowSpreadCandidate, st AgentAlertSettings,
	env *agentDetectEnv, resolver agentruntime.SubjectResolver, now time.Time) (bool, error) {
	last := c.firsts[0]
	for _, f := range c.firsts {
		if f.First.After(last.First) {
			last = f
		}
	}
	var e agentruntime.Event
	if err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) (err error) {
		e, _, err = slowSpreadCall(tx, ws, c, last)
		return err
	}); err != nil || e.EventID == "" || env.isOwn(e) || env.azureOwnApp(e) || detect.DeclaredAny(env.automations, e) {
		return false, err
	}
	subj, err := resolver.Resolve(ctx, ws, c.connector, alertSubjectAttribution(e))
	if err != nil || subj.IdentityID == uuid.Nil || subj.VendorApp {
		return false, err // an identity the inventory does not know yet: the next run
	}
	if subj.ConnectorID == uuid.Nil {
		subj.ConnectorID = c.connector
	}
	raised := false
	err = tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		// The sink's lock: one writer per identity.
		if err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtext(?))`, "agent_alert:"+ws.String()+":"+subj.IdentityID.String()).Error; err != nil {
			return err
		}
		var counted []time.Time
		if err := tx.Raw(`SELECT last_seen FROM agent_alert WHERE workspace_id = ? AND identity_id = ? AND detection = ?
		                   ORDER BY last_seen DESC LIMIT 1`, ws, subj.IdentityID, string(detect.RSlowSpread)).Scan(&counted).Error; err != nil {
			return err
		}
		var since time.Time
		if len(counted) == 1 {
			since = counted[0]
		}
		fresh := detect.SlowSpread(c.firsts, now, since)
		if fresh == nil {
			return nil
		}
		f := detect.Finding{Detection: detect.RSlowSpread, Severity: detect.SeverityMedium, Detail: detect.SlowSpreadDetail(fresh)}
		for _, x := range fresh {
			call, ok, err := slowSpreadCall(tx, ws, c, x)
			if err != nil {
				return err
			}
			if ok && len(f.Cites) < detect.MaxCites {
				f.Cites = append(f.Cites, detect.Cite{EventID: call.EventID, Time: call.EventTime})
			}
		}
		h := agentAlertHit{f: st.applySeverity([]detect.Finding{f})[0], e: e, historical: env.historical(e)}
		if h.sup = env.suppressions.match(subj.IdentityID, detect.RSlowSpread, e); h.sup != nil {
			if err := countAgentSuppressionHits(tx, ws, *h.sup, 1, e.EventTime.UTC()); err != nil {
				return err
			}
		}
		cov, err := ruleCoverageTx(tx, ws, now)
		if err != nil {
			return err
		}
		env.coverage = cov
		_, err = upsertAgentAlert(tx, ws, subj, st, h, time.Duration(st.DedupeWindowMinutes)*time.Minute, now, nil, env.coverageOf(detect.RSlowSpread))
		raised = err == nil
		return err
	})
	return raised, err
}

// slowSpreadCall reads c's first call to a service.
func slowSpreadCall(tx *gorm.DB, ws uuid.UUID, c slowSpreadCandidate, f detect.ServiceFirst) (agentruntime.Event, bool, error) {
	var rows []struct{ Body json.RawMessage }
	if err := tx.Raw(`SELECT body FROM agent_evidence_event
	                   WHERE workspace_id = ? AND principal = ? AND event_time = ? AND connector_id = ? AND event_source = ?
	                     AND `+c.calls+` ORDER BY id LIMIT 1`, ws, c.principal, f.First, c.connector, f.Service).Scan(&rows).Error; err != nil || len(rows) == 0 {
		return agentruntime.Event{}, false, err
	}
	e, ok := agentEventFromRecord(rows[0].Body)
	if e.Provider == agentruntime.ProviderAzure || e.Provider == agentruntime.ProviderGCP {
		e.PrincipalID = c.principal // the record keeps it in its principal column only
	}
	return e, ok, nil
}

// RunSlowSpreadWorker analyses every workspace once a day. Each replica has its
// own timer: runs don't overlap, and a repeated one raises nothing new.
// AUTHSEC_DISABLE_HISTORY_ANALYSIS=true turns it off.
func RunSlowSpreadWorker(ctx context.Context, db *gorm.DB) {
	if historyAnalysisDisabled() {
		log.Printf("[history-analysis] worker not started: AUTHSEC_DISABLE_HISTORY_ANALYSIS=true")
		return
	}
	svc := NewSlowSpreadService(db)
	for wait := slowSpreadStartDelay; ; wait = slowSpreadEvery {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		RunAsLeader(ctx, db, "agent-history-analysis", func() {
			wss, err := listWorkspaceIDs(ctx, db)
			if err != nil {
				log.Printf("[history-analysis] workspaces: %v", err)
				return
			}
			for _, ws := range wss {
				if ctx.Err() != nil {
					return
				}
				if n, err := svc.Run(ctx, ws); err != nil {
					log.Printf("[history-analysis] workspace %s: %v", ws, err)
				} else if n > 0 {
					log.Printf("[history-analysis] workspace %s: %d alerts", ws, n)
				}
			}
		})
	}
}
