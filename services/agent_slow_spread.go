package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/tenancy"
)

// Batch analysis over stored history: R-SLOW-SPREAD (detect/slow_spread.go).
//
// Once a day, per workspace, the job reads which AWS services each role and
// IAM user called in the last SlowSpreadHistory + SlowSpreadWindow of the
// evidence store, and raises an alert for one that spread slowly to services
// it had not called in SlowSpreadHistory. The alert is written as every other rule's
// (upsertAgentAlert): settings, suppressions, cases and delivery apply.
//
// What AuthSec could not see is not new. A connection counts only when, before
// the window, it brought events that the stream's selection leaves out, on
// slowSpreadVisibleDays different days, the last at most slowSpreadVisibleGap
// before it: every management event reached AuthSec then (ForwardAllManagementEvents, a scan or a backfill). Without this check,
// turning the forwarding on would make every service new for everybody.
//
// Nor is what AuthSec has deleted: with a retention shorter than the read, an
// ordinary call from before it is gone while rarer, longer-kept ones remain, so
// the workspace is skipped.
//
// Left out: calls AWS makes for an identity (invokedBy), service-linked roles,
// console sessions, IAM Identity Center roles, declared automation and AuthSec's
// roles. A person with an IAM user or a SAML role on the command line is not
// told apart from a program: suppress the rule for them.
//
// The job keeps no state: a second run finds the alert of the first and counts
// only what came after it.

const (
	slowSpreadVisibleDays = 10
	slowSpreadVisibleGap  = 3 * 24 * time.Hour
	slowSpreadEvery       = 24 * time.Hour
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

type slowSpreadCandidate struct {
	connector uuid.UUID
	principal string
	firsts    []detect.ServiceFirst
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
	} else if ok, reason := AgentEvidenceStatus(s.db); !ok {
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
		keep, err := readEvidenceRetention(tx, ws)
		if err != nil || time.Duration(keep.Days[EvidenceClassDefault])*24*time.Hour < detect.SlowSpreadHistory+detect.SlowSpreadWindow {
			return err
		}
		found, err = slowSpreadCandidates(tx, ws, now)
		return err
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
	var visible []uuid.UUID
	if err := tx.Raw(`SELECT connector_id FROM agent_evidence_event
	                   WHERE workspace_id = ? AND provider = 'aws' AND connector_id IS NOT NULL AND event_time >= ? AND event_time < ?
	                     AND `+notRemovedConnectorSQL("agent_evidence_event", "connector_id")+` AND NOT `+sel+`
	                   GROUP BY connector_id HAVING count(DISTINCT (event_time AT TIME ZONE 'UTC')::date) >= ? AND max(event_time) >= ?`,
		append(append([]any{ws, from, start}, args...), slowSpreadVisibleDays, start.Add(-slowSpreadVisibleGap))...).Scan(&visible).Error; err != nil || len(visible) == 0 {
		return nil, err
	}
	var rows []struct {
		ConnectorID uuid.UUID
		Principal   string
		EventSource string
		First       time.Time
	}
	if err := tx.Raw(`SELECT connector_id, principal, event_source, min(event_time) AS first FROM agent_evidence_event
	                   WHERE workspace_id = ? AND connector_id IN ? AND event_time >= ? AND event_time <= ? AND event_source <> ''
	                     AND `+slowSpreadCallsSQL+`
	                   GROUP BY 1, 2, 3 ORDER BY 1, 2`, ws, visible, from, now).Scan(&rows).Error; err != nil {
		return nil, err
	}
	var out []slowSpreadCandidate
	for i := 0; i < len(rows); {
		c := slowSpreadCandidate{connector: rows[i].ConnectorID, principal: rows[i].Principal}
		for ; i < len(rows) && rows[i].ConnectorID == c.connector && rows[i].Principal == c.principal; i++ {
			c.firsts = append(c.firsts, detect.ServiceFirst{Service: rows[i].EventSource, First: rows[i].First})
		}
		if detect.SlowSpread(c.firsts, now, time.Time{}) != nil {
			out = append(out, c)
		}
	}
	return out, nil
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
	}); err != nil || e.EventID == "" || env.isOwn(e) || detect.DeclaredAny(env.automations, e) {
		return false, err
	}
	subj, err := resolver.Resolve(ctx, ws, c.connector, e.Attribution())
	if err != nil || subj.IdentityID == uuid.Nil {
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
	                     AND `+slowSpreadCallsSQL+` ORDER BY id LIMIT 1`, ws, c.principal, f.First, c.connector, f.Service).Scan(&rows).Error; err != nil || len(rows) == 0 {
		return agentruntime.Event{}, false, err
	}
	e, ok := agentEventFromRecord(rows[0].Body)
	return e, ok, nil
}

// RunSlowSpreadWorker analyses every workspace once a day, on one replica.
// AUTHSEC_DISABLE_HISTORY_ANALYSIS=true turns it off.
func RunSlowSpreadWorker(ctx context.Context, db *gorm.DB) {
	if os.Getenv("AUTHSEC_DISABLE_HISTORY_ANALYSIS") == "true" {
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
