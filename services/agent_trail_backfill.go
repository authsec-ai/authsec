package services

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
)

// Trail-bucket backfill (SPEC-secops-backend-upgrade W1, C1).
//
// A trail delivers its log files to S3 as
// <prefix>/AWSLogs/[<org-id>/]<account>/CloudTrail/<region>/YYYY/MM/DD/<file>.json.gz,
// each a gzipped {"Records": [...]} of CloudTrail records. A backfill reads
// the files of one window (list + get, gunzip, parse) with the connector's
// own discovery-role session (AWSOnboardingService.ConfigForConnector, as
// CloudTrail polling) and hands the records to the agent-runtime sinks with
// delivery trail_backfill -- idempotent by eventID like every other path, so
// what the stream or the poller already delivered is stored once.
//
// A backfill is asked for per connector and window
// (POST /api/iga/v1/agent-runtime/backfill, tier 1) or queued automatically
// by the coverage worker for the window an event stream was silent.
//
// LIMITATION: the AuthSec discovery role does not grant s3:ListBucket or
// s3:GetObject on the trail's bucket today; until the customer adds them for
// the trail bucket (decision 3: AuthSec generates, the customer applies), a
// backfill fails with access denied, recorded on the row.

// Backfill limits.
const (
	TrailBackfillMaxWindow  = 7 * 24 * time.Hour
	TrailBackfillMaxAge     = 365 * 24 * time.Hour
	TrailBackfillMaxObjects = 5000
	trailBackfillLease      = 30 * time.Minute
	trailBackfillFileSlack  = time.Hour
	trailBackfillMaxFile    = 64 << 20
)

// TrailBucketAPI is the slice of S3 a backfill uses (a fake in tests).
type TrailBucketAPI interface {
	ListObjectsV2(ctx context.Context, in *s3.ListObjectsV2Input, opts ...func(*s3.Options)) (*s3.ListObjectsV2Output, error)
	GetObject(ctx context.Context, in *s3.GetObjectInput, opts ...func(*s3.Options)) (*s3.GetObjectOutput, error)
}

// TrailLocation is where a trail's log files of one account are.
type TrailLocation struct {
	Bucket    string
	Prefix    string // the trail's S3KeyPrefix, "" when none
	AccountID string
	OrgID     string // set for an organization trail
}

func (l TrailLocation) base() string {
	p := strings.Trim(l.Prefix, "/")
	if p != "" {
		p += "/"
	}
	p += "AWSLogs/"
	if l.OrgID != "" {
		p += l.OrgID + "/"
	}
	return p + l.AccountID + "/CloudTrail/"
}

// TrailReadStats is what one read did.
type TrailReadStats struct {
	Objects int  `json:"objects_read"`
	Events  int  `json:"events_read"`
	Partial bool `json:"partial"`
}

// trailFileStamp is the delivery time in a log file's name
// (<acct>_CloudTrail_<region>_<YYYYMMDDTHHmmZ>_<id>.json.gz); false when the
// name does not carry one.
func trailFileStamp(key string) (time.Time, bool) {
	name := key[strings.LastIndex(key, "/")+1:]
	parts := strings.Split(name, "_")
	for _, p := range parts {
		if len(p) == 14 && p[8] == 'T' && p[13] == 'Z' {
			if t, err := time.Parse("20060102T1504Z", p); err == nil {
				return t, true
			}
		}
	}
	return time.Time{}, false
}

// TrailProgress is how far a window read is: (region, day) prefixes read of
// the total, the prefix just read, and the counts so far (SecOps C1).
type TrailProgress struct {
	UnitsTotal int
	UnitsDone  int
	Ref        string // "<region>/YYYY/MM/DD"
	Stats      TrailReadStats
}

// ReadTrailWindow reads the log files of [from, to) of the given regions
// (every region the bucket holds when none) and hands each file's records of
// the account, inside the window, to sink. It stops after maxObjects files
// (partial).
func ReadTrailWindow(ctx context.Context, api TrailBucketAPI, loc TrailLocation, regions []string,
	from, to time.Time, maxObjects int, sink func([]agentruntime.Event) error) (TrailReadStats, error) {
	return ReadTrailWindowProgress(ctx, api, loc, regions, from, to, maxObjects, sink, nil)
}

// trailWindowDays is the number of UTC days [from, to) touches.
func trailWindowDays(from, to time.Time) int {
	n := 0
	for day := time.Date(from.Year(), from.Month(), from.Day(), 0, 0, 0, 0, time.UTC); day.Before(to); day = day.Add(24 * time.Hour) {
		n++
	}
	return n
}

// ReadTrailWindowProgress is ReadTrailWindow reporting progress: once when
// the regions are known (nothing read yet) and after every (region, day)
// prefix. progress nil reports nothing. How events are read and handed to
// sink is unchanged.
func ReadTrailWindowProgress(ctx context.Context, api TrailBucketAPI, loc TrailLocation, regions []string,
	from, to time.Time, maxObjects int, sink func([]agentruntime.Event) error, progress func(TrailProgress)) (TrailReadStats, error) {
	var st TrailReadStats
	if maxObjects <= 0 {
		maxObjects = TrailBackfillMaxObjects
	}
	base := loc.base()
	if len(regions) == 0 {
		out, err := api.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String(loc.Bucket), Prefix: aws.String(base), Delimiter: aws.String("/")})
		if err != nil {
			return st, fmt.Errorf("list regions: %w", err)
		}
		for _, cp := range out.CommonPrefixes {
			r := strings.TrimSuffix(strings.TrimPrefix(aws.ToString(cp.Prefix), base), "/")
			if r != "" {
				regions = append(regions, r)
			}
		}
		sort.Strings(regions)
	}
	from, to = from.UTC(), to.UTC()
	total, done := len(regions)*trailWindowDays(from, to), 0
	if progress != nil {
		progress(TrailProgress{UnitsTotal: total})
	}
	for _, region := range regions {
		for day := time.Date(from.Year(), from.Month(), from.Day(), 0, 0, 0, 0, time.UTC); day.Before(to); day = day.Add(24 * time.Hour) {
			prefix := base + region + "/" + day.Format("2006/01/02") + "/"
			var token *string
			for {
				out, err := api.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String(loc.Bucket), Prefix: aws.String(prefix), ContinuationToken: token})
				if err != nil {
					return st, fmt.Errorf("list %s: %w", prefix, err)
				}
				for _, obj := range out.Contents {
					key := aws.ToString(obj.Key)
					if stamp, ok := trailFileStamp(key); ok && (stamp.Before(from.Add(-trailBackfillFileSlack)) || stamp.After(to.Add(trailBackfillFileSlack))) {
						continue
					}
					if st.Objects >= maxObjects {
						st.Partial = true
						return st, nil
					}
					events, err := readTrailFile(ctx, api, loc, key, from, to)
					st.Objects++
					if err != nil {
						return st, fmt.Errorf("read %s: %w", key, err)
					}
					if len(events) == 0 {
						continue
					}
					st.Events += len(events)
					if err := sink(events); err != nil {
						return st, err
					}
				}
				if !aws.ToBool(out.IsTruncated) || out.NextContinuationToken == nil {
					break
				}
				token = out.NextContinuationToken
			}
			done++
			if progress != nil {
				progress(TrailProgress{UnitsTotal: total, UnitsDone: done, Ref: region + "/" + day.Format("2006/01/02"), Stats: st})
			}
		}
	}
	return st, nil
}

// readTrailFile gets, gunzips and parses one log file; it keeps the
// records of the location's account inside [from, to).
func readTrailFile(ctx context.Context, api TrailBucketAPI, loc TrailLocation, key string, from, to time.Time) ([]agentruntime.Event, error) {
	out, err := api.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(loc.Bucket), Key: aws.String(key)})
	if err != nil {
		return nil, err
	}
	defer out.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(out.Body, trailBackfillMaxFile+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > trailBackfillMaxFile {
		return nil, errors.New("log file larger than 64 MiB")
	}
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		raw, err = io.ReadAll(io.LimitReader(zr, 8*trailBackfillMaxFile+1))
		_ = zr.Close()
		if err != nil {
			return nil, err
		}
		if len(raw) > 8*trailBackfillMaxFile {
			return nil, errors.New("log file decompresses beyond 512 MiB")
		}
	}
	var doc struct {
		Records []json.RawMessage `json:"Records"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("not a CloudTrail log file: %w", err)
	}
	var events []agentruntime.Event
	for _, r := range doc.Records {
		e, err := agentruntime.ParseCloudTrailRecord(r)
		if err != nil || len(e.EventID) > agentEventMaxIDLen {
			continue
		}
		if e.AccountID != loc.AccountID || e.EventTime.Before(from) || !e.EventTime.Before(to) {
			continue
		}
		events = append(events, e)
	}
	return events, nil
}

/* ------------------------------------------------------------------------- */
/*                                The service                                 */
/* ------------------------------------------------------------------------- */

// TrailBackfill is one agent_trail_backfill row.
type TrailBackfill struct {
	ID          uuid.UUID  `json:"id" gorm:"column:id"`
	WorkspaceID uuid.UUID  `json:"-" gorm:"column:workspace_id"`
	ConnectorID uuid.UUID  `json:"connector_id" gorm:"column:connector_id"`
	WindowFrom  time.Time  `json:"window_from" gorm:"column:window_from"`
	WindowTo    time.Time  `json:"window_to" gorm:"column:window_to"`
	Cause       string     `json:"cause" gorm:"column:cause"`
	HeartbeatID *uuid.UUID `json:"heartbeat_id" gorm:"column:heartbeat_id"`
	State       string     `json:"state" gorm:"column:state"`
	RequestedBy *uuid.UUID `json:"requested_by" gorm:"column:requested_by"`
	ObjectsRead int        `json:"objects_read" gorm:"column:objects_read"`
	EventsRead  int        `json:"events_read" gorm:"column:events_read"`
	Partial     bool       `json:"partial" gorm:"column:partial"`
	LastError   string     `json:"last_error" gorm:"column:last_error"`
	CreatedAt   time.Time  `json:"created_at" gorm:"column:created_at"`
	StartedAt   *time.Time `json:"started_at" gorm:"column:started_at"`
	FinishedAt  *time.Time `json:"finished_at" gorm:"column:finished_at"`
	// Progress (migration 251, SecOps C1): (region, day) prefixes read of the
	// total, the prefix just read and when. Zero until 251 is verified.
	UnitsTotal  int        `json:"units_total" gorm:"column:units_total"`
	UnitsDone   int        `json:"units_done" gorm:"column:units_done"`
	ProgressRef string     `json:"progress_ref" gorm:"column:progress_ref"`
	ProgressAt  *time.Time `json:"progress_at" gorm:"column:progress_at"`
	// Attempts is how many runs could not get every event processed; RetryAt is
	// when a queued one runs again (572).
	Attempts int        `json:"attempts" gorm:"column:attempts"`
	RetryAt  *time.Time `json:"retry_at" gorm:"column:retry_at"`
	// Percent is units_done of units_total (100 when done); null while the
	// total is unknown.
	Percent *int `json:"percent" gorm:"-"`
}

const trailBackfillColumns = `id, workspace_id, connector_id, window_from, window_to, cause, heartbeat_id, state, requested_by,
	objects_read, events_read, partial, last_error, created_at, started_at, finished_at`

// trailBackfillProgressColumns are the 251 columns, read once it verified.
const trailBackfillProgressColumns = `, units_total, units_done, progress_ref, progress_at`

// backfillColumns is the select list: with progress once 170/250/251
// verified (AWSConnectStatus) and retries once 572 did, without before (an
// older schema).
func (s *TrailBackfillService) backfillColumns() string {
	cols := trailBackfillColumns
	// TENANT-EXEMPT: the 170/250/251 schema check reads the Postgres catalog only.
	if ok, _ := AWSConnectStatus(s.db); ok {
		cols += trailBackfillProgressColumns
	}
	if pollPendingReady(s.db) { // TENANT-EXEMPT: catalog-only schema check
		cols += ", attempts, retry_at"
	}
	return cols
}

// backfillPercent is the completion of a backfill: 100 when done, null
// while its total is unknown, else units_done of units_total.
func backfillPercent(b TrailBackfill) *int {
	var p int
	switch {
	case b.State == "done":
		p = 100
	case b.UnitsTotal <= 0:
		return nil
	default:
		p = b.UnitsDone * 100 / b.UnitsTotal
		if p > 100 {
			p = 100
		}
	}
	return &p
}

func withPercent(rows []TrailBackfill) []TrailBackfill {
	for i := range rows {
		rows[i].Percent = backfillPercent(rows[i])
	}
	return rows
}

// BackfillConnectorProgress is one connector's backfills in short: how many
// are queued or running, the newest one and its completion.
type BackfillConnectorProgress struct {
	ConnectorID uuid.UUID  `json:"connector_id"`
	Active      int        `json:"active"`
	LatestID    uuid.UUID  `json:"latest_id"`
	LatestState string     `json:"latest_state"`
	Percent     *int       `json:"percent"`
	EventsRead  int        `json:"events_read"`
	ProgressAt  *time.Time `json:"progress_at"`
}

// BackfillProgressByConnector summarises rows (newest first) per connector.
func BackfillProgressByConnector(rows []TrailBackfill) []BackfillConnectorProgress {
	idx := map[uuid.UUID]int{}
	out := []BackfillConnectorProgress{}
	for _, b := range rows {
		i, ok := idx[b.ConnectorID]
		if !ok {
			out = append(out, BackfillConnectorProgress{ConnectorID: b.ConnectorID, LatestID: b.ID, LatestState: b.State,
				Percent: backfillPercent(b), EventsRead: b.EventsRead, ProgressAt: b.ProgressAt})
			i = len(out) - 1
			idx[b.ConnectorID] = i
		}
		if b.State == "queued" || b.State == "running" {
			out[i].Active++
		}
	}
	return out
}

// TrailLocator finds a connector's trail bucket and an S3 client for it.
type TrailLocator func(ctx context.Context, ws, connectorID uuid.UUID, accountID string) (TrailBucketAPI, TrailLocation, error)

// TrailBackfillService queues and runs backfills.
type TrailBackfillService struct {
	db       *gorm.DB
	now      func() time.Time
	locate   TrailLocator
	dispatch func(ctx context.Context, ws, connectorID uuid.UUID, events []agentruntime.Event) error
}

// NewTrailBackfillService builds the service. locate nil: backfills can be
// queued but not run (no AWS credentials on this server).
func NewTrailBackfillService(db *gorm.DB, locate TrailLocator) *TrailBackfillService {
	return &TrailBackfillService{db: db, now: time.Now, locate: locate, dispatch: agentruntime.Dispatch}
}

// WithDispatch replaces agentruntime.Dispatch (tests).
func (s *TrailBackfillService) WithDispatch(f func(ctx context.Context, ws, connectorID uuid.UUID, events []agentruntime.Event) error) *TrailBackfillService {
	s.dispatch = f
	return s
}

// WithClock replaces the wall clock (tests).
func (s *TrailBackfillService) WithClock(now func() time.Time) *TrailBackfillService {
	s.now = now
	return s
}

// Request is POST /agent-runtime/backfill: queue a backfill of [from, to)
// for one AWS connector of ws (another workspace's connector is 404). The
// window is at most 7 days, ends no later than now, and starts within a year.
func (s *TrailBackfillService) Request(ctx context.Context, ws, connectorID, actor uuid.UUID, from, to time.Time) (*TrailBackfill, error) {
	now := s.now().UTC()
	from, to = from.UTC(), to.UTC()
	switch {
	case !to.After(from):
		return nil, GovBadParam("to", "to must be after from.")
	case to.Sub(from) > TrailBackfillMaxWindow:
		return nil, GovBadParam("to", "A backfill window is at most 7 days.")
	case to.After(now.Add(time.Minute)):
		return nil, GovBadParam("to", "to must not be in the future.")
	case now.Sub(from) > TrailBackfillMaxAge:
		return nil, GovBadParam("from", "from must be within the last year.")
	}
	var out TrailBackfill
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		conn, err := loadAWSConnector(tx, ws, connectorID)
		if err != nil {
			return err
		}
		if conn.Status == models.CloudConnectorRevoked {
			return govConflict("connector_revoked", "The connector is revoked.", nil)
		}
		return tx.Raw(`INSERT INTO agent_trail_backfill (workspace_id, connector_id, window_from, window_to, cause, requested_by)
		               VALUES (?, ?, ?, ?, 'manual', ?) RETURNING `+s.backfillColumns(), ws, connectorID, from, to, actor).Scan(&out).Error
	})
	if errors.Is(err, repositories.ErrCloudConnectorNotFound) {
		return nil, govErr(http.StatusNotFound, "not_found", "Not found.", nil)
	}
	if err != nil {
		return nil, err
	}
	out.Percent = backfillPercent(out)
	return &out, nil
}

// List is GET /agent-runtime/backfill: the workspace's newest 100 backfills.
func (s *TrailBackfillService) List(ctx context.Context, ws uuid.UUID) ([]TrailBackfill, error) {
	return s.ListFor(ctx, ws, nil)
}

// ListFor is List narrowed to one connector of ws when connectorID is set
// (another workspace's connector simply has no rows here).
func (s *TrailBackfillService) ListFor(ctx context.Context, ws uuid.UUID, connectorID *uuid.UUID) ([]TrailBackfill, error) {
	var out []TrailBackfill
	cols := s.backfillColumns()
	err := tenancy.InWorkspaceRead(ctx, s.db, ws, func(tx *gorm.DB) error {
		if connectorID != nil {
			return tx.Raw(`SELECT `+cols+` FROM agent_trail_backfill WHERE workspace_id = ? AND connector_id = ?
			               ORDER BY created_at DESC, id DESC LIMIT 100`, ws, *connectorID).Scan(&out).Error
		}
		// A removed integration's backfills are not current (DECISION PV-3).
		return tx.Raw(`SELECT `+cols+` FROM agent_trail_backfill WHERE workspace_id = ?
		               AND `+notRemovedConnectorSQL("agent_trail_backfill", "connector_id")+`
		               ORDER BY created_at DESC, id DESC LIMIT 100`, ws).Scan(&out).Error
	})
	if out == nil {
		out = []TrailBackfill{}
	}
	return withPercent(out), err
}

// trailBackfillRetries is how long after each run that left events unprocessed
// the next one starts. The run after the last of them ends the backfill failed.
var trailBackfillRetries = []time.Duration{5 * time.Minute, 15 * time.Minute, time.Hour, 4 * time.Hour}

// backfillDueSQL is the condition of a backfill to run at the time given twice:
// queued and not waiting for a retry, or running with an expired lease.
func backfillDueSQL(retries bool) string {
	if !retries {
		return `(state = 'queued' OR (state = 'running' AND leased_until < ?))`
	}
	return `((state = 'queued' AND COALESCE(retry_at <= ?, true)) OR (state = 'running' AND leased_until < ?))`
}

func backfillDueArgs(retries bool, now time.Time) []any {
	if !retries {
		return []any{now}
	}
	return []any{now, now}
}

// RunDue claims and runs due backfills (queued, or running with an expired
// lease), at most max, and returns how many it ran.
func (s *TrailBackfillService) RunDue(ctx context.Context, max int) (int, error) {
	var due []struct {
		WorkspaceID uuid.UUID
		ID          uuid.UUID
	}
	retries := pollPendingReady(s.db) // TENANT-EXEMPT: catalog-only schema check
	// TENANT-EXEMPT: the backfill worker runs across workspaces (no request tenant) and lists due backfill ids only; each is claimed, run and recorded in its own workspace_id-bound RLS transaction.
	if err := s.db.WithContext(ctx).Raw(`SELECT workspace_id, id FROM agent_trail_backfill
	                                    WHERE `+backfillDueSQL(retries)+`
	                                      -- never for a removed integration
	                                      AND NOT EXISTS (SELECT 1 FROM cloud_connector c WHERE c.workspace_id = agent_trail_backfill.workspace_id
	                                                        AND c.id = agent_trail_backfill.connector_id AND c.status = 'revoked')
	                                    ORDER BY created_at LIMIT ?`, append(backfillDueArgs(retries, s.now().UTC()), max)...).Scan(&due).Error; err != nil {
		return 0, err
	}
	ran := 0
	for _, d := range due {
		if ctx.Err() != nil {
			return ran, ctx.Err()
		}
		ok, err := s.Run(ctx, d.WorkspaceID, d.ID)
		if err != nil {
			log.Printf("[trail-backfill] workspace=%s backfill=%s: %v", d.WorkspaceID, d.ID, err)
		}
		if ok {
			ran++
		}
	}
	return ran, nil
}

// Run claims one backfill and runs it to done or failed, or queues it again
// when its events could not all be processed. false: another worker holds it,
// or its next run is not due.
func (s *TrailBackfillService) Run(ctx context.Context, ws, id uuid.UUID) (bool, error) {
	now := s.now().UTC()
	retries := pollPendingReady(s.db) // TENANT-EXEMPT: catalog-only schema check
	var b TrailBackfill
	var account string
	err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		var rows []TrailBackfill
		if err := tx.Raw(`UPDATE agent_trail_backfill SET state = 'running', started_at = COALESCE(started_at, ?), leased_until = ?
		                   WHERE workspace_id = ? AND id = ? AND `+backfillDueSQL(retries)+`
		                   RETURNING `+s.backfillColumns(), append([]any{now, now.Add(trailBackfillLease), ws, id},
			backfillDueArgs(retries, now)...)...).Scan(&rows).Error; err != nil {
			return err
		}
		if len(rows) == 0 {
			return nil
		}
		b = rows[0]
		conn, err := loadAWSConnector(tx, ws, b.ConnectorID)
		if err != nil && !errors.Is(err, repositories.ErrCloudConnectorNotFound) {
			return err
		}
		account = conn.AccountID
		return nil
	})
	if err != nil || b.ID == uuid.Nil {
		return false, err
	}
	stats, left, runErr := s.execute(ctx, ws, b, account)
	done := s.now().UTC()
	state, msg, finished := "done", "", &done
	var retryAt *time.Time
	if runErr != nil {
		state, msg = "failed", truncate(runErr.Error(), 2000)
		if left > 0 && retries && b.Attempts < len(trailBackfillRetries) {
			at := done.Add(trailBackfillRetries[b.Attempts])
			state, finished, retryAt = "queued", nil, &at
		}
	}
	err = tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
		if err := tx.Exec(`UPDATE agent_trail_backfill SET state = ?, objects_read = ?, events_read = ?, partial = ?, last_error = ?,
		                       finished_at = ?, leased_until = NULL
		                 WHERE workspace_id = ? AND id = ?`, state, stats.Objects, stats.Events, stats.Partial, msg,
			finished, ws, b.ID).Error; err != nil || !retries {
			return err
		}
		return tx.Exec(`UPDATE agent_trail_backfill SET retry_at = ?, attempts = attempts + CASE WHEN ? THEN 1 ELSE 0 END
		                 WHERE workspace_id = ? AND id = ?`, retryAt, left > 0, ws, b.ID).Error
	})
	return true, err
}

// execute reads the window's log files and hands their events on. left is how
// many events were not processed when that is the only thing that went wrong:
// a file that cannot be read ends the run, an event that cannot does not.
func (s *TrailBackfillService) execute(ctx context.Context, ws uuid.UUID, b TrailBackfill, account string) (stats TrailReadStats, left int, err error) {
	if account == "" {
		return stats, 0, errors.New("the connector is gone or has no AWS account")
	}
	if s.locate == nil {
		return stats, 0, errors.New("no AWS credentials on this server (VAULT_ADDR/VAULT_TOKEN not configured)")
	}
	api, loc, err := s.locate(ctx, ws, b.ConnectorID, account)
	if err != nil {
		return stats, 0, err
	}
	dctx := agentruntime.WithDelivery(ctx, agentruntime.Delivery{Kind: agentruntime.DeliveryTrailBackfill,
		Ref: HeartbeatRef(b.ConnectorID) + "/backfill"})
	d := newDelivery(ws, b.ConnectorID, s.dispatch)
	var failed error
	stats, err = ReadTrailWindowProgress(ctx, api, loc, nil, b.WindowFrom, b.WindowTo, TrailBackfillMaxObjects, func(events []agentruntime.Event) error {
		rest, derr := d.deliver(dctx, events)
		if derr != nil && failed == nil {
			failed = derr
		}
		left += len(rest)
		return ctx.Err()
	}, s.progressWriter(ctx, ws, b.ID))
	if err != nil {
		return stats, 0, err
	}
	if failed != nil {
		err = fmt.Errorf("%d of %d events were not processed: %w", left, stats.Events, failed)
	}
	return stats, left, err
}

// trailProgressEvery bounds how often a running backfill writes progress.
const trailProgressEvery = 2 * time.Second

// progressWriter records a running backfill's progress (251) in its own
// workspace transaction, at most every trailProgressEvery and always for the
// first report and the last unit. A failed write is logged and the read goes
// on: progress is information, never a reason to fail a backfill. nil (no
// progress) until 251 verified.
func (s *TrailBackfillService) progressWriter(ctx context.Context, ws, id uuid.UUID) func(TrailProgress) {
	// TENANT-EXEMPT: the 170/250/251 schema check reads the Postgres catalog only.
	if ok, _ := AWSConnectStatus(s.db); !ok {
		return nil
	}
	var last time.Time
	return func(p TrailProgress) {
		now := s.now().UTC()
		final := p.UnitsTotal > 0 && p.UnitsDone >= p.UnitsTotal
		if !last.IsZero() && !final && now.Sub(last) < trailProgressEvery {
			return
		}
		last = now
		ref := p.Ref
		if len(ref) > 200 {
			ref = ref[:200]
		}
		err := tenancy.InWorkspace(ctx, s.db, ws, func(tx *gorm.DB) error {
			return tx.Exec(`UPDATE agent_trail_backfill SET units_total = ?, units_done = ?, progress_ref = ?, progress_at = ?,
			                       objects_read = ?, events_read = ?
			                 WHERE workspace_id = ? AND id = ? AND state = 'running'`,
				p.UnitsTotal, p.UnitsDone, ref, now, p.Stats.Objects, p.Stats.Events, ws, id).Error
		})
		if err != nil {
			log.Printf("[trail-backfill] workspace=%s backfill=%s progress write failed: %v", ws, id, err)
		}
	}
}

// AWSTrailLocator is the production locator: the connector's discovery-role
// session (ConfigForConnector), DescribeTrails for the trail logging the
// account (multi-region preferred), and an S3 client in the trail's home
// region. An organization trail's org id is read from the bucket's AWSLogs/
// listing.
func AWSTrailLocator(svc *AWSOnboardingService) TrailLocator {
	return func(ctx context.Context, ws, connectorID uuid.UUID, accountID string) (TrailBucketAPI, TrailLocation, error) {
		cfg, _, err := svc.ConfigForConnector(ctx, ws, connectorID, "")
		if err != nil {
			return nil, TrailLocation{}, err
		}
		resp, err := cloudtrail.NewFromConfig(cfg).DescribeTrails(ctx, &cloudtrail.DescribeTrailsInput{IncludeShadowTrails: aws.Bool(true)})
		if err != nil {
			return nil, TrailLocation{}, fmt.Errorf("describe trails: %w", err)
		}
		var pick *struct {
			bucket, prefix, region string
			org                    bool
		}
		for _, t := range resp.TrailList {
			if aws.ToString(t.S3BucketName) == "" {
				continue
			}
			c := &struct {
				bucket, prefix, region string
				org                    bool
			}{aws.ToString(t.S3BucketName), aws.ToString(t.S3KeyPrefix), aws.ToString(t.HomeRegion), aws.ToBool(t.IsOrganizationTrail)}
			if pick == nil || aws.ToBool(t.IsMultiRegionTrail) {
				pick = c
			}
			if aws.ToBool(t.IsMultiRegionTrail) {
				break
			}
		}
		if pick == nil {
			return nil, TrailLocation{}, errors.New("no trail delivering to S3 is visible to the connector")
		}
		if pick.region != "" {
			cfg.Region = pick.region
		}
		api := s3.NewFromConfig(cfg)
		loc := TrailLocation{Bucket: pick.bucket, Prefix: pick.prefix, AccountID: accountID}
		if pick.org {
			base := strings.Trim(pick.prefix, "/")
			if base != "" {
				base += "/"
			}
			out, err := api.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String(pick.bucket), Prefix: aws.String(base + "AWSLogs/"), Delimiter: aws.String("/")})
			if err != nil {
				return nil, TrailLocation{}, fmt.Errorf("list organization prefix: %w", err)
			}
			for _, cp := range out.CommonPrefixes {
				p := strings.TrimSuffix(strings.TrimPrefix(aws.ToString(cp.Prefix), base+"AWSLogs/"), "/")
				if strings.HasPrefix(p, "o-") {
					loc.OrgID = p
					break
				}
			}
		}
		return api, loc, nil
	}
}

// RunAgentTrailBackfillWorker runs due backfills every minute.
// AUTHSEC_DISABLE_TRAIL_BACKFILL_WORKER=true turns it off.
func RunAgentTrailBackfillWorker(ctx context.Context, db *gorm.DB, locate TrailLocator) {
	if os.Getenv("AUTHSEC_DISABLE_TRAIL_BACKFILL_WORKER") == "true" {
		log.Printf("[trail-backfill] worker not started: AUTHSEC_DISABLE_TRAIL_BACKFILL_WORKER=true")
		return
	}
	svc := NewTrailBackfillService(db, locate)
	for {
		// TENANT-EXEMPT: the 170 schema check reads the Postgres catalog only.
		if ok, reason := AgentEvidenceStatus(db); !ok {
			agentEvidenceGate.logWait("trail backfill worker", reason)
		} else if _, err := svc.RunDue(ctx, 5); err != nil && ctx.Err() == nil {
			log.Printf("[trail-backfill] %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}
