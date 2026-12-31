package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/awsremediate"
	"github.com/authsec-ai/authsec/internal/tenancy"
)

// Reassessing one finding (migration 571, AS-508). A verified fix says its
// setting is in place; only a new reading of the resource says whether the
// exposure is gone, and the account's scan is up to six hours away. So the
// finding's own resource is read again, through the discovery role and with
// the scan's own calls, as soon as AWS shows the fix's settings in place, when
// a verified fix is found changed back, and whenever a person asks. The
// reading goes into the inventory and the workspace is re-evaluated: the
// finding closes, stays or reopens by the scan's one rule, never by a rule of
// its own.
//
// A reading that failed changes nothing: the finding keeps its last answer and
// the reassessment says which call failed. The queue is the table, so a
// restart loses none; ExposureSweep runs what is left.

// Who asked for a reassessment.
const (
	ReassessFixApplied  = "fix_applied"
	ReassessFixVerified = "fix_verified"
	ReassessFixChanged  = "fix_changed"
	ReassessPerson      = "person"
)

// What a reassessment found.
const (
	ReassessPresent    = "present"
	ReassessClear      = "clear"
	ReassessIncomplete = "incomplete"
)

const (
	reassessBudget = 2 * time.Minute
	// reassessLease: a run that hasn't finished by then died with its process.
	reassessLease = 5 * time.Minute
	reassessBatch = 50
)

// GovCodeNotReassessable: the finding's evidence isn't one resource's settings.
const GovCodeNotReassessable = "not_reassessable"

// ExposureReassessment is one reassessment as the API shows it.
type ExposureReassessment struct {
	ID            uuid.UUID  `json:"id"`
	Trigger       string     `json:"trigger"`
	RemediationID *uuid.UUID `json:"remediation_id"`
	RequestedBy   *uuid.UUID `json:"requested_by"`
	RequestedAt   time.Time  `json:"requested_at"`
	StartedAt     *time.Time `json:"started_at"`
	FinishedAt    *time.Time `json:"finished_at"`
	Outcome       string     `json:"outcome"` // "" until it finished
	Reason        string     `json:"reason"`
}

const reassessmentCols = `id, trigger, remediation_id, requested_by, requested_at, started_at, finished_at, outcome, reason`

func (r ExposureReassessment) utc() ExposureReassessment {
	r.RequestedAt = r.RequestedAt.UTC()
	r.StartedAt, r.FinishedAt = utcPtr(r.StartedAt), utcPtr(r.FinishedAt)
	return r
}

// exposureReassessable are the kinds whose evidence is the settings of one
// resource. An access key is read by the account's permission scan, and a
// searched log group is about calls already made.
var exposureReassessable = []string{ExposurePublicS3, ExposureCognitoUnauth, ExposureCognitoSelfSign}

func canReassessExposure(e *ExposureView) bool {
	return e.ConnectorID != nil && e.Status != ExposureClosed && oneOf(e.Kind, exposureReassessable)
}

// SetExposureReassessKick replaces what a queued reassessment runs (tests: run
// synchronously). nil restores a background run. It returns the undo.
func SetExposureReassessKick(f func(ws, exposureID uuid.UUID)) (restore func()) {
	exposureDeps.Lock()
	prev := exposureDeps.reassess
	exposureDeps.reassess = f
	exposureDeps.Unlock()
	return func() { SetExposureReassessKick(prev) }
}

// startReassessments runs queued reassessments now, in the background.
func startReassessments(db *gorm.DB, ws uuid.UUID, ids []uuid.UUID) {
	if len(ids) == 0 {
		return
	}
	exposureDeps.RLock()
	// TENANT-EXEMPT: not a statement: the process handle a background run opens its workspace transactions on.
	kick, pdb := exposureDeps.reassess, exposureDeps.db
	exposureDeps.RUnlock()
	if pdb == nil {
		// TENANT-EXEMPT: not a statement: the handle a background run opens its workspace transactions on.
		pdb = db
	}
	for _, id := range ids {
		if kick != nil {
			kick(ws, id)
			continue
		}
		go func() {
			if err := RunExposureReassessment(context.Background(), pdb, ws, id, time.Now().UTC()); err != nil {
				log.Printf("[exposures] workspace %s finding %s: reassessment: %v", ws, id, err)
			}
		}()
	}
}

// queueReassessment asks for one, unless one already waits or runs.
func queueReassessment(tx *gorm.DB, ws, exposure uuid.UUID, trigger string, fix, by *uuid.UUID) error {
	return tx.Exec(`INSERT INTO exposure_reassessment (workspace_id, exposure_id, remediation_id, trigger, requested_by)
	    VALUES (?, ?, ?, ?, ?) ON CONFLICT (workspace_id, exposure_id) WHERE finished_at IS NULL DO NOTHING`,
		ws, exposure, fix, trigger, by).Error
}

// queueFixReassessments asks for a reassessment of every current finding fix r
// answers, and returns them. A finding a scan already closed needs none.
func queueFixReassessments(tx *gorm.DB, ws, fix uuid.UUID, trigger string) ([]uuid.UUID, error) {
	// TENANT-EXEMPT: the exposure schema check reads the Postgres catalog only.
	if ok, _ := ExposuresStatus(tx); !ok {
		return nil, nil
	}
	status := []string{ExposureOpen, ExposureAccepted}
	if trigger == ReassessFixChanged {
		status = append(status, ExposureFixed)
	}
	var ids []uuid.UUID
	if err := tx.Raw(`SELECT DISTINCT e.id FROM exposure e `+exposureOffersSQL+`
	        JOIN agent_remediation r ON r.workspace_id = e.workspace_id AND `+exposureFixAnswers("o", "r")+`
	       WHERE e.workspace_id = ? AND r.id = ? AND e.connector_id IS NOT NULL AND e.status IN ? AND e.kind IN ? ORDER BY e.id`,
		ws, fix, status, exposureReassessable).Scan(&ids).Error; err != nil {
		return nil, fmt.Errorf("read the findings of a fix: %w", err)
	}
	for _, id := range ids {
		if err := queueReassessment(tx, ws, id, trigger, &fix, nil); err != nil {
			return nil, err
		}
	}
	return ids, nil
}

// RequestExposureReassessment is POST /exposures/:id/reassess: read this
// finding's resource again. One already waiting or running is the answer.
func RequestExposureReassessment(ctx context.Context, db *gorm.DB, ws, id, actor uuid.UUID) (*ExposureView, error) {
	if err := RequireExposures(db); err != nil {
		return nil, err
	}
	if err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		e, err := readExposure(tx, ws, id, false)
		if err != nil {
			return err
		}
		if !canReassessExposure(e) {
			return govConflict(GovCodeNotReassessable, "AuthSec can't read this finding's resource on its own. The account's next scan updates it.",
				map[string]any{"kind": e.Kind, "status": e.Status})
		}
		if _, err := readExposureConnector(tx, ws, *e.ConnectorID); err != nil {
			return err
		}
		return queueReassessment(tx, ws, id, ReassessPerson, nil, &actor)
	}); err != nil {
		return nil, err
	}
	startReassessments(db, ws, []uuid.UUID{id})
	return GetExposure(ctx, db, ws, id)
}

// runDueReassessments runs what is queued and no process is running.
func runDueReassessments(ctx context.Context, db *gorm.DB, ws uuid.UUID, now time.Time) error {
	var ids []uuid.UUID
	if err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		return tx.Raw(`SELECT exposure_id FROM exposure_reassessment WHERE workspace_id = ? AND finished_at IS NULL
		      AND (started_at IS NULL OR started_at < ?) ORDER BY requested_at, id LIMIT ?`, ws, now.Add(-reassessLease), reassessBatch).Scan(&ids).Error
	}); err != nil {
		return err
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		at := now // a long sweep must not date a reading by its start
		if t := time.Now().UTC(); t.After(at) {
			at = t
		}
		if err := RunExposureReassessment(ctx, db, ws, id, at); err != nil {
			log.Printf("[exposures] workspace %s finding %s: reassessment: %v", ws, id, err)
		}
	}
	return nil
}

// RunExposureReassessment runs the finding's queued reassessment, when no other
// process has it: read the resource, store the reading, re-evaluate, record.
func RunExposureReassessment(ctx context.Context, db *gorm.DB, ws, id uuid.UUID, now time.Time) error {
	if err := RequireExposures(db); err != nil {
		return err
	}
	// Times are compared with the rows Postgres keeps, to the microsecond.
	now = now.UTC().Truncate(time.Microsecond)
	var run []uuid.UUID
	var e *ExposureView
	var conn *exposureConnector
	if err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		if err := tx.Raw(`UPDATE exposure_reassessment SET started_at = ? WHERE workspace_id = ? AND exposure_id = ? AND finished_at IS NULL
		      AND (started_at IS NULL OR started_at < ?) RETURNING id`, now, ws, id, now.Add(-reassessLease)).Scan(&run).Error; err != nil || len(run) == 0 {
			return err
		}
		var err error
		if e, err = readExposure(tx, ws, id, false); err != nil || e.ConnectorID == nil {
			return err
		}
		conn, err = readExposureConnector(tx, ws, *e.ConnectorID)
		var gone *GovError
		if errors.As(err, &gone) { // the integration was removed meanwhile
			return nil
		}
		return err
	}); err != nil || len(run) == 0 {
		return err
	}
	outcome, reason := ReassessIncomplete, "the integration that reads this account was removed"
	if conn != nil {
		var err error
		if outcome, reason, err = reassessExposure(ctx, db, ws, e, conn, now); err != nil {
			log.Printf("[exposures] workspace %s finding %s: reassessment: %v", ws, id, err)
			outcome, reason = ReassessIncomplete, "AuthSec couldn't finish the check"
		}
	}
	return tenancy.InWorkspace(context.WithoutCancel(ctx), db, ws, func(tx *gorm.DB) error {
		return tx.Exec(`UPDATE exposure_reassessment SET finished_at = GREATEST(now(), started_at), outcome = ?, reason = ?
		    WHERE workspace_id = ? AND id = ? AND finished_at IS NULL`, outcome, truncate(reason, 2000), ws, run[0]).Error
	})
}

// exposureReading is a new reading of a finding's resource.
type exposureReading struct {
	cognito awsdiscovery.CognitoInventory
	s3      awsdiscovery.S3PublicInventory
	// gone is the inventory row of a resource AWS says doesn't exist.
	goneTable, goneColumn, goneRef string
	// failed: what couldn't be read ("" when the reading answers the question).
	failed string
}

func reassessExposure(ctx context.Context, db *gorm.DB, ws uuid.UUID, e *ExposureView, conn *exposureConnector, now time.Time) (outcome, reason string, err error) {
	read, err := readExposureResource(ctx, ws, e, conn)
	if err != nil {
		return "", "", err
	}
	if read.failed != "" {
		return ReassessIncomplete, read.failed, nil
	}
	if err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error { return read.store(tx, ws, conn, now) }); err != nil {
		return "", "", err
	}
	if _, err := RefreshExposures(ctx, db, ws, now); err != nil {
		return "", "", err
	}
	var after *ExposureView
	if err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		var err error
		after, err = readExposure(tx, ws, e.ID, false)
		return err
	}); err != nil {
		return "", "", err
	}
	switch {
	case after.Status == ExposureFixed:
		return ReassessClear, "", nil
	case after.Status == ExposureClosed:
		return ReassessClear, after.StatusReason, nil
	case after.LastSeenAt.Before(now):
		return ReassessIncomplete, nonEmptyStr(after.StatusReason, "the reading didn't settle whether the exposure is still there"), nil
	}
	return ReassessPresent, "", nil
}

// store puts the reading in the inventory. Nothing else of the account's is
// touched: the reading covers no region completely.
func (r *exposureReading) store(tx *gorm.DB, ws uuid.UUID, conn *exposureConnector, now time.Time) error {
	if r.goneRef != "" {
		return tx.Exec(`DELETE FROM `+r.goneTable+` WHERE workspace_id = ? AND connector_id = ? AND `+r.goneColumn+` = ? AND last_seen_at <= ?`,
			ws, conn.ID, r.goneRef, now).Error
	}
	if err := storeCognitoInventory(tx, ws, conn, r.cognito, now); err != nil {
		return err
	}
	return storeS3PublicInventory(tx, ws, conn, r.s3, now)
}

func readExposureResource(ctx context.Context, ws uuid.UUID, e *ExposureView, conn *exposureConnector) (*exposureReading, error) {
	if v := conn.Attrs.StackReportedTemplateVersion(); !awsdiscovery.GrantsExposureReads(v) {
		return &exposureReading{failed: fmt.Sprintf("%s: template %q predates %s", exposureReasonOldTpl, v, awsdiscovery.ExposureReadsTemplateVersion)}, nil
	}
	clients := exposureScanClients()
	if clients == nil {
		return &exposureReading{failed: "AWS access for the exposure scan is not configured on this server"}, nil
	}
	rctx, cancel := context.WithTimeout(ctx, reassessBudget)
	defer cancel()
	if e.Kind == ExposurePublicS3 {
		return readExposureBucket(rctx, clients, ws, e, conn), nil
	}
	return readExposurePools(rctx, clients, ws, e, conn)
}

const reassessNoRole = "the discovery role could not be used"

func readExposureBucket(ctx context.Context, clients ExposureScanClients, ws uuid.UUID, e *ExposureView, conn *exposureConnector) *exposureReading {
	home := awsdiscovery.SigningRegion(conn.Attrs.Regions)
	if home == "" {
		home = "us-east-1"
	}
	p, gone, err := awsdiscovery.ReadBucketPublic(ctx, partitionOfARN(e.ResourceRef), conn.Account, home, e.ResourceName, e.Region,
		func(ctx context.Context, region string) (awsdiscovery.S3PublicClients, error) {
			return clients.S3Public(ctx, ws, conn.ID, region)
		})
	switch {
	case err != nil:
		return &exposureReading{failed: reassessNoRole}
	case gone:
		return &exposureReading{goneTable: exposureSubjectInventory[e.Kind], goneColumn: exposureSubjectColumn[e.Kind], goneRef: e.ResourceRef}
	case p.Verdict == awsdiscovery.BucketUnknown:
		return &exposureReading{failed: failedBucketReads(p)}
	}
	return &exposureReading{s3: awsdiscovery.S3PublicInventory{Buckets: []awsdiscovery.BucketPublicPosture{p}}}
}

// failedBucketReads names each call that failed and AWS's answer.
func failedBucketReads(p awsdiscovery.BucketPublicPosture) string {
	failed := slices.Clone(p.ReadErrors)
	if p.Account.ReadError != "" {
		failed = append(failed, p.Account.ReadError)
	}
	if len(failed) == 0 {
		failed = p.UnknownReasons
	}
	return strings.Join(failed, "; ")
}

// readExposurePools reads the finding's identity pool and, for a sign-up
// finding, its user pool.
func readExposurePools(ctx context.Context, clients ExposureScanClients, ws uuid.UUID, e *ExposureView, conn *exposureConnector) (*exposureReading, error) {
	out := &exposureReading{}
	identityPool := e.ResourceRef
	if e.Kind == ExposureCognitoSelfSign {
		var ev struct {
			IdentityPoolARN string `json:"identity_pool_arn"`
		}
		if err := json.Unmarshal(e.Evidence, &ev); err != nil {
			return nil, fmt.Errorf("finding %s: evidence: %w", e.ID, err)
		}
		identityPool = ev.IdentityPoolARN
		region, id := awsremediate.CognitoPoolID(e.ResourceRef)
		c, err := clients.Cognito(ctx, ws, conn.ID, region)
		if err != nil || c.IDP == nil {
			return &exposureReading{failed: reassessNoRole}, nil
		}
		p, gone, failed := awsdiscovery.ReadCognitoUserPool(ctx, partitionOfARN(e.ResourceRef), conn.Account, region, id, c.IDP)
		if gone {
			return &exposureReading{goneTable: exposureSubjectInventory[e.Kind], goneColumn: exposureSubjectColumn[e.Kind], goneRef: e.ResourceRef}, nil
		}
		if failed != "" {
			return &exposureReading{failed: failed}, nil
		}
		out.cognito.UserPools = append(out.cognito.UserPools, p)
		if !p.SelfSignUp {
			return out, nil // no one can sign up: which role they'd get doesn't matter
		}
	}
	region, id := awsremediate.CognitoPoolID(identityPool)
	if id == "" {
		return nil, fmt.Errorf("finding %s names no identity pool", e.ID)
	}
	c, err := clients.Cognito(ctx, ws, conn.ID, region)
	if err != nil || c.Identity == nil {
		return &exposureReading{failed: reassessNoRole}, nil
	}
	p, gone, failed := awsdiscovery.ReadCognitoIdentityPool(ctx, partitionOfARN(identityPool), conn.Account, region, id, c.Identity)
	if gone {
		return &exposureReading{goneTable: exposureSubjectInventory[ExposureCognitoUnauth], goneColumn: exposureSubjectColumn[ExposureCognitoUnauth],
			goneRef: identityPool}, nil
	}
	// Guests off settles a guest finding whatever its roles are.
	if failed != "" && (p.ID == "" || p.AllowUnauthenticated || e.Kind != ExposureCognitoUnauth) {
		return &exposureReading{failed: failed}, nil
	}
	out.cognito.IdentityPools = append(out.cognito.IdentityPools, p)
	return out, nil
}
