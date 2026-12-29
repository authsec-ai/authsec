package integration

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/authsec-ai/authsec/controllers/platform"
	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
	"github.com/authsec-ai/authsec/services"
)

// Scenario 4. One previously collected policy becomes UNREADABLE and another is
// genuinely DETACHED, in the same account and run. The unreadable policy's
// statements, grants and the support of resources only it names go STALE; the
// detached policy's assignment and grants END.
//
// Re-expressed per P2-DECISIONS D-51. Since T3.1 a customer-managed document
// arrives INSIDE the LocalManagedPolicy listing, which has no per-policy
// permission, so it cannot fail to fetch on its own: the GetPolicyVersion
// denial is on an attached AWS-MANAGED TicketRead. OtherPolicy is AWS-managed
// too, for the same reason in reverse: a detached customer-managed policy is
// still listed -- still a policy in the account, keeping its row and its
// statements (§2.15) -- while an AWS-managed policy detached from its last
// holder is no longer read at all, which is what "a resource named only by the
// detached policy is gone" requires.
func TestP2UnreadableAndDetachedInOneRun(t *testing.T) {
	l := newP2Lab(t, "p2-unreadable", true)
	a := l.account(accountA)
	a.role("SharedToolRole", "AROASHAREDTOOLROLE01")
	ticket := "arn:aws:iam::aws:policy/TicketRead"
	a.iam.managedPolicies[ticket] = `{"Version":"2012-10-17","Statement":[{"Sid":"ReadTickets",` +
		`"Effect":"Allow","Action":"s3:GetObject","Resource":["arn:aws:s3:::support-tickets/*","arn:aws:s3:::ticket-archive/*"]}]}`
	other := "arn:aws:iam::aws:policy/OtherPolicy"
	a.iam.managedPolicies[other] = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow",` +
		`"Action":"s3:GetObject","Resource":"arn:aws:s3:::other-bucket/*"}]}`
	a.attach("SharedToolRole", ticket)
	a.attach("SharedToolRole", a.managed("ToolboxRead", docToolboxRead))
	a.attach("SharedToolRole", other)
	l.scanAndProject(a)

	a.iam.failPolicyVersion[ticket] = denied("iam:GetPolicyVersion")
	a.detach("SharedToolRole", other)
	run := l.scanAndProject(a)

	// Coverage names the unreadable document AND the call that failed; the scan
	// continued, and iam_policies stayed reached (one document does not make
	// the listing partial, §1.4).
	surfaces := models.DecodeScanCoverage(run.Coverage).Surfaces
	cov := surfaces[models.SurfacePolicyDocuments]
	// In AWS's words, never classify()'s "the role could not be assumed": the
	// role WAS assumed, and one read was refused (§2.14.13, E9 "coverage names
	// the call").
	if cov.State != models.CloudCoveragePartial || !strings.Contains(cov.Error, "TicketRead") ||
		!strings.Contains(cov.Error, "AWS returned AccessDenied for iam:GetPolicyVersion") ||
		strings.Contains(cov.Error, "could not be assumed") {
		t.Errorf("policy_documents = %+v, want partial naming TicketRead, the call and the error code", cov)
	}
	if s := surfaces[models.SurfaceIAMPolicies].State; s != models.CloudCoverageReached {
		t.Errorf("iam_policies = %q, want reached: one unreadable document must not veto the account", s)
	}

	g := l.grants()
	if tr := grantsOf(g, "TicketRead"); len(tr) != 1 || tr[0].State != models.RelStale || tr[0].ValidTo != nil {
		t.Errorf("unreadable policy's grant = %+v, want stale (never ended)", tr)
	}
	if oth := grantsOf(g, "OtherPolicy"); len(oth) != 1 || oth[0].State != models.RelEnded {
		t.Errorf("detached policy's grant = %+v, want ended", oth)
	}
	if tb := grantsOf(g, "ToolboxRead"); len(tb) != 1 || tb[0].State != models.RelCurrent {
		t.Errorf("readable policy's grant = %+v, want current", tb)
	}
	if asg := l.assignments("TicketRead"); len(asg) != 1 || asg[0].State != models.RelCurrent {
		t.Errorf("unreadable policy's assignment = %+v, want CURRENT: attachment lists are read independently", asg)
	}
	// Ended by the ASSIGNMENT partition (not_seen), before any retirement
	// cascade could (D-67).
	if asg := l.assignments("OtherPolicy"); len(asg) != 1 || asg[0].State != models.RelEnded ||
		asg[0].EndedReason != models.EndedNotSeen {
		t.Errorf("detached policy's assignment = %+v, want ended not_seen", asg)
	}
	// The statement of the unreadable policy: support stale, still active.
	var stmtID uuid.UUID
	var stmtLife string
	l.db.Raw(`SELECT e.id, e.lifecycle FROM iga_entitlements e JOIN iga_policy p ON p.id = e.policy_id
	           WHERE e.workspace_id = ? AND p.display_name = 'TicketRead'`, l.ws).Row().Scan(&stmtID, &stmtLife)
	if s := l.supportOf("entitlement_id", stmtID)[a.conn]; s != models.RelStale || stmtLife != models.IGALifecycleActive {
		t.Errorf("unreadable statement support = %q lifecycle %q, want stale/active", s, stmtLife)
	}
	// A resource ONLY the unreadable policy names keeps its support, stale.
	archive, archiveLife := l.resourceID("arn:aws:s3:::ticket-archive/*")
	if s := l.supportOf("resource_id", archive)[a.conn]; s != models.RelStale || archiveLife != models.IGALifecycleActive {
		t.Errorf("resource named only by the unreadable policy = support %q, %q; want stale, active", s, archiveLife)
	}
	// One named by a readable policy too is confirmed anyway.
	tickets, _ := l.resourceID("arn:aws:s3:::support-tickets/*")
	if s := l.supportOf("resource_id", tickets)[a.conn]; s != models.RelCurrent {
		t.Errorf("shared resource support = %q, want current", s)
	}
	// And one named only by the DETACHED policy is gone.
	otherRes, otherLife := l.resourceID("arn:aws:s3:::other-bucket/*")
	if s := l.supportOf("resource_id", otherRes)[a.conn]; s != models.RelEnded || otherLife != models.IGALifecycleRetired {
		t.Errorf("detached policy's resource = support %q, %q; want ended, retired", s, otherLife)
	}
}

// Scenario 9. One region denied, another clean: per-region partitions are
// independent. The clean region ends what it no longer sees; the denied one
// keeps its edge stale.
//
// The clean region's Lambda STAYS and switches role, so its old edge can end
// only through ITS REGION'S executes_as partition -- not through a workload
// retirement cascade, which would pass this test without exercising the
// partition at all.
func TestP2RegionPartitionsIndependent(t *testing.T) {
	l := newP2Lab(t, "p2-regions", true)
	a := l.account(accountA, "us-east-1", "eu-west-1")
	roleA := a.role("RoleA", "AROAROLEAAAAAAAAAAAA")
	roleB := a.role("RoleB", "AROAROLEBBBBBBBBBBBB")
	a.lambda("us-east-1", "east-fn", roleA)
	a.lambda("eu-west-1", "west-fn", roleA)
	l.scanAndProject(a)

	a.lambda("us-east-1", "east-fn", roleB)                      // clean read, role changed
	a.lambdas["eu-west-1"].fail = denied("lambda:ListFunctions") // could not look
	l.scanAndProject(a)

	var rows []struct {
		Workload string
		Target   string
		State    string
	}
	l.db.Raw(`SELECT w.display_name AS workload, i.display_name AS target, r.state FROM iga_relationship r
	            JOIN iga_workload w ON w.id = r.source_workload_id
	            JOIN iga_identity_accounts i ON i.id = r.target_identity_account_id
	           WHERE r.workspace_id = ? AND r.relationship_type = 'executes_as'`, l.ws).Scan(&rows)
	got := map[string]string{}
	for _, r := range rows {
		got[r.Workload+"->"+r.Target] = r.State
	}
	if got["east-fn->RoleA"] != models.RelEnded || got["east-fn->RoleB"] != models.RelCurrent {
		t.Errorf("clean region edges = %v, want east-fn->RoleA ended and ->RoleB current", got)
	}
	if got["west-fn->RoleA"] != models.RelStale {
		t.Errorf("denied region's edge = %q, want stale -- a denied region must not close anything", got["west-fn->RoleA"])
	}
	var westLife string
	l.db.Raw(`SELECT lifecycle FROM iga_workload WHERE workspace_id = ? AND display_name = 'west-fn'`, l.ws).Scan(&westLife)
	if westLife != models.IGALifecycleActive {
		t.Errorf("denied region's workload = %q, want active", westLife)
	}
}

// Scenario 11. Two consecutive scans through the worker, switch OFF: both
// publish; no projection job; no barrier row; nothing in the graph tables.
func TestP2SwitchOffTwoScans(t *testing.T) {
	l := newP2Lab(t, "p2-switch-off", false)
	a := oneLambda(l)
	l.scan(a, "scan-worker-off-1")
	l.scan(a, "scan-worker-off-2")

	if n := l.count(`SELECT count(*) FROM cloud_scan_run WHERE workspace_id = ? AND status = 'published'`, l.ws); n != 2 {
		t.Fatalf("published runs = %d, want 2", n)
	}
	for table, where := range map[string]string{
		"iga_projection_job": "workspace_id = ?", "iga_pipeline_lease": "workspace_id = ?",
		"iga_publication": "workspace_id = ?", "iga_policy": "workspace_id = ?",
		"iga_access_edges": "workspace_id = ? AND provider = 'aws'", "iga_workload": "workspace_id = ?",
	} {
		if n := l.count(`SELECT count(*) FROM `+table+` WHERE `+where, l.ws); n != 0 {
			t.Errorf("%s has %d rows with the switch off; Phase 1 must write nothing to the graph", table, n)
		}
	}
}

// Scenario 12. Two consecutive scans, switch ON, with DIFFERENT worker names:
// each projection completes on its FIRST pass, and the second scan starts.
func TestP2SwitchOnHandOffDifferentOwners(t *testing.T) {
	l := newP2Lab(t, "p2-handoff", true)
	a := oneLambda(l)

	l.scan(a, "scan-worker-A")
	var holder string
	l.db.Raw(`SELECT holder FROM iga_pipeline_lease WHERE workspace_id = ?`, l.ws).Scan(&holder)
	if !strings.HasPrefix(holder, "job:") {
		t.Fatalf("barrier holder after publish = %q, want job:<id> -- held by the JOB, not the scan worker", holder)
	}
	l.project("projector-X") // requires completion on this first pass

	l.scan(a, "scan-worker-B") // the second scan must start
	l.project("projector-Y")

	if n := l.count(`SELECT count(*) FROM iga_publication WHERE workspace_id = ?`, l.ws); n != 2 {
		t.Errorf("publications = %d, want 2", n)
	}
}

// Scenario 13. A superseded scan worker: its writes AND ITS DELETES are
// refused (§2.10A). Deletes were the unfenced half on the graph branch.
func TestP2SupersededWorkerDeletesRefused(t *testing.T) {
	db := igaDB(t)
	ws := newWorkspace(t, db, "p2-superseded-delete")
	defer cleanIdentities(t, db, ws)
	runs := scanRuns(t, db)
	conn := connectorFor(t, db, ws)

	if _, err := runs.Enqueue(ws, conn, "manual"); err != nil {
		t.Fatal(err)
	}
	w1, err := runs.Claim("w1", time.Minute, time.Now())
	if err != nil || w1 == nil {
		t.Fatalf("claim w1: %v", err)
	}
	// An old identity at an earlier generation, which a reconcile at w1's
	// generation would delete.
	if err := db.Exec(`INSERT INTO cloud_identity (workspace_id, connector_id, kind, native_id, name, last_seen_generation)
	                   VALUES (?, ?, 'iam_role', 'arn:aws:iam::1:role/old', 'old', 0)`, ws, conn).Error; err != nil {
		t.Fatal(err)
	}
	// w2 reclaims: w1 is superseded.
	db.Exec(`UPDATE cloud_scan_run SET lease_expires_at = now() - interval '1 minute' WHERE id = ?`, w1.ID)
	if w2, err := runs.Claim("w2", time.Minute, time.Now()); err != nil || w2 == nil {
		t.Fatalf("reclaim w2: %v", err)
	}
	stale := repositories.ScanFence{RunID: w1.ID, Owner: "w1", LeaseVersion: w1.LeaseVersion}

	_, _, err = repositories.NewCloudIdentityRepository(db).Fenced(stale).ReconcileGeneration(ws, conn, w1.Generation)
	if !errors.Is(err, repositories.ErrScanFenceLost) {
		t.Fatalf("superseded identity delete: err = %v, want ErrScanFenceLost", err)
	}
	_, _, err = repositories.NewCloudPolicyRepository(db).Fenced(stale).ReconcilePolicies(ws, conn, w1.Generation)
	if !errors.Is(err, repositories.ErrScanFenceLost) {
		t.Fatalf("superseded policy delete: err = %v, want ErrScanFenceLost", err)
	}
	var n int64
	db.Raw(`SELECT count(*) FROM cloud_identity WHERE workspace_id = ?`, ws).Scan(&n)
	if n != 1 {
		t.Errorf("a superseded worker's delete LANDED: %d identity rows remain, want 1", n)
	}
}

// Scenario 14. A crash after the graph commit: the replay returns
// AlreadyPublished, writes nothing, and completes -- through the real service.
func TestP2CrashAfterCommitReplays(t *testing.T) {
	l := newP2Lab(t, "p2-crash-after-commit", true)
	a := oneLambda(l)
	run := l.scan(a, "scan-worker-1")
	l.project("projector-dead")
	before := len(l.shape())
	events := l.count(`SELECT count(*) FROM iga_lifecycle_event WHERE workspace_id = ?`, l.ws)

	// Put back the state a worker that died AFTER the graph commit and BEFORE
	// completeAndRelease leaves: the job running under an expired lease, the
	// barrier projecting and held by the job.
	var jobID uuid.UUID
	var version int64
	if err := l.db.Raw(`SELECT id FROM iga_projection_job WHERE workspace_id = ?`, l.ws).Row().Scan(&jobID); err != nil {
		t.Fatalf("read job: %v", err)
	}
	l.db.Raw(`SELECT version FROM iga_pipeline_lease WHERE workspace_id = ?`, l.ws).Scan(&version)
	if res := l.db.Exec(`UPDATE iga_projection_job SET status = 'running', lease_owner = 'projector-dead',
	          lease_expires_at = now() - interval '1 minute', completed_at = NULL WHERE id = ?`, jobID); res.Error != nil || res.RowsAffected != 1 {
		t.Fatalf("restore the dead worker's job: rows=%d err=%v", res.RowsAffected, res.Error)
	}
	if err := l.db.Exec(`UPDATE iga_pipeline_lease SET state = 'projecting', holder = ?, scan_run_id = ?,
	          expires_at = now() + interval '15 minutes' WHERE workspace_id = ?`,
		models.PipelineJobHolder(jobID), run.ID, l.ws).Error; err != nil {
		t.Fatal(err)
	}

	l.project("projector-replay") // must COMPLETE on its first pass

	if n := l.count(`SELECT count(*) FROM iga_publication WHERE workspace_id = ? AND scan_run_id = ?`, l.ws, run.ID); n != 1 {
		t.Errorf("publications for the run = %d, want exactly 1", n)
	}
	if after := len(l.shape()); after != before {
		t.Errorf("the replay changed the graph: %d -> %d rows", before, after)
	}
	if n := l.count(`SELECT count(*) FROM iga_lifecycle_event WHERE workspace_id = ?`, l.ws); n != events {
		t.Errorf("the replay wrote lifecycle events: %d -> %d", events, n)
	}
}

// Scenario 15. A schema verification ERROR at startup: the worker claims
// nothing and /capabilities says misconfigured, with the reason. B14: the
// fail-open cache is the defect this catches.
func TestP2SchemaVerificationErrorFailsClosed(t *testing.T) {
	db := igaDB(t)
	ws := newWorkspace(t, db, "p2-verify-error")
	runs := scanRuns(t, db)
	conn := connectorFor(t, db, ws)
	queued, err := runs.Enqueue(ws, conn, "manual")
	if err != nil {
		t.Fatal(err)
	}

	// A verification that ERRORS: a closed connection pool, as a database
	// that is unreachable at startup looks to the check.
	gate := services.NewGraphProjectionGate(true)
	if err := gate.Verify(closedGorm(t)); err == nil {
		t.Fatal("verification against an unreachable database succeeded")
	}

	worked, err := services.NewAWSScanWorker(db, nil).WithOwner("fail-closed").
		WithGraphProjection(gate).RunOnce(context.Background())
	if err != nil || worked {
		t.Fatalf("worker with an unverified switch: worked=%v err=%v, want no claim at all", worked, err)
	}
	var status string
	db.Raw(`SELECT status FROM cloud_scan_run WHERE id = ?`, queued.ID).Scan(&status)
	if status != models.CloudScanRunQueued {
		t.Fatalf("run status = %s, want queued: a fail-closed worker claims nothing", status)
	}

	// /capabilities reports it.
	prev := services.GraphProjection()
	services.SetGraphProjection(gate)
	defer services.SetGraphProjection(prev)
	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/iga/v1/capabilities", nil)
	platform.NewIGAGraphReadController().GetCapabilities(c)
	var body struct {
		Data struct {
			GraphProjection string          `json:"graph_projection"`
			Reason          *string         `json:"reason"`
			Features        map[string]bool `json:"features"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode %s: %v", rec.Body.String(), err)
	}
	if body.Data.GraphProjection != services.GraphProjectionMisconfigured || body.Data.Reason == nil || *body.Data.Reason == "" {
		t.Errorf("/capabilities = %s, want misconfigured with a reason", rec.Body.String())
	}
	if len(body.Data.Features) != 10 {
		t.Errorf("features = %v, want the eight §5.3 keys, resource_policies (B1, AS-485) and permission_check (AS-486)", body.Data.Features)
	}
}

// B15 / T1.3. A busy barrier: the refused run goes to the BACK of the queue
// and the worker backs off, so another workspace's scan is claimed instead of
// the refused run in a tight loop.
//
// Workspace 1 is projecting (account A published, no projector has run). Its
// SECOND account's scan is queued first -- the per-connector projection
// predicate does not exclude it, so it is the barrier that refuses it.
// Workspace 2's scan is queued after.
func TestP2BusyBarrierDoesNotStarveAnotherWorkspace(t *testing.T) {
	l := newP2Lab(t, "p2-busy-1", true)
	a := oneLambda(l)
	a2 := l.account("111122223333")
	other := &p2Lab{t: t, db: l.db, ws: newWorkspace(t, l.db, "p2-busy-2"), gate: l.gate, runs: l.runs}
	t.Cleanup(other.cleanup)
	b := other.account(accountB)
	b.role("r", "AROABUSYBUSYBUSYBUSY")

	l.scan(a, "scan-worker-seed") // publishes; the barrier is now projecting
	if l.barrier() != models.PipelineProjecting {
		t.Fatalf("setup: workspace 1 barrier = %s, want projecting", l.barrier())
	}
	blocked, err := l.runs.Enqueue(l.ws, a2.conn, "manual")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	waiting, err := other.runs.Enqueue(other.ws, b.conn, "manual")
	if err != nil {
		t.Fatal(err)
	}

	w := services.NewAWSScanWorker(l.db, b.svc).WithOwner("busy-worker").
		WithGraphProjection(l.gate).WithScannerHook(b.hook())
	// Pass 1 claims the OLDEST run -- workspace 1's -- and is refused. It must
	// report no work, so Run sleeps its poll interval instead of spinning.
	if worked, err := w.RunOnce(context.Background()); worked || err != nil {
		t.Fatalf("refused claim: worked=%v err=%v, want worked=false (back off)", worked, err)
	}
	var st string
	l.db.Raw(`SELECT status FROM cloud_scan_run WHERE id = ?`, blocked.ID).Scan(&st)
	if st != models.CloudScanRunQueued {
		t.Fatalf("refused run is %s, want requeued", st)
	}
	// Pass 2 must take workspace 2's run: the refused one went to the back.
	if worked, err := w.RunOnce(context.Background()); !worked || err != nil {
		t.Fatalf("second pass: worked=%v err=%v", worked, err)
	}
	l.db.Raw(`SELECT status FROM cloud_scan_run WHERE id = ?`, waiting.ID).Scan(&st)
	if st != models.CloudScanRunPublished {
		t.Fatalf("workspace 2's run is %s after the second pass, want published: "+
			"the refused run was re-claimed ahead of it (starvation)", st)
	}
}

// T1.5. A reclaimed run keeps the generation assigned at its first claim: rows
// and evidence of the reclaiming attempt land at ONE generation.
func TestP2ReclaimedRunKeepsItsGeneration(t *testing.T) {
	l := newP2Lab(t, "p2-generation", true)
	a := oneLambda(l)
	queued, err := l.runs.Enqueue(l.ws, a.conn, "manual")
	if err != nil {
		t.Fatal(err)
	}
	first, err := l.runs.ClaimForPipeline("dead-worker", time.Minute, time.Now())
	if err != nil || first == nil || first.ID != queued.ID {
		t.Fatalf("first claim: %v", err)
	}
	gen := first.Generation
	// The dead worker's IAM scan got as far as commitScan: scan_generation
	// moved to the run's generation. A recomputing scanner would now stamp
	// gen+1.
	l.db.Exec(`UPDATE cloud_connector SET scan_generation = ? WHERE id = ?`, gen, a.conn)
	l.db.Exec(`UPDATE cloud_scan_run SET lease_expires_at = now() - interval '1 minute' WHERE id = ?`, queued.ID)

	w := services.NewAWSScanWorker(l.db, a.svc).WithOwner("reclaimer").
		WithGraphProjection(l.gate).WithScannerHook(a.hook())
	if worked, err := w.RunOnce(context.Background()); err != nil || !worked {
		t.Fatalf("reclaim: worked=%v err=%v", worked, err)
	}
	var gens []int
	l.db.Raw(`SELECT DISTINCT last_seen_generation FROM cloud_identity WHERE workspace_id = ?`, l.ws).Scan(&gens)
	if len(gens) != 1 || gens[0] != gen {
		t.Errorf("identity rows at generations %v, want only the run's own %d", gens, gen)
	}
	var obsGens []int
	l.db.Raw(`SELECT DISTINCT generation FROM cloud_observation WHERE workspace_id = ?`, l.ws).Scan(&obsGens)
	if len(obsGens) != 1 || obsGens[0] != gen {
		t.Errorf("evidence at generations %v, want only %d", obsGens, gen)
	}
	l.project("projector-after-reclaim")
}

// closedGorm is a connection whose every query fails -- the transient error a
// startup check can meet. (GORM pings at open, so an unreachable host cannot
// be opened at all; a closed pool behaves exactly like one.)
func closedGorm(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(postgres.Open(os.Getenv("IGA_TEST_DSN")), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	_ = sqlDB.Close()
	return db
}

// misconfiguredGraphGate is a gate whose schema check could not run (an
// unreachable database): on, unverified, failing closed with the reason.
func misconfiguredGraphGate(t *testing.T) *services.GraphProjectionGate {
	t.Helper()
	g := services.NewGraphProjectionGate(true)
	if err := g.Verify(closedGorm(t)); err == nil {
		t.Fatal("verification against an unreachable database succeeded")
	}
	return g
}
