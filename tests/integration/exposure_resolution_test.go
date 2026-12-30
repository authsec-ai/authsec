package integration

// What happens to a finding after its fix (AS-508..512), through the routes and
// a real database: its resource is read again as soon as AWS shows the fix, one
// status joins the finding and its fix, every check is kept, and its incidents
// are those that cite its resource. Needs IGA_TEST_DSN (skipped otherwise).

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/awsremediate"
	"github.com/authsec-ai/authsec/internal/awsremediate/remediatetest"
	"github.com/authsec-ai/authsec/services"
)

// erWorld is a workspace whose public bucket AuthSec can fix.
type erWorld struct {
	t       *testing.T
	db      *gorm.DB
	w, b    *remWorld
	x       *remediatetest.Exposure
	aws     *expAWS
	bucket  *remediatetest.Bucket
	api     *expAPI
	start   time.Time
	finding string
}

const erPolicy = `{"Statement":[{"Sid":"PartnerRead","Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::open-data/licenses/*"},
	{"Sid":"Team","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"s3:*","Resource":"*"}]}`

func newERWorld(t *testing.T, name string) *erWorld {
	t.Helper()
	db := igaDB(t)
	e := &erWorld{t: t, db: db, w: remSeed(t, db, name, true), b: remSeed(t, db, name+"b", true), start: time.Now().UTC().Add(-time.Hour).Truncate(time.Second)}
	expCleanup(t, db, e.w.ws)
	expConnectorTemplate(t, db, e.w, awsdiscovery.TemplateVersion)
	arExec(t, db, `UPDATE cloud_remediation_binding SET template_version = ? WHERE workspace_id = ?`, awsdiscovery.ExposureFixTemplateVersion, e.w.ws)
	x, err := remediatetest.NewExposure(e.w.account)
	if err != nil {
		t.Fatal(err)
	}
	expInstall(t, db, x)
	e.x, e.bucket = x, x.AddBucket("open-data", "us-east-1")
	e.aws = &expAWS{account: e.w.account, authRole: e.w.roleARN, guestRole: e.w.roleARN, bucket: e.bucket, policy: erPolicy}
	t.Cleanup(services.SetExposureScanClients(expClients{byConn: map[uuid.UUID]*expAWS{e.w.conn: e.aws}}))
	e.api = newExpAPI(t, db)
	e.scan(e.start)
	e.finding = expByKind(expList(t, e.api.as(e.w.ws, e.w.bystander, e.w.bystanderM), ""))[services.ExposurePublicS3]["id"].(string)
	return e
}

func (e *erWorld) scan(at time.Time) {
	e.t.Helper()
	if _, err := services.ScanExposures(context.Background(), e.db, e.w.ws, e.w.conn, at); err != nil {
		e.t.Fatal(err)
	}
}

// reassessNow makes a queued reassessment run at once.
func (e *erWorld) reassessNow() {
	e.t.Cleanup(services.SetExposureReassessKick(func(ws, id uuid.UUID) {
		if err := services.RunExposureReassessment(context.Background(), e.db, ws, id, time.Now().UTC()); err != nil {
			e.t.Errorf("reassess: %v", err)
		}
	}))
}

func (e *erWorld) get(path string) map[string]any {
	e.t.Helper()
	code, body := e.api.as(e.w.ws, e.w.bystander, e.w.bystanderM).do("GET", path, nil)
	if code != 200 {
		e.t.Fatalf("GET %s: %d %v", path, code, body)
	}
	return remData(body)
}

// at checks where the finding and its fix stand, and returns the resolution.
func (e *erWorld) at(what, status, stage, queue string) map[string]any {
	e.t.Helper()
	v := e.get("/exposures/" + e.finding)
	r, _ := v["resolution"].(map[string]any)
	if v["status"] != status || r["stage"] != stage || r["queue"] != queue {
		e.t.Fatalf("%s: %v %v %v, want %s %s %s (%v)", what, v["status"], r["stage"], r["queue"], status, stage, queue, r)
	}
	return r
}

func (e *erWorld) plan() string {
	e.t.Helper()
	code, body := e.api.as(e.w.ws, e.w.bystander, e.w.bystanderM).do("POST", "/remediations", map[string]any{"kind": services.RemediationS3BlockPublic,
		"reason": "public bucket", "target": map[string]any{"provider": "aws", "ref": "arn:aws:s3:::open-data"}})
	if code != 200 {
		e.t.Fatalf("plan: %d %v", code, body)
	}
	return remData(body)["id"].(string)
}

func (e *erWorld) history() (kinds []string, entries []map[string]any) {
	e.t.Helper()
	raw, _ := e.get("/exposures/" + e.finding + "/history")["entries"].([]any)
	for _, x := range raw {
		entries = append(entries, x.(map[string]any))
		kinds = append(kinds, x.(map[string]any)["kind"].(string))
	}
	return kinds, entries
}

func TestPublicBucketFindingClosesItselfAfterItsFix(t *testing.T) {
	e := newERWorld(t, "erfix")
	e.reassessNow()
	r := e.at("found", "open", services.StageOpen, services.QueueOpen)
	if r["fix"] != nil || r["can_reassess"] != true || r["evidence_before_fix"] != false {
		t.Fatalf("found: %v", r)
	}
	// What is public is named by its statement; the team's own access is not public.
	reading, _ := e.get("/exposures/" + e.finding)["reading"].(map[string]any)
	st, _ := reading["public_statements"].([]any)
	if len(st) != 1 || !strings.Contains(fmt.Sprint(st[0]), "PartnerRead") || !strings.Contains(fmt.Sprint(st[0]), "open-data/licenses/*") ||
		strings.Count(fmt.Sprint(reading["settings"]), "on:false") != 4 {
		t.Fatalf("reading %v", reading)
	}

	// Planned: the finding says so at once, without another evaluation.
	fix := e.plan()
	if r := e.at("planned", "open", services.StagePlanned, services.QueueInProgress); r["fix"].(map[string]any)["id"] != fix {
		t.Fatalf("planned: %v", r["fix"])
	}

	// Applied: AWS shows the settings, so the bucket is read again and the
	// finding closes, before CloudTrail has any record of the change.
	if got := expApply(t, e.api, e.db, e.w, fix); got["state"] != "applied" {
		t.Fatalf("apply: %v", got["state"])
	}
	r = e.at("applied", "fixed", services.StageResolved, services.QueueResolved)
	last, _ := r["reassessment"].(map[string]any)
	if last["trigger"] != services.ReassessFixApplied || last["outcome"] != services.ReassessClear || last["remediation_id"] != fix {
		t.Fatalf("reassessment %v", last)
	}
	// The policy still opens the folder: only the block holds it shut.
	reading, _ = e.get("/exposures/" + e.finding)["reading"].(map[string]any)
	if st, _ := reading["public_statements"].([]any); len(st) != 1 || reading["policy_public"] != true ||
		strings.Count(fmt.Sprint(reading["settings"]), "on:true") != 4 {
		t.Fatalf("reading after the fix %v", reading)
	}

	// A scan that read the bucket before the fix finishes only now: it neither
	// reopens the finding nor replaces the newer reading.
	e.aws.set(func() { e.aws.bucket = nil })
	e.scan(e.start.Add(time.Minute))
	e.at("an older scan", "fixed", services.StageResolved, services.QueueResolved)
	e.aws.set(func() { e.aws.bucket = e.bucket })

	// Verified: the change event arrives.
	expFeedTrail(t, e.db, e.w, e.x)
	if p := e.get("/remediations/" + fix + "/proof"); p["proven"] != true || p["settings"] != services.CheckHolds {
		t.Fatalf("not verified: %v", p)
	}
	kinds, _ := e.history()
	want := []string{services.HistoryFixVerified, services.HistoryReassessed, services.HistoryFixApplied, services.HistoryFixDecided,
		services.HistoryFixRequested, services.HistoryFixPlanned, services.HistoryFound}
	i := 0
	for _, k := range kinds { // newest first; the checks and the closing sit between
		if i < len(want) && k == want[i] {
			i++
		}
	}
	if i != len(want) || !slices.Contains(kinds, services.HistoryGone) {
		t.Fatalf("history %v, want in order %v", kinds, want)
	}

	// A bucket AuthSec cannot read disproves nothing (AS-207).
	delete(e.x.Buckets, "open-data")
	if p := e.get("/remediations/" + fix + "/proof"); p["proven"] == true || p["settings"] != services.CheckUnreadable || p["state"] != services.RemediationProven {
		t.Fatalf("unreadable: %v", p)
	}
	e.x.Buckets["open-data"] = e.bucket

	// Undone in AWS, then checked by a person: the fix is no longer verified,
	// the finding returns, and the check is theirs. What was verified stays.
	verifiedAt := e.get("/remediations/" + fix)["proven_at"]
	fixed := e.bucket.Block
	e.bucket.Block = awsremediate.BucketBlock{Bucket: "open-data", Region: "us-east-1"}
	for range 2 {
		if p := e.get("/remediations/" + fix + "/proof"); p["proven"] == true || p["settings"] != services.CheckDiffers || p["state"] != services.RemediationProofFailed {
			t.Fatalf("still in place: %v", p)
		}
	}
	r = e.at("undone", "open", services.StageReturned, services.QueueReturned)
	f, _ := r["fix"].(map[string]any)
	check, _ := f["last_check"].(map[string]any)
	if f["state"] != services.RemediationProofFailed || r["returned_at"] == nil || r["verified_at"] == nil || check["settings"] != services.CheckDiffers ||
		check["checked_by"] != e.w.bystander.String() || check["count"] != float64(2) {
		t.Fatalf("undone: %v", r)
	}
	one := e.get("/remediations/" + fix)
	checks, _ := one["checks"].([]any)
	finding, _ := one["finding"].(map[string]any)
	proof, _ := one["proof"].(map[string]any)
	if one["proven_at"] != verifiedAt || proof["proven"] != true || !strings.Contains(fmt.Sprint(one["state_reason"]), "does not show the change") ||
		len(checks) < 2 || finding["stage"] != services.StageReturned || finding["queue"] != services.QueueReturned {
		t.Fatalf("the fix after it was undone: %v", one)
	}
	if kinds, _ = e.history(); !slices.Contains(kinds, services.HistoryFoundAgain) || !slices.Contains(kinds, services.HistoryFixChecked) {
		t.Fatalf("history after it was undone: %v", kinds)
	}
	// Another workspace does not have this fix.
	if code, _ := e.api.as(e.b.ws, e.b.requester, e.b.requesterM).do("GET", "/remediations/"+fix+"/proof", nil); code != 404 {
		t.Fatalf("another workspace checks this fix: %d", code)
	}
	e.api.as(e.w.ws, e.w.bystander, e.w.bystanderM)

	// The queues count it once, where it is worked.
	code, body := e.api.do("GET", "/exposures?queue=returned&class=configuration", nil)
	meta, _ := body["meta"].(map[string]any)
	queues, _ := meta["queues"].(map[string]any)
	if rows, _ := body["data"].([]any); code != 200 || len(rows) != 1 || queues["returned"] != float64(1) || queues["resolved"] != float64(0) ||
		meta["total"] != float64(1) || meta["complete"] != true {
		t.Fatalf("returned queue: %d %v", code, body)
	}
	if l := expList(t, e.api, "?queue=open"); len(l) != 0 {
		t.Fatalf("open queue: %v", l)
	}
	if l := expList(t, e.api, "?queue=returned&class=activity"); len(l) != 0 {
		t.Fatalf("activity in the returned queue: %v", l)
	}
	for _, bad := range []string{"?queue=mine", "?queue=open&status=open", "?class=other"} {
		if code, _ := e.api.do("GET", "/exposures"+bad, nil); code != 400 {
			t.Errorf("%s: %d, want 400", bad, code)
		}
	}

	// Put back in AWS: verified again, the bucket is read again and the finding
	// closes. The first verification's date stays.
	e.bucket.Block = fixed
	if p := e.get("/remediations/" + fix + "/proof"); p["proven"] != true || p["state"] != services.RemediationProven {
		t.Fatalf("put back: %v", p)
	}
	e.at("put back", "fixed", services.StageResolved, services.QueueResolved)
	if one := e.get("/remediations/" + fix); one["state"] != services.RemediationProven || one["proven_at"] != verifiedAt || one["state_reason"] != "" {
		t.Fatalf("the fix after it was put back: %v", one)
	}
	for _, ev := range []string{services.GovEventRemediationProven, services.GovEventRemediationProofFailed, services.GovEventRemediationProofRestored} {
		if n := len(aiEvents(t, e.db, e.w.ws, ev)); n != 1 {
			t.Errorf("%d %s events, want one", n, ev)
		}
	}
}

func TestReassessingAFindingOnRequest(t *testing.T) {
	e := newERWorld(t, "erask")
	e.reassessNow()
	ask := func() map[string]any {
		t.Helper()
		code, body := e.api.as(e.w.ws, e.w.requester, e.w.requesterM).do("POST", "/exposures/"+e.finding+"/reassess", nil)
		if code != 200 {
			t.Fatalf("reassess: %d %v", code, body)
		}
		r, _ := remData(body)["resolution"].(map[string]any)
		last, _ := r["reassessment"].(map[string]any)
		if last["trigger"] != services.ReassessPerson || last["requested_by"] != e.w.requester.String() || last["finished_at"] == nil {
			t.Fatalf("reassessment %v", last)
		}
		return last
	}
	if last := ask(); last["outcome"] != services.ReassessPresent {
		t.Fatalf("still public: %v", last)
	}
	seen := e.get("/exposures/" + e.finding)["last_seen_at"]

	// A refused read answers nothing: the finding keeps what it was last seen
	// to be, and the call that failed is named.
	e.aws.set(func() { e.aws.readFails = "AccessDenied" })
	last := ask()
	if last["outcome"] != services.ReassessIncomplete || !strings.Contains(fmt.Sprint(last["reason"]), "AccessDenied") {
		t.Fatalf("a refused read: %v", last)
	}
	if v := e.get("/exposures/" + e.finding); v["status"] != "open" || v["last_seen_at"] != seen {
		t.Fatalf("a refused read changed the finding: %v %v", v["status"], v["last_seen_at"])
	}
	// The same after a fix: the finding says the check couldn't finish.
	fix := e.plan()
	if got := expApply(t, e.api, e.db, e.w, fix); got["state"] != "applied" {
		t.Fatalf("apply: %v", got["state"])
	}
	if r := e.at("fixed but unreadable", "open", services.StageReadIncomplete, services.QueueVerification); r["evidence_before_fix"] != true {
		t.Fatalf("the evidence is from before the fix: %v", r)
	}

	// Another workspace can neither read nor ask.
	for _, r := range [][2]string{{"GET", "/incidents"}, {"GET", "/history"}, {"POST", "/reassess"}} {
		if code, _ := e.api.as(e.b.ws, e.b.requester, e.b.requesterM).do(r[0], "/exposures/"+e.finding+r[1], nil); code != 404 {
			t.Fatalf("B %s %s: %d, want 404", r[0], r[1], code)
		}
	}

	// The bucket was deleted in AWS: that closes the finding.
	e.aws.set(func() { e.aws.readFails = "NoSuchBucket" })
	if last := ask(); last["outcome"] != services.ReassessClear {
		t.Fatalf("deleted: %v", last)
	}
	e.at("deleted", "closed", services.StageClosed, services.QueueResolved)
	if code, body := e.api.do("POST", "/exposures/"+e.finding+"/reassess", nil); code != 409 || remErrCode(body) != services.GovCodeNotReassessable {
		t.Fatalf("reassess a closed finding: %d %v", code, body)
	}
}

// A reassessment queued by a process that stopped is run by the next sweep.
func TestQueuedReassessmentSurvivesARestart(t *testing.T) {
	e := newERWorld(t, "erqueue")
	fix := e.plan()
	if got := expApply(t, e.api, e.db, e.w, fix); got["state"] != "applied" {
		t.Fatalf("apply: %v", got["state"])
	}
	e.at("queued", "open", services.StageReassessing, services.QueueVerification)
	if err := services.ExposureSweep(context.Background(), e.db, e.w.ws, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	r := e.at("swept", "fixed", services.StageResolved, services.QueueResolved)
	if last, _ := r["reassessment"].(map[string]any); last["outcome"] != services.ReassessClear || last["trigger"] != services.ReassessFixApplied {
		t.Fatalf("reassessment %v", last)
	}
}

// AS-511: a finding's incidents are those whose alerts cite a call on its exact
// bucket, with those calls counted; one about a bucket whose name contains it
// is not.
func TestFindingIncidentsByExactResource(t *testing.T) {
	e := newERWorld(t, "erinc")
	at := time.Now().UTC().Add(-30 * time.Minute).Truncate(time.Second)
	n := 0
	incident := func(calls ...[2]string) string { // bucket, outcome
		t.Helper()
		alert := acAlert(t, e.db, e.w.ws, e.w.conn, uuid.New(), nil, "D1", "high", at, at.Add(time.Minute))
		refs := make([]string, 0, len(calls))
		for _, c := range calls {
			n++
			id := uuid.NewString()
			refs = append(refs, fmt.Sprintf(`{"event_id":%q}`, id))
			arExec(t, e.db, `INSERT INTO agent_evidence_event (workspace_id, provider, source, event_id, connector_id, event_time, account_id, event_source,
				    event_name, outcome, raw_hash, body, record_version)
				VALUES (?, 'aws', 'cloudtrail_poll', ?, ?, ?, ?, 's3.amazonaws.com', 'GetObject', ?, ?, ?::jsonb, 2)`,
				e.w.ws, id, e.w.conn, at.Add(time.Duration(n)*time.Second), e.w.account, c[1], fmt.Sprintf("%064x", 7000+n),
				fmt.Sprintf(`{"facts":{"bucket":%q},"resources":["arn:aws:s3:::%s/licenses/a.txt"]}`, c[0], c[0]))
		}
		arExec(t, e.db, `UPDATE agent_alert SET evidence = ?::jsonb WHERE id = ?`, "["+strings.Join(refs, ",")+"]", alert)
		acCluster(t, e.db, e.w.ws, at)
		return acCaseOf(t, e.db, e.w.ws, alert).String()
	}
	t.Cleanup(func() {
		for _, tbl := range []string{"agent_case_alert", "agent_case_evidence", "agent_case_link", "agent_case_suggestion", "agent_case", "agent_alert"} {
			e.db.Exec(`DELETE FROM `+tbl+` WHERE workspace_id = ?`, e.w.ws)
		}
	})
	mine := incident([2]string{"open-data", "success"}, [2]string{"open-data", "denied"}, [2]string{"open-data-backup", "success"})
	incident([2]string{"open-data-backup", "success"})

	got := e.get("/exposures/" + e.finding + "/incidents")
	list, _ := got["incidents"].([]any)
	if got["total"] != float64(1) || got["open"] != float64(1) || len(list) != 1 {
		t.Fatalf("incidents %v", got)
	}
	one := list[0].(map[string]any)
	if one["id"] != mine || one["calls"] != float64(2) || one["succeeded"] != float64(1) || one["refused"] != float64(1) || one["title"] == "" {
		t.Fatalf("incident %v", one)
	}
}
