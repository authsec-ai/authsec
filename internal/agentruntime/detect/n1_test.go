package detect

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// N1 (PR #114 review §2 "Detection").

func ncites(fs []Finding, id ID) []string {
	for _, f := range fs {
		if f.Detection == id {
			var out []string
			for _, c := range f.Cites {
				out = append(out, c.EventID)
			}
			return out
		}
	}
	return nil
}

func nid(e agentruntime.Event, id string) agentruntime.Event {
	e.EventID = id
	return e
}

// N1-1: four refused services arrive (the stream), then the fifth, which
// happened EARLIER, arrives (the poll): the sweep fires on it and cites all
// five refusals.
func TestN1RefusedSweepLateArrival(t *testing.T) {
	b := settled()
	svcs := []string{"secretsmanager", "ssm", "sns", "logs"}
	var fs []Finding
	for i, s := range svcs {
		fs = append(fs, crun(b, EvalContext{}, nid(cdenied(cev(s+".amazonaws.com", "List", c4Now.Add(time.Duration(i+1)*time.Minute))), "ev-"+s))...)
	}
	if chas(fs, RRefusedSweep) {
		t.Fatal("four services fired")
	}
	late := crun(b, EvalContext{}, nid(cdenied(cev("s3.amazonaws.com", "ListBuckets", c4Now)), "ev-s3"))
	if !chas(late, RRefusedSweep) {
		t.Fatalf("the late, earlier refusal did not complete the sweep: %v", late)
	}
	if got := ncites(late, RRefusedSweep); len(got) != 5 {
		t.Errorf("cites %v, want the five refusals", got)
	}
	// A sixth refusal in the same window does not fire again.
	if chas(crun(b, EvalContext{}, nid(cdenied(cev("ecr.amazonaws.com", "Describe", c4Now.Add(5*time.Minute))), "ev-ecr")), RRefusedSweep) {
		t.Error("an already complete sweep fired again")
	}
}

// N1-1 / N1-3 for the other window rules: a late partner completes the
// pattern, and the finding cites every event that made it.
func TestN1WindowRulesLateArrivalAndCites(t *testing.T) {
	// Secret sweep: three reads arrive before the listing that preceded them.
	read := func(id, name string, at time.Time) agentruntime.Event {
		return nid(cfacts(cev("secretsmanager.amazonaws.com", "GetSecretValue", at), agentruntime.FactSecretID, name), id)
	}
	b := settled()
	crun(b, EvalContext{}, read("r1", "a", c4Now.Add(time.Minute)), read("r2", "b", c4Now.Add(2*time.Minute)), read("r3", "c", c4Now.Add(3*time.Minute)))
	fs := crun(b, EvalContext{}, nid(cev("secretsmanager.amazonaws.com", "ListSecrets", c4Now), "list"))
	if got := ncites(fs, RSecretSweep); len(got) != 4 {
		t.Errorf("R-SECRET-SWEEP from a late listing: cites %v (findings %v)", got, fs)
	}
	// Write-delete: the DeleteObject arrives before its PutObject.
	put := nid(cfacts(cev("s3.amazonaws.com", "PutObject", c4Now), agentruntime.FactBucket, "b", agentruntime.FactObjectKey, "t.txt"), "put")
	del := nid(cfacts(cev("s3.amazonaws.com", "DeleteObject", c4Now.Add(time.Minute)), agentruntime.FactBucket, "b", agentruntime.FactObjectKey, "t.txt"), "del")
	b = settled()
	if chas(crun(b, EvalContext{}, del), RWriteDelete) {
		t.Fatal("a delete alone fired")
	}
	fs = crun(b, EvalContext{}, put)
	if got := ncites(fs, RWriteDelete); len(got) != 2 || got[0] != "put" || got[1] != "del" {
		t.Errorf("R-WRITE-DELETE cites %v, want [put del]", got)
	}
	// In order, it cites both too.
	fs = crun(settled(), EvalContext{}, put, del)
	if got := ncites(fs, RWriteDelete); len(got) != 2 {
		t.Errorf("R-WRITE-DELETE in order cites %v", got)
	}
	// R-MODEL-THEN-ACT cites the model call and the action.
	model := nid(cev("bedrock.amazonaws.com", "Converse", c4Now), "model")
	attach := nid(cev("iam.amazonaws.com", "AttachRolePolicy", c4Now.Add(2*time.Minute)), "attach")
	if got := ncites(crun(settled(), EvalContext{Compute: true}, model, attach), RModelThenAct); len(got) != 2 {
		t.Errorf("R-MODEL-THEN-ACT cites %v", got)
	}
	// D5: ten denials, the earliest arriving last, fire on it and cite all ten.
	b = settled()
	var last []Finding
	for i := 9; i >= 0; i-- {
		last = crun(b, EvalContext{}, nid(cdenied(cev("s3.amazonaws.com", "GetObject", c4Now.Add(time.Duration(i)*10*time.Second))), fmt.Sprintf("d%d", i)))
	}
	if got := ncites(last, D5); len(got) != 10 {
		t.Errorf("D5 cites %v (findings %v)", got, last)
	}
}

// N1-2: a window over the budget drops its oldest entries, never all.
func TestN1WindowBoundKeepsNewest(t *testing.T) {
	w := &Window{ListAt: 42}
	for i := 0; i < 400; i++ {
		w.Refused = append(w.Refused, Entry{T: int64(i) * 1000, K: fmt.Sprintf("service-%03d", i), ID: fmt.Sprintf("0b6d3c2e-0000-4000-8000-%012d", i)})
	}
	dropped := w.Bound(WindowBudget)
	raw, _ := json.Marshal(w)
	if storedSize(raw) > WindowBudget || dropped == 0 {
		t.Fatalf("size %d after dropping %d", storedSize(raw), dropped)
	}
	if len(w.Refused) == 0 || w.Refused[len(w.Refused)-1].T != 399000 || w.ListAt != 42 {
		t.Errorf("kept %d entries, newest %v, ListAt %d", len(w.Refused), w.Refused[len(w.Refused)-1], w.ListAt)
	}
	// A window stored before N1 is upgraded, its sets kept.
	old := &Window{Denied: map[string]int64{"s3": 100}, Puts: map[string]int64{"h": 90}}
	b := settled()
	b.LoadWindow("k", old)
	if len(old.Refused) != 1 || len(old.Objects) != 1 || old.Denied != nil {
		t.Errorf("upgrade: %+v", old)
	}
}

// N1-4: a user created a minute ago (an identity in its first day) that runs
// CreateFunction passing an admin role raises D3.
func TestN1WidenedD3NotGatedByLearning(t *testing.T) {
	cf := cfacts(cev("lambda.amazonaws.com", "CreateFunction20150331", c4Now), agentruntime.FactPassedRole,
		"arn:aws:iam::111111111111:role/admin")
	fs := crun(NewBaseline(c4Now.Add(-time.Minute)), EvalContext{}, cf)
	if !chas(fs, D3) {
		t.Errorf("D3 by a brand-new user: %v", fs)
	}
	// D6-D8 keep the learning period: a new model while learning is quiet.
	if chas(crun(NewBeginning(), EvalContext{AI: true}, cfacts(cev("bedrock.amazonaws.com", "Converse", c4Now),
		agentruntime.FactModelID, "m")), D6) {
		t.Error("D6 fired while learning")
	}
}

// N1-7: ARTEX's 48 s polling (one call per cycle) fires; its bursts of 1-14
// calls about a second apart with 25-31 s pauses fire; SDK retry with
// exponential backoff (jittered or not) does not.
func TestN1RhythmPollingVersusBackoff(t *testing.T) {
	at := func(ms ...int64) []agentruntime.Event {
		var out []agentruntime.Event
		for i, m := range ms {
			out = append(out, nid(cev("s3.amazonaws.com", "ListBuckets", c4Now.Add(time.Duration(m)*time.Millisecond)), fmt.Sprintf("c%d", i)))
		}
		return out
	}
	count := func(fs []Finding) int {
		n := 0
		for _, f := range fs {
			if f.Detection == RRhythm {
				n++
			}
		}
		return n
	}
	// One call every 48 s (jitter under a second).
	var poll []int64
	for i := int64(0); i < 6; i++ {
		poll = append(poll, i*48000+(i%2)*300)
	}
	fs := crun(settled(), EvalContext{}, at(poll...)...)
	if count(fs) != 1 {
		t.Errorf("48 s polling: R-RHYTHM fired %d times, want 1", count(fs))
	}
	if got := ncites(fs, RRhythm); len(got) < 4 {
		t.Errorf("polling cites %v", got)
	}
	// Bursts of 1, 5, 14 and 3 calls ~1 s apart, 25-31 s pauses.
	var artex []int64
	t0 := int64(0)
	for i, n := range []int{1, 5, 14, 3} {
		for k := 0; k < n; k++ {
			artex = append(artex, t0+int64(k)*1000)
		}
		t0 += int64(n-1)*1000 + []int64{25000, 31000, 28000, 30000}[i]
	}
	if count(crun(settled(), EvalContext{}, at(artex...)...)) != 1 {
		t.Error("ARTEX bursts with a one-call burst did not fire")
	}
	// The same polling delivered out of order (the poll after the stream).
	rev := at(poll...)
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	if count(crun(settled(), EvalContext{}, rev...)) != 1 {
		t.Error("polling delivered in reverse order did not fire once")
	}
	// Exponential backoff: 1, 2, 4, 8, 16, 32, 64, 128 s.
	backoff := []int64{0}
	for d := int64(1000); d <= 128000; d *= 2 {
		backoff = append(backoff, backoff[len(backoff)-1]+d)
	}
	if count(crun(settled(), EvalContext{}, at(backoff...)...)) != 0 {
		t.Error("exponential backoff fired")
	}
	// Full-jitter backoff capped at 20 s (AWS SDK standard retry), retried.
	jitter := []int64{0}
	for _, d := range []int64{700, 1900, 3100, 7400, 12200, 19500, 17800, 9300, 19900, 4100} {
		jitter = append(jitter, jitter[len(jitter)-1]+d)
	}
	if count(crun(settled(), EvalContext{}, at(jitter...)...)) != 0 {
		t.Error("jittered backoff fired")
	}
	// Linear backoff (20, 28, 36, 44, 52 s): every pause in band, but the
	// cycles are not regular.
	lin := []int64{0}
	for _, d := range []int64{20000, 28000, 36000, 44000, 52000} {
		lin = append(lin, lin[len(lin)-1]+d)
	}
	if count(crun(settled(), EvalContext{}, at(lin...)...)) != 0 {
		t.Error("linear backoff fired")
	}
}

// A burst whose entries share one second (CloudTrail's times are whole seconds)
// loses only what has to go.
func TestN1BoundABurstInOneSecond(t *testing.T) {
	w := &Window{Reads: map[string]int64{}}
	for i := range 400 {
		w.Reads[fmt.Sprintf("parameter-%03d-%s", i, strings.Repeat("x", 40))] = c4Now.Unix()
	}
	dropped := w.Bound(WindowBudget)
	if dropped == 0 || len(w.Reads) < 100 || dropped+len(w.Reads) != 400 {
		t.Fatalf("dropped %d, kept %d", dropped, len(w.Reads))
	}
}
