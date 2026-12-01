package integration

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/services"
)

// F2 (review of PR #114 §2 "Detection"): a leaked long-term key whose calls
// are ALL refused raises R-KEY-NEW-PLACE ("attempted"), through the real
// stream endpoint; the refusals never teach the key's baseline (DECISION
// F2-4); a later success from that place says "succeeded"; workspace B sees
// nothing.
func TestF2KeyNewPlaceFiresWhenEveryCallIsRefused(t *testing.T) {
	db := igaDB(t)
	r := c4Setup(t, db)
	a := c4NewWorld(t, db, "f2-key-place-a")
	b := c4NewWorld(t, db, "f2-key-place-b")
	identity := uuid.New()
	r.set(a.g.ws, c4LeakedUser, agentruntime.Subject{IdentityID: identity, ConnectorID: a.g.conn, Name: "leaked-ci"})
	now := time.Now().UTC().Truncate(time.Second)
	const attackerIP, attackerUA = "203.0.113.99", "python-requests/2.31"

	// Day 1 (the sink's clock with it): the key's owner, from its usual
	// place; the key starts and finishes its learning period.
	day1 := services.NewAgentAlertSink(db).WithClock(func() time.Time { return now.Add(-50 * time.Hour) })
	agentruntime.ResetSinks()
	agentruntime.SetResolver(r) // ResetSinks drops the resolver too
	agentruntime.RegisterSink(services.NewAgentEvidenceSink(db))
	agentruntime.RegisterSink(day1)
	var owner []map[string]any
	for i, c := range [][2]string{{"s3", "ListBuckets"}, {"s3", "GetObject"}, {"sts", "GetCallerIdentity"}} {
		owner = append(owner, c4Rec(fmt.Sprintf("f2-owner-%d-%s", i, uuid.NewString()[:8]), now.Add(-49*time.Hour+time.Duration(i)*time.Minute),
			c[0]+".amazonaws.com", c[1], c4Leaked(), nil))
	}
	c4Poll(t, a.g.ws, a.g.conn, owner...)

	// Day 2, now, through the stream: the attacker's sweep, every call refused.
	agentruntime.ResetSinks()
	agentruntime.SetResolver(r) // ResetSinks drops the resolver too
	agentruntime.RegisterSink(services.NewAgentEvidenceSink(db))
	agentruntime.RegisterSink(services.NewAgentAlertSink(db))
	deny := map[string]any{"errorCode": "AccessDenied", "errorMessage": "User is not authorized"}
	var envs []map[string]any
	base := now.Add(-20 * time.Minute)
	for i, c := range [][2]string{{"s3", "ListBuckets"}, {"secretsmanager", "ListSecrets"}, {"ssm", "DescribeParameters"},
		{"sns", "ListTopics"}, {"logs", "DescribeLogGroups"}, {"lambda", "ListFunctions20150331"}} {
		rec := c4Rec(fmt.Sprintf("f2-artex-%d-%s", i, uuid.NewString()[:8]), base.Add(time.Duration(i)*time.Second), c[0]+".amazonaws.com", c[1],
			c4Leaked(), deny)
		rec["sourceIPAddress"], rec["userAgent"] = attackerIP, attackerUA
		envs = append(envs, c4Envelope(rec))
	}
	if code, body := c4Post(t, c4Engine(db), a.secret, envs...); code != http.StatusAccepted {
		t.Fatalf("stream ingest: %d %s", code, body)
	}
	al, ok := c4Alerts(t, db, a.g.ws)["R-KEY-NEW-PLACE"]
	if !ok {
		t.Fatalf("an all-refused leaked key raised no R-KEY-NEW-PLACE; alerts %v", c4KeysOf(c4Alerts(t, db, a.g.ws)))
	}
	if al.EvidenceResult != "attempted" || !strings.Contains(strings.ToLower(al.Title), "attempted") || al.AccessKeyID != c4LeakedKey ||
		al.SourceIP != attackerIP || al.EventCount != 1 || al.Severity != "medium" {
		t.Fatalf("attempted, once, with the key and place: %+v", al)
	}
	// The baseline did not learn the attacker's place.
	if n := evCount(t, db, `SELECT count(*) FROM agent_alert_baseline WHERE workspace_id = ? AND identity_id = ? AND kind IN ('key_net', 'key_ua')
	                         AND (key LIKE ? OR key LIKE ?)`, a.g.ws, identity, "%|203.0.113.0/24", "%|python%"); n != 0 {
		t.Fatalf("refused calls taught the key's baseline: %d rows", n)
	}
	if n := evCount(t, db, `SELECT count(*) FROM agent_alert_baseline WHERE workspace_id = ? AND identity_id = ? AND kind = 'key_net'`,
		a.g.ws, identity); n != 1 {
		t.Fatalf("the owner's network is the key's only learned network: %d", n)
	}
	// Then one call from that place succeeds: the alert now says succeeded.
	ok1 := c4Rec("f2-artex-ok-"+uuid.NewString()[:8], base.Add(time.Minute), "s3.amazonaws.com", "ListBuckets", c4Leaked(), nil)
	ok1["sourceIPAddress"], ok1["userAgent"] = attackerIP, attackerUA
	if code, body := c4Post(t, c4Engine(db), a.secret, c4Envelope(ok1)); code != http.StatusAccepted {
		t.Fatalf("stream ingest: %d %s", code, body)
	}
	if al = c4Alerts(t, db, a.g.ws)["R-KEY-NEW-PLACE"]; al.EvidenceResult != "succeeded" || strings.Contains(al.Title, "attempted") {
		t.Fatalf("a success from the attempted place: %+v", al)
	}
	if n := evCount(t, db, `SELECT count(*) FROM agent_alert WHERE workspace_id = ?`, b.g.ws); n != 0 {
		t.Fatalf("workspace B alerts: %d", n)
	}
}
