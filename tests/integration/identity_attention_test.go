package integration

// What waits on an identity, on the identity list (AS-464): the row's counts,
// the attention filter and facet, and the origin order. The filter must keep
// exactly the rows whose own counts say something is open.

import (
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/igaread"
	"github.com/authsec-ai/authsec/services"
)

func TestIdentityListSaysWhatWaits(t *testing.T) {
	l, other := newP2Lab(t, "identity-attention", true), newP2Lab(t, "identity-attention-other", true)
	prev := igaread.SetAgentRuntimeSource(services.AgentRuntimeGraphSource{})
	t.Cleanup(func() {
		igaread.SetAgentRuntimeSource(prev)
		for _, ws := range []uuid.UUID{l.ws, other.ws} {
			for _, tbl := range []string{"agent_alert", "agent_alert_suppression", "agent_finding"} {
				l.db.Exec(`DELETE FROM `+tbl+` WHERE workspace_id = ?`, ws)
			}
		}
		other.cleanup()
		l.cleanup()
	})
	a, b := l.account(accountA), other.account(accountB)
	for name, id := range map[string]string{"alerted": "AROAALERTEDALERTED01", "risky": "AROARISKYRISKYRISKY1",
		"muted": "AROAMUTEDMUTEDMUTED1", "resolved": "AROARESOLVEDRESOLVE1", "aa-setup": "AROAAASETUPAASETUPA1",
		"zz-quiet": "AROAZZQUIETZZQUIETZ1"} {
		a.role(name, id)
	}
	for i := range a.iam.roles {
		if aws.ToString(a.iam.roles[i].RoleName) == "aa-setup" {
			a.iam.roles[i].Tags = []iamtypes.Tag{{Key: aws.String("ManagedBy"), Value: aws.String("AuthSec")}}
		}
	}
	// A service-linked role: its path is AWS's own.
	linked := a.role("AWSServiceRoleForSupport", "AROASERVICELINKED001")
	last := &a.iam.roles[len(a.iam.roles)-1]
	last.Path = aws.String("/aws-service-role/support.amazonaws.com/")
	last.Arn = aws.String(strings.Replace(linked, ":role/", ":role/aws-service-role/support.amazonaws.com/", 1))
	b.role("alerted", "AROAOTHERALERTEDOTH1")
	l.scanAndProject(a)
	other.scanAndProject(b)

	cloud := func(ws uuid.UUID, arn string) uuid.UUID {
		t.Helper()
		var id uuid.UUID
		if err := l.db.Raw(`SELECT id FROM cloud_identity WHERE workspace_id = ? AND native_id = ?`, ws, arn).Row().Scan(&id); err != nil {
			t.Fatalf("cloud identity %s: %v", arn, err)
		}
		return id
	}
	alert := func(name, severity, state string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		arExec(t, l.db, `INSERT INTO agent_alert (id, workspace_id, connector_id, identity_id, subject_label, detection, severity, title,
			dedupe_key, first_seen, last_seen, state) VALUES (?, ?, ?, ?, 'identity', 'D1', ?, 'Reads a secret', ?, now(), now(), ?)`,
			id, l.ws, a.conn, cloud(l.ws, a.roleARN(name)), severity, id.String(), state)
		return id
	}
	alert("alerted", "medium", "open")
	alert("alerted", "high", "open")
	alert("resolved", "high", "resolved")
	muted := alert("muted", "high", "open")
	person, _ := classMember(t, l.db, l.ws, nil, "attention@test.local", "active")
	suppression := uuid.New()
	arExec(t, l.db, `INSERT INTO agent_alert_suppression (id, workspace_id, identity_id, detection, reason, duration_days, state, requested_by)
		VALUES (?, ?, ?, 'D1', 'expected', 30, 'proposed', ?)`, suppression, l.ws, cloud(l.ws, a.roleARN("muted")), person)
	arExec(t, l.db, `UPDATE agent_alert SET suppressed_by = ? WHERE id = ?`, suppression, muted)
	arExec(t, l.db, `INSERT INTO agent_finding (workspace_id, connector_id, kind, subject_key, identity_id)
		VALUES (?, ?, 'shared_role', 'risky', ?)`, l.ws, a.conn, cloud(l.ws, a.roleARN("risky")))

	api := l.api()
	body := listsGet(t, api, "/identities"+qs("facets", "attention"))
	contractCheck(t, "/identities", body, contractList(contractIdentityListRow, contractListMeta()))
	rows := digl(body, "data")
	for name, want := range map[string][2]int64{"alerted": {2, 0}, "risky": {0, 1}, "muted": {0, 0}, "resolved": {0, 0},
		"zz-quiet": {0, 0}, "aa-setup": {0, 0}} {
		r := listsRowBy(t, rows, "name", name)
		if num(r, "attention", "open_alerts", "count") != want[0] || num(r, "attention", "open_findings") != want[1] {
			t.Errorf("%s attention = %v, want %d alerts and %d findings", name, r["attention"], want[0], want[1])
		}
	}
	alerted := listsRowBy(t, rows, "name", "alerted")
	if digs(alerted, "attention", "open_alerts", "highest_severity") != "high" ||
		digs(alerted, "attention", "identity_id") != cloud(l.ws, a.roleARN("alerted")).String() {
		t.Errorf("alerted attention = %v, want the highest severity and the inventory's id", alerted["attention"])
	}
	if f := digl(body, "meta", "facets", "attention"); len(f) != 1 || digs(f[0], "value") != "open" || num(f[0], "count") != 2 {
		t.Errorf("attention facet = %v, want open: 2", f)
	}

	open := listsGet(t, api, "/identities"+qs("attention", "open"))
	if got := listsField(digl(open, "data"), "name"); !listsSameSet(got, []string{"alerted", "risky"}) {
		t.Errorf("attention=open lists %v, want the two with something open", got)
	}
	if num(open, "meta", "total") != 2 {
		t.Errorf("attention=open total = %v, want 2", dig(open, "meta", "total"))
	}
	// Another workspace sees only its own: its role of the same name has none.
	if got := digl(listsGet(t, other.api(), "/identities"+qs("attention", "open")), "data"); len(got) != 0 {
		t.Errorf("another workspace's attention=open lists %v", got)
	}

	// The customer's own first, then AuthSec's setup, then AWS's; one row a
	// page, so the rank travels in the cursor.
	want := "alerted muted resolved risky zz-quiet aa-setup AWSServiceRoleForSupport"
	if got := strings.Join(listsField(listsWalk(t, api, "/identities", 1, "sort", "origin"), "name"), " "); got != want {
		t.Errorf("sort=origin = %s, want %s", got, want)
	}

	// Not read is null, never zero.
	igaread.SetAgentRuntimeSource(nil)
	unread := listsGet(t, api, "/identities")
	igaread.SetAgentRuntimeSource(services.AgentRuntimeGraphSource{})
	if r := listsRowBy(t, digl(unread, "data"), "name", "alerted"); r["attention"] != nil {
		t.Errorf("attention without a source = %v, want null", r["attention"])
	}
}
