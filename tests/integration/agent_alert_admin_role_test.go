package integration

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// adminRoleSeed records role in w's inventory with a policy.
func adminRoleSeed(t *testing.T, db *gorm.DB, w *c4World, role, document string) {
	t.Helper()
	id, policy := uuid.New(), uuid.New()
	name := role[strings.LastIndex(role, "/")+1:]
	arExec(t, db, `INSERT INTO cloud_identity (id, workspace_id, connector_id, kind, native_id, name) VALUES (?, ?, ?, 'iam_role', ?, ?)`,
		id, w.g.ws, w.g.conn, role, name)
	arExec(t, db, `INSERT INTO cloud_policy (id, workspace_id, connector_id, policy_kind, native_id, name, document, last_seen_generation)
		VALUES (?, ?, ?, 'managed', ?, ?, ?::jsonb, 1)`, policy, w.g.ws, w.g.conn, "arn:aws:iam::"+c4Account+":policy/"+name, name, document)
	arExec(t, db, `INSERT INTO cloud_policy_attachment (workspace_id, connector_id, policy_row_id, principal_identity_id, attachment_kind, last_seen_generation)
		VALUES (?, ?, ?, ?, 'attached', 1)`, w.g.ws, w.g.conn, policy, id)
}

// AS-447, through the CloudTrail poll parser: an identity in its first day
// raises D7 for the administrator role it opens and not for another; the
// inventory of its own workspace decides; what happened before AuthSec watched
// the account is learned, not alerted.
func TestAdminRoleOpenedInAnIdentitysFirstDay(t *testing.T) {
	const (
		admin  = "arn:aws:iam::" + c4Account + ":role/ops-admin"
		reader = "arn:aws:iam::" + c4Account + ":role/reader"
		full   = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`
		narrow = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`
	)
	db := igaDB(t)
	r := c4Setup(t, db)
	now := time.Now().UTC().Truncate(time.Second)
	open := func(role string, at time.Time) map[string]any {
		return c4Rec("admin-"+uuid.NewString(), at, "sts.amazonaws.com", "AssumeRole", c4Leaked(),
			map[string]any{"requestParameters": map[string]any{"roleArn": role, "roleSessionName": "s"}})
	}
	world := func(name, adminDocument string) *c4World {
		w := c4NewWorld(t, db, name)
		r.set(w.g.ws, c4LeakedUser, agentruntime.Subject{IdentityID: uuid.New(), ConnectorID: w.g.conn, Name: "example"})
		adminRoleSeed(t, db, w, admin, adminDocument)
		adminRoleSeed(t, db, w, reader, narrow)
		return w
	}

	a := world("admin-role-a", full)
	c4Poll(t, a.g.ws, a.g.conn, open(reader, now.Add(-5*time.Minute)), open(admin, now.Add(-4*time.Minute)))
	c4Poll(t, a.g.ws, a.g.conn, open(admin, now.Add(-3*time.Minute)))
	alerts := c4Alerts(t, db, a.g.ws)
	if d7 := alerts["D7"]; len(alerts) != 1 || d7.EventCount != 1 || d7.Severity != "medium" ||
		!strings.Contains(d7.Title, "ops-admin") || !strings.HasSuffix(d7.Title, ", a role configured with administrative permissions") {
		t.Fatalf("want one D7, for the administrator role: %+v", alerts)
	}

	// The same role name is no administrator in another workspace.
	b := world("admin-role-b", narrow)
	c4Poll(t, b.g.ws, b.g.conn, open(admin, now.Add(-2*time.Minute)))
	if alerts := c4Alerts(t, db, b.g.ws); len(alerts) != 0 {
		t.Fatalf("workspace B judged by A's inventory: %+v", alerts)
	}

	// Opened before AuthSec watched the account: known, and not new later.
	c := world("admin-role-c", full)
	arExec(t, db, `UPDATE cloud_connector SET attrs = attrs || ?::jsonb WHERE workspace_id = ? AND id = ?`,
		fmt.Sprintf(`{"monitoring_since":%q}`, now.Add(-2*time.Hour).Format(time.RFC3339)), c.g.ws, c.g.conn)
	c4Poll(t, c.g.ws, c.g.conn, open(admin, now.Add(-72*time.Hour)))
	c4Poll(t, c.g.ws, c.g.conn, open(admin, now.Add(-time.Minute)))
	if alerts := c4Alerts(t, db, c.g.ws); len(alerts) != 0 {
		t.Fatalf("a role it opened before: %+v", alerts)
	}
}
