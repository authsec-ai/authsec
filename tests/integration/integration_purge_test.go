package integration

// AS-231: PURGE deletes every last bit of a removed AWS integration.
//
// Two integrations A and B of one workspace and an integration C of a second
// workspace -- C on the SAME AWS account as A -- each get a row in every
// kind of table the purge handles: the collected model, the agent runtime
// (alerts, a case with a note and an evidence pin, an ask with an event, a
// stop with a step, hold and release request, a fix with a step, a leaked key
// with its stop, suppressions, automation, detection state, capability
// state, responder scope, hygiene finding, pending changes, label override),
// the graph (objects, support, a relationship with evidence, a publication
// and its lifecycle event, history snapshots), governance (a control, a
// temporary grant, a notice, a governance log entry, an operation record),
// a W7 agent with an alias, a discovered agent with an IGA agent and an
// instance, and the workspace's flow-log settings. A case holds an alert of A
// and an alert of B (mixed).
//
// SEEDED DIRECTLY: there is no practical write path for most of these rows in
// a test (they are written by AWS scans, CloudTrail streams and governance
// jobs against a live account), so rows are inserted with SQL, with required
// columns filled generically (seedRow). The REMOVAL and the PURGE run through
// the real paths: services.RevokeConnector-equivalent status, the archive, and
// POST /authsec/discovery/aws/connectors/:id/purge on the production handler,
// with a recording vault.
//
// Then it asserts, from the live catalog:
//   - every table with a connector_id column has no row of A; every table
//     with a connector_id or a key chain to cloud_connector has a purge rule
//     (services.IntegrationPurgeRules);
//   - every row seeded for A in a table without a connector_id is gone (or,
//     for the redact tables, redacted);
//   - every table's rows of B (connector_id) and of the second workspace
//     (workspace_id) are unchanged in number, and B's mixed case, agent, flow
//     log group and governance entry are intact;
//   - audit_events has the purge row (connector id, account id, counts);
//   - the vault was asked to destroy A's ExternalIds;
//   - re-onboarding A's account creates a new connector with none of the
//     old data.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/controllers/platform"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
	"github.com/authsec-ai/authsec/monitoring"
	repositories "github.com/authsec-ai/authsec/repository"
	"github.com/authsec-ai/authsec/services"
)

/* --------------------------------- seeding -------------------------------- */

// pdCol is one required column of a table.
type pdCol struct {
	Name, DataType, UdtName string
	FKTable                 string
}

var (
	pdColsMu sync.Mutex
	pdCols   = map[string][]pdCol{}
)

// pdRequired lists table's NOT NULL columns without a default, with the
// table a single-column key points at.
func pdRequired(t *testing.T, db *gorm.DB, table string) []pdCol {
	t.Helper()
	pdColsMu.Lock()
	defer pdColsMu.Unlock()
	if c, ok := pdCols[table]; ok {
		return c
	}
	var cols []pdCol
	if err := db.Raw(`SELECT c.column_name AS name, c.data_type, c.udt_name,
	        COALESCE((SELECT f.confrelid::regclass::text FROM pg_constraint f
	                   WHERE f.contype = 'f' AND f.conrelid = to_regclass('public.' || c.table_name)
	                     AND array_length(f.conkey, 1) = 1
	                     AND f.conkey[1] = (SELECT attnum FROM pg_attribute WHERE attrelid = f.conrelid AND attname = c.column_name)
	                   LIMIT 1), '') AS fk_table
	      FROM information_schema.columns c
	     WHERE c.table_schema = 'public' AND c.table_name = ? AND c.is_nullable = 'NO'
	       AND c.column_default IS NULL AND c.is_identity = 'NO' AND c.is_generated = 'NEVER'`, table).Scan(&cols).Error; err != nil {
		t.Fatalf("columns of %s: %v", table, err)
	}
	pdCols[table] = cols
	return cols
}

// pdSeed is the seeding context: the workspace and a user of it.
type pdSeed struct {
	t    *testing.T
	db   *gorm.DB
	ws   uuid.UUID
	user uuid.UUID
}

// row inserts one row into table with vals, filling every other required
// column: workspace keys get the workspace, user keys the user, others a
// value of their type. It returns the row's id (vals["id"] or a new uuid when
// the table has an id column).
func (s *pdSeed) row(table string, vals map[string]any) uuid.UUID {
	s.t.Helper()
	v := map[string]any{}
	for k, x := range vals {
		v[k] = x
	}
	if _, ok := v["workspace_id"]; !ok {
		v["workspace_id"] = s.ws
	}
	var id uuid.UUID
	for _, c := range pdRequired(s.t, s.db, table) {
		if _, ok := v[c.Name]; ok {
			continue
		}
		switch {
		case c.FKTable == "workspaces":
			v[c.Name] = s.ws
		case c.FKTable == "users":
			v[c.Name] = s.user
		case c.UdtName == "uuid":
			v[c.Name] = uuid.New()
		case c.UdtName == "text" || c.UdtName == "varchar" || c.UdtName == "bpchar":
			v[c.Name] = "x"
		case c.UdtName == "bool":
			v[c.Name] = false
		case strings.HasPrefix(c.UdtName, "int") || c.UdtName == "numeric" || c.UdtName == "float8":
			v[c.Name] = 1
		case c.UdtName == "jsonb" || c.UdtName == "json":
			v[c.Name] = "{}"
		case c.UdtName == "timestamptz" || c.UdtName == "timestamp" || c.UdtName == "date":
			v[c.Name] = time.Now().UTC()
		case c.UdtName == "bytea":
			v[c.Name] = []byte("x")
		case strings.HasPrefix(c.UdtName, "_"):
			v[c.Name] = "{}"
		default:
			s.t.Fatalf("%s.%s: no filler for type %s", table, c.Name, c.UdtName)
		}
	}
	if x, ok := v["id"]; ok {
		if u, ok := x.(uuid.UUID); ok {
			id = u
		}
	}
	names := make([]string, 0, len(v))
	for k := range v {
		names = append(names, k)
	}
	sort.Strings(names)
	args := make([]any, 0, len(names))
	ph := make([]string, 0, len(names))
	for _, n := range names {
		args = append(args, v[n])
		ph = append(ph, "?")
	}
	sql := fmt.Sprintf(`INSERT INTO %s (%s) VALUES (%s)`, table, strings.Join(names, ", "), strings.Join(ph, ", "))
	if err := s.db.Exec(sql, args...).Error; err != nil {
		s.t.Fatalf("seed %s: %v", table, err)
	}
	return id
}

// pdWorld is one integration's seeded rows.
type pdWorld struct {
	ws, user, conn          uuid.UUID
	account                 string
	alert, kase, ask        uuid.UUID
	identity, iIdentity     uuid.UUID
	iWorkload, agent        uuid.UUID
	dagent, iagent          uuid.UUID
	govEvent                int64
	other                   map[string][]uuid.UUID // table -> seeded ids (tables without connector_id)
	run                     uuid.UUID
	accessKey, roleARN      string
	pendingChange, control  uuid.UUID
	operationKey, notice    string
	suppression, automation uuid.UUID
}

func pdUser(t *testing.T, db *gorm.DB, ws uuid.UUID) uuid.UUID {
	t.Helper()
	s := &pdSeed{t: t, db: db, ws: ws}
	id := uuid.New()
	s.user = id
	s.row("users", map[string]any{"id": id, "email": id.String() + "@purge.test", "workspace_id": ws})
	return id
}

// seedIntegration seeds one integration's rows (see the file header).
func seedIntegration(t *testing.T, db *gorm.DB, ws, user uuid.UUID, account string, revoked bool) *pdWorld {
	t.Helper()
	s := &pdSeed{t: t, db: db, ws: ws, user: user}
	w := &pdWorld{ws: ws, user: user, account: account, other: map[string][]uuid.UUID{}}
	add := func(table string, id uuid.UUID) { w.other[table] = append(w.other[table], id) }
	n := uuid.NewString()[:8]
	hex := strings.ReplaceAll(uuid.NewString()+uuid.NewString(), "-", "")
	w.roleARN = "arn:aws:iam::" + account + ":role/agent-" + n
	userARN := "arn:aws:iam::" + account + ":user/u-" + n
	w.accessKey = "AKIA" + strings.ToUpper(strings.ReplaceAll(uuid.NewString(), "-", ""))[:16]

	status := models.CloudConnectorActive
	if revoked {
		status = models.CloudConnectorRevoked
	}
	w.conn = s.row("cloud_connector", map[string]any{"id": uuid.New(), "provider": models.CloudProviderAWS, "scope_kind": "account",
		"scope_id": account, "status": status, "auth_ref": "kv/data/secret/workspaces/" + ws.String() + "/cloud-discovery/aws/" + account,
		"coverage": "{}", "attrs": "{}"})
	c := w.conn
	w.run = s.row("cloud_scan_run", map[string]any{"id": uuid.New(), "connector_id": c, "status": "published", "generation": 1, "published_at": time.Now().UTC()})
	w.identity = s.row("cloud_identity", map[string]any{"id": uuid.New(), "connector_id": c, "kind": "role", "native_id": w.roleARN, "name": "agent-" + n, "attrs": "{}"})
	s.row("cloud_policy", map[string]any{"id": uuid.New(), "connector_id": c, "policy_kind": "inline", "native_id": w.roleARN + "/inline", "holder_identity_id": w.identity, "name": "p", "document_error": "denied"})
	obs := s.row("cloud_observation", map[string]any{"id": uuid.New(), "connector_id": c, "scan_run_id": w.run, "identity_id": w.identity,
		"source_api": "iam", "content_hash": "h-" + n, "generation": 1})
	s.row("cloud_scan_schedule", map[string]any{"connector_id": c})
	s.row("cloud_enforcement_binding", map[string]any{"id": uuid.New(), "connector_id": c, "account_id": account, "state": "pending",
		"auth_ref": services.EnforcementExternalIDPath(ws, account), "role_arn": "arn:aws:iam::" + account + ":role/enf"})
	s.row("cloud_remediation_binding", map[string]any{"id": uuid.New(), "connector_id": c, "provider": "aws", "account_ref": account, "state": "pending",
		"auth_ref": services.RemediationExternalIDPath(ws, account), "role_arn": "arn:aws:iam::" + account + ":role/rem"})
	s.row("agent_event_stream", map[string]any{"connector_id": c, "secret_hash": hex})
	s.row("aws_managed_resource", map[string]any{"id": uuid.New(), "connector_id": c, "account_id": account, "region": "us-east-1",
		"kind": "event_invoke_role", "physical_arn": "arn:aws:iam::" + account + ":role/AuthSec-EventStream-" + n + "-AuthSecEventInvokeRole-x",
		"stack_id": "arn:aws:cloudformation:us-east-1:" + account + ":stack/s-" + n + "/1", "logical_id": "AuthSecEventInvokeRole",
		"stack_created_at": time.Now().UTC(), "source": "cloudformation:DescribeStackResources"})

	// Agent runtime.
	w.alert = s.row("agent_alert", map[string]any{"id": uuid.New(), "connector_id": c, "identity_id": w.identity, "detection": "D1",
		"severity": "high", "subject_label": "identity", "title": "t", "principal_arn": w.roleARN, "access_key_id": w.accessKey,
		"dedupe_key": "d-" + n, "first_seen": time.Now().UTC().Add(-time.Hour), "last_seen": time.Now().UTC(), "state": "open"})
	w.kase = s.row("agent_case", map[string]any{"id": uuid.New(), "number": pdNextCase(t, db, ws), "title": "case " + n,
		"severity": "high", "state": "open", "opened_by": "system"})
	s.row("agent_case_alert", map[string]any{"added_by": "system", "case_id": w.kase, "alert_id": w.alert})
	add("agent_case_note", s.row("agent_case_note", map[string]any{"id": uuid.New(), "case_id": w.kase, "author_user_id": user, "body": "note about " + w.roleARN}))
	s.row("agent_evidence_event", map[string]any{"id": uuid.New(), "connector_id": c, "provider": "aws", "source": "aws_stream", "event_id": "ev-" + n,
		"account_id": account, "access_key_id": w.accessKey, "outcome": "success", "raw_hash": hex, "record_class": "default", "body": "{}",
		"event_time": time.Now().UTC()})
	add("agent_case_evidence", s.row("agent_case_evidence", map[string]any{"id": uuid.New(), "case_id": w.kase, "source": "aws_stream",
		"event_id": "ev-" + n, "alert_id": w.alert, "pinned_by": "system"}))
	w.ask = s.row("agent_ask", map[string]any{"id": uuid.New(), "about_kind": "alert", "about_id": w.alert.String(), "case_id": w.kase,
		"question": "q", "choices": `["yes","no"]`, "dedupe_key": "ask-" + n, "severity": "high", "role": "responder", "state": "open",
		"due_source": "policy", "due_at": time.Now().UTC().Add(time.Hour), "path": "[]", "context": "{}", "created_by_kind": "system"})
	add("agent_ask", w.ask)
	add("agent_ask_event", s.row("agent_ask_event", map[string]any{"id": uuid.New(), "ask_id": w.ask, "kind": "asked", "actor_kind": "system"}))
	cn := s.row("agent_containment", map[string]any{"id": uuid.New(), "connector_id": c, "identity_id": w.identity, "identity_arn": w.roleARN,
		"identity_kind": "iam_role", "level": "identity", "state": "contained", "reason": "r", "proof_state": "applied"})
	add("agent_containment_step", s.row("agent_containment_step", map[string]any{"id": uuid.New(), "containment_id": cn, "seq": 1,
		"kind": "iam_policy", "target": w.roleARN, "state": "applied"}))
	add("agent_containment_hold", s.row("agent_containment_hold", map[string]any{"id": uuid.New(), "containment_id": cn, "case_id": w.kase,
		"held_by": user, "state": "active"}))
	add("agent_containment_release_request", s.row("agent_containment_release_request", map[string]any{"id": uuid.New(), "containment_id": cn,
		"case_id": w.kase, "requested_by": user, "reason": "r", "state": "pending"}))
	rem := s.row("agent_remediation", map[string]any{"id": uuid.New(), "connector_id": c, "kind": "remove_grant", "target_provider": "aws",
		"target_kind": "iam_role", "target_ref": w.roleARN, "case_id": w.kase, "reason": "r", "mode": "write", "state": "draft", "requested_by": user})
	add("agent_remediation_step", s.row("agent_remediation_step", map[string]any{"id": uuid.New(), "remediation_id": rem, "seq": 1,
		"op": "detach", "target": w.roleARN, "state": "pending"}))
	lk := s.row("agent_leaked_key", map[string]any{"id": uuid.New(), "connector_id": c, "access_key_id": w.accessKey, "owner_arn": userARN,
		"origin_kind": "key", "reason": "r", "state": "open"})
	s.row("agent_leaked_key_stop", map[string]any{"leaked_key_id": lk, "containment_id": cn, "kind": "key", "linked_by": user})
	s.row("agent_label_override", map[string]any{"id": uuid.New(), "connector_id": c, "identity_arn": w.roleARN, "label": "ai_workload",
		"reason": "r", "decided_by": user})
	s.row("exposure", map[string]any{"id": uuid.New(), "connector_id": c, "kind": "public_s3_bucket", "severity": "high", "fingerprint": "f-" + n,
		"resource_type": "s3_bucket", "resource_ref": "arn:aws:s3:::b-" + n, "title": "t", "why": "w", "status": "open", "account_id": account})
	s.row("agent_finding", map[string]any{"id": uuid.New(), "connector_id": c, "identity_id": w.identity, "kind": "shared_role",
		"subject_key": w.roleARN, "state": "open"})
	s.row("agent_activity_event", map[string]any{"id": uuid.New(), "connector_id": c, "identity_id": w.identity, "source": "cloudtrail",
		"kind": "cloud_action", "outcome": "success", "provider_event_id": "pe-" + n, "attrs": "{}", "occurred_at": time.Now().UTC()})
	s.row("agent_capability_state", map[string]any{"id": uuid.New(), "connector_id": c, "estate_scope": account, "scope_kind": "account",
		"capability": "C1", "state": "on", "gap_kind": "none"})
	add("agent_detect_state", pdKeyed(s.row("agent_detect_state", map[string]any{"scope_id": w.identity, "kind": "window", "key": w.roleARN})))
	w.suppression = s.row("agent_alert_suppression", map[string]any{"id": uuid.New(), "identity_id": w.identity, "principal_pattern": "",
		"detection": "D1", "reason": "r", "duration_days": 7, "state": "proposed", "requested_by": user})
	add("agent_alert_suppression", w.suppression)
	w.automation = s.row("agent_automation_identity", map[string]any{"id": uuid.New(), "kind": "ci_oidc", "d3_effect": "",
		"principal_pattern": "arn:aws:iam::" + account + ":role/ci-*", "reason": "r", "state": "active", "requested_by": user,
		"approved_by": pdUser(t, db, ws)})
	add("agent_automation_identity", w.automation)
	add("agent_declared_policy", s.row("agent_declared_policy", map[string]any{"id": uuid.New(), "identity_id": w.identity, "allow": `["s3:*"]`,
		"reason": "r", "state": "active", "requested_by": user}))
	grp := s.row("responder_group", map[string]any{"id": uuid.New(), "name": "g-" + n})
	add("responder_group_scope", s.row("responder_group_scope", map[string]any{"id": uuid.New(), "group_id": grp, "scope_kind": "account", "scope_ref": account}))
	add("agent_hygiene_finding", s.row("agent_hygiene_finding", map[string]any{"id": uuid.New(), "kind": "overdue_key", "subject_key": w.accessKey,
		"state": "open", "subject": fmt.Sprintf(`{"connector_id": %q, "access_key_id": %q}`, c, w.accessKey)}))
	w.pendingChange = s.row("pending_change", map[string]any{"id": uuid.New(), "kind": services.PendingChangeKindRemediation,
		"target_ref": "remediation:" + rem.String(), "payload": "{}", "state": "pending", "expires_at": time.Now().Add(time.Hour), "requested_by": user})
	add("pending_change", w.pendingChange)

	// The graph.
	w.iIdentity = s.row("iga_identity_accounts", map[string]any{"id": uuid.New(), "provider": "aws", "account_kind": "role",
		"display_name": "agent-" + n, "source_key": "aws\x1fiam_role\x1f" + w.roleARN, "lifecycle": "active",
		"continuity": "recognition_only", "rollup_state": "unknown"})
	add("iga_identity_accounts", w.iIdentity)
	s.row("iga_object_support", map[string]any{"id": uuid.New(), "identity_account_id": w.iIdentity, "connector_id": c,
		"partition_key": "p-" + n, "state": "current", "last_confirmed_run_id": w.run})
	w.iWorkload = s.row("iga_workload", map[string]any{"id": uuid.New(), "provider": "aws", "runtime_kind": "lambda",
		"display_name": "fn-" + n, "source_key": "aws\x1flambda\x1farn:aws:lambda:us-east-1:" + account + ":function:fn-" + n, "lifecycle": "active",
		"continuity": "recognition_only", "classification": "unclassified", "execution_role_state": "none", "stage": "unknown"})
	add("iga_workload", w.iWorkload)
	s.row("iga_object_support", map[string]any{"id": uuid.New(), "workload_id": w.iWorkload, "connector_id": c,
		"partition_key": "p-" + n, "state": "current"})
	rel := s.row("iga_relationship", map[string]any{"id": uuid.New(), "connector_id": c, "relationship_type": "executes_as",
		"source_workload_id": w.iWorkload, "target_identity_account_id": w.iIdentity, "partition_key": "p-" + n, "basis": "observed",
		"state": "current", "source_key": "rel-" + n})
	s.row("iga_relationship_evidence", map[string]any{"relationship_id": rel, "observation_id": obs, "relation": "supports"})
	rev := pdNextRev(t, db, ws)
	add("iga_publication", pdKeyed(s.row("iga_publication", map[string]any{"rev": rev, "scan_run_id": w.run, "published_at": time.Now().UTC(),
		"manifest": fmt.Sprintf(`{"scope|%s|node": %q}`, c, w.run)})))
	add("iga_lifecycle_event", s.row("iga_lifecycle_event", map[string]any{"id": uuid.New(), "rev": rev, "scan_run_id": w.run,
		"event": "first_seen", "identity_account_id": w.iIdentity, "occurred_at": time.Now().UTC()}))
	day := time.Now().UTC().AddDate(0, 0, -int(rev))
	add("iga_snapshot", s.row("iga_snapshot", map[string]any{"id": uuid.New(), "snapshot_date": day,
		"kind": "inventory", "stable_id": "iga_workload:" + w.iWorkload.String(), "hash": hex, "chain_hash": hex, "body": "{}"}))
	add("iga_snapshot", s.row("iga_snapshot", map[string]any{"id": uuid.New(), "snapshot_date": day,
		"kind": "inventory", "stable_id": "cloud_identity:" + w.identity.String(), "hash": hex, "chain_hash": hex,
		"body": fmt.Sprintf(`{"connector_id": %q, "native_id": %q}`, c, w.roleARN)}))

	// Governance.
	pol := s.row("iga_gov_policy", map[string]any{"id": uuid.New(), "name": "pol-" + n, "family": "governance", "provider": "aws", "lifecycle": "active"})
	w.control = s.row("iga_gov_control", map[string]any{"id": uuid.New(), "connector_id": c, "account_id": account, "role_arn": w.roleARN,
		"role_id": "AROA" + n, "identity_account_id": w.iIdentity, "policy_id": pol, "state": "planned"})
	add("iga_gov_control", w.control)
	add("iga_gov_notification", s.row("iga_gov_notification", map[string]any{"id": uuid.New(), "subject_kind": "deployment", "subject_id": w.control,
		"channel": "email", "state": "pending", "recipient": "r"}))
	if err := db.Raw(`INSERT INTO iga_gov_event (workspace_id, event, actor_kind, actor_id, payload)
	                  VALUES (?, 'integration.test', 'system', 'test', ?::jsonb) RETURNING id`, ws,
		fmt.Sprintf(`{"connector_id": %q, "role_arn": %q}`, c, w.roleARN)).Scan(&w.govEvent).Error; err != nil {
		t.Fatalf("seed iga_gov_event: %v", err)
	}
	w.operationKey = "op-" + n
	s.row("iga_operation", map[string]any{"actor": user.String(), "idempotency_key": w.operationKey, "method": "POST",
		"route": "/x", "path": "/authsec/discovery/aws/connectors/" + c.String() + "/scan", "request_hash": "sha256:x",
		"state": "completed", "attempts": 1, "response_body": []byte(`{"account_id": "` + account + `"}`)})

	// W7 agent with an alias to the workload; discovered agent with its IGA
	// agent and instance.
	w.agent = s.row("agent", map[string]any{"id": uuid.New(), "display_name": "agent-" + n, "kind": "ai_agent", "state": "active"})
	add("agent", w.agent)
	add("agent_alias", s.row("agent_alias", map[string]any{"id": uuid.New(), "agent_id": w.agent, "source_table": "iga_workload",
		"source_id": w.iWorkload.String(), "linked_by": "system"}))
	w.dagent = s.row("discovered_agents", map[string]any{"id": uuid.New(), "source": "aws", "fingerprint": "fp-" + n,
		"display_name": "da-" + n, "metadata": fmt.Sprintf(`{"connector_id": %q}`, c)})
	add("discovered_agents", w.dagent)
	w.iagent = s.row("iga_agents", map[string]any{"id": uuid.New(), "display_name": "ia-" + n, "rollup_state": "unknown", "lifecycle": "active"})
	add("iga_agents", w.iagent)
	s.row("discovered_agent_iga_links", map[string]any{"id": uuid.New(), "discovered_agent_id": w.dagent, "iga_agent_id": w.iagent,
		"join_key": "k-" + n, "strength": "strong", "state": "accepted", "decided_at": time.Now().UTC()})
	s.row("iga_agent_instances", map[string]any{"id": uuid.New(), "agent_id": w.iagent, "connector_id": c, "cloud_identity_id": w.identity,
		"native_workload_id": "nw-" + n, "stage": "unknown"})
	return w
}

// pdKeyed marks a row without a uuid id (counted by the table's own key).
func pdKeyed(uuid.UUID) uuid.UUID { return uuid.Nil }

func pdNextCase(t *testing.T, db *gorm.DB, ws uuid.UUID) int {
	var n int
	if err := db.Raw(`SELECT COALESCE(max(number), 0) + 1 FROM agent_case WHERE workspace_id = ?`, ws).Scan(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

func pdNextRev(t *testing.T, db *gorm.DB, ws uuid.UUID) int64 {
	var n int64
	if err := db.Raw(`SELECT COALESCE(max(rev), 0) + 1 FROM iga_publication WHERE workspace_id = ?`, ws).Scan(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

/* ------------------------------- the catalog ------------------------------ */

// pdConnectorTables is every table with a connector_id column.
func pdConnectorTables(t *testing.T, db *gorm.DB) []string {
	var out []string
	if err := db.Raw(`SELECT table_name FROM information_schema.columns
	                   WHERE table_schema = 'public' AND column_name = 'connector_id'
	                     AND table_name IN (SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE')
	                   ORDER BY 1`).Scan(&out).Error; err != nil {
		t.Fatal(err)
	}
	return out
}

// pdChainTables is every table with a key chain to cloud_connector.
func pdChainTables(t *testing.T, db *gorm.DB) []string {
	var out []string
	if err := db.Raw(`WITH RECURSIVE fk AS (
	        SELECT c.conrelid::regclass::text AS child, c.confrelid::regclass::text AS parent FROM pg_constraint c WHERE c.contype = 'f'),
	      chain AS (SELECT child, 1 AS depth FROM fk WHERE parent = 'cloud_connector'
	                UNION SELECT fk.child, chain.depth + 1 FROM fk JOIN chain ON fk.parent = chain.child WHERE chain.depth < 8)
	      SELECT DISTINCT child FROM chain ORDER BY 1`).Scan(&out).Error; err != nil {
		t.Fatal(err)
	}
	return out
}

// pdWorkspaceTables is every table with a workspace_id column.
func pdWorkspaceTables(t *testing.T, db *gorm.DB) []string {
	var out []string
	if err := db.Raw(`SELECT c.table_name FROM information_schema.columns c
	                    JOIN information_schema.tables x ON x.table_schema = c.table_schema AND x.table_name = c.table_name AND x.table_type = 'BASE TABLE'
	                   WHERE c.table_schema = 'public' AND c.column_name = 'workspace_id' ORDER BY 1`).Scan(&out).Error; err != nil {
		t.Fatal(err)
	}
	return out
}

func pdCount(t *testing.T, db *gorm.DB, table, col string, v any) int64 {
	t.Helper()
	var n int64
	if err := db.Raw(fmt.Sprintf(`SELECT count(*) FROM %s WHERE %s = ?`, table, col), v).Scan(&n).Error; err != nil {
		t.Fatalf("count %s.%s: %v", table, col, err)
	}
	return n
}

// pdCounts counts rows per table where col = v.
func pdCounts(t *testing.T, db *gorm.DB, tables []string, col string, v any) map[string]int64 {
	out := map[string]int64{}
	for _, tb := range tables {
		out[tb] = pdCount(t, db, tb, col, v)
	}
	return out
}

/* -------------------------------- the vault ------------------------------- */

type pdVault struct {
	mu        sync.Mutex
	destroyed []string
	// fail names paths whose destroy fails.
	fail map[string]bool
}

func (v *pdVault) WriteSecret(string, map[string]interface{}) error { return nil }
func (v *pdVault) ReadSecret(string) (map[string]interface{}, error) {
	return map[string]interface{}{}, nil
}
func (v *pdVault) DeleteSecret(p string) error { return v.DestroySecret(p) }
func (v *pdVault) DestroySecret(p string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.fail[p] {
		return fmt.Errorf("vault unavailable for %s", p)
	}
	v.destroyed = append(v.destroyed, p)
	return nil
}

// TestIntegrationPurgeVaultFailureStaysOwed: a purge whose Vault delete fails
// answers 502 and purges nothing, and the secret still in the vault is owed
// to the removal worker's retry (integration_secret_deletion); a purge that
// then succeeds destroys it again (idempotent) and leaves no owed row of the
// account. The removal's own owed deletions (archived without a vault) are
// destroyed by the purge too.
func TestIntegrationPurgeVaultFailureStaysOwed(t *testing.T) {
	db := igaDB(t)
	ws := newWorkspace(t, db, "purge-vault")
	u := pdUser(t, db, ws)
	acct := pdAccount()
	conn := uuid.New()
	disc := "kv/data/secret/workspaces/" + ws.String() + "/cloud-discovery/aws/" + acct
	if err := db.Exec(`INSERT INTO cloud_connector (id, workspace_id, provider, scope_kind, scope_id, status, auth_ref, revoked_at)
		VALUES (?, ?, 'aws', 'account', ?, 'revoked', ?, now())`, conn, ws, acct, disc).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Exec(`DELETE FROM integration_secret_deletion WHERE workspace_id = ?`, ws)
		db.Exec(`DELETE FROM cloud_connector WHERE workspace_id = ?`, ws)
	})
	// Removed with no vault: every ExternalId stays owed.
	if _, err := services.ArchiveAWSIntegration(context.Background(), db, ws, conn, &u, nil); err != nil {
		t.Fatalf("archive: %v", err)
	}
	owed := func(path string) int64 {
		var n int64
		q := `SELECT count(*) FROM integration_secret_deletion WHERE workspace_id = ? AND done_at IS NULL`
		args := []any{ws}
		if path != "" {
			q += ` AND secret_path = ?`
			args = append(args, path)
		}
		if err := db.Raw(q, args...).Scan(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}
	if owed(disc) != 1 {
		t.Fatalf("the removal without a vault owes the discovery ExternalId: %d", owed(disc))
	}
	prevAudit := config.AuditLogger
	config.AuditLogger = monitoring.NewAuditLogger(db)
	t.Cleanup(func() { config.AuditLogger = prevAudit })

	rem := services.RemediationExternalIDPath(ws, acct)
	v := &pdVault{fail: map[string]bool{rem: true}}
	eng := pdAPI(db, ws, u, v)
	path := "/authsec/discovery/aws/connectors/" + conn.String() + "/purge"
	if code, body := pdPost(t, eng, path, map[string]any{"confirm": acct}); code != http.StatusBadGateway {
		t.Fatalf("purge with a failing vault = %d %v, want 502", code, body)
	}
	if pdCount(t, db, "cloud_connector", "id", conn) != 1 {
		t.Fatal("a refused purge deleted the connector")
	}
	if owed(rem) != 1 {
		t.Errorf("the secret the purge could not delete is not owed: %d", owed(rem))
	}

	v.fail = nil
	if code, body := pdPost(t, eng, path, map[string]any{"confirm": acct}); code != http.StatusOK {
		t.Fatalf("purge = %d %v", code, body)
	}
	for _, p := range []string{disc, rem, services.EnforcementExternalIDPath(ws, acct)} {
		found := false
		for _, d := range v.destroyed {
			found = found || d == p
		}
		if !found {
			t.Errorf("vault secret %s was not destroyed (destroyed %v)", p, v.destroyed)
		}
	}
	if n := owed(""); n != 0 {
		t.Errorf("%d secret deletions still owed after the purge", n)
	}
	var left int64
	db.Raw(`SELECT count(*) FROM integration_secret_deletion WHERE workspace_id = ? AND position(? in secret_path) > 0`, ws, acct).Scan(&left)
	if left != 0 {
		t.Errorf("%d secret-deletion rows still name the purged account", left)
	}
}

/* --------------------------------- the test ------------------------------- */

func TestIntegrationPurgeDeletesEveryLastBit(t *testing.T) {
	db := igaDB(t)
	ws1, ws2 := newWorkspace(t, db, "purge-home"), newWorkspace(t, db, "purge-other")
	u1, u2 := pdUser(t, db, ws1), pdUser(t, db, ws2)
	t.Cleanup(func() {
		db.Exec(`SET session_replication_role = replica`)
		for _, ws := range []uuid.UUID{ws1, ws2} {
			for _, tb := range pdWorkspaceTables(t, db) {
				db.Exec(fmt.Sprintf(`DELETE FROM %s WHERE workspace_id = ?`, tb), ws)
			}
		}
		db.Exec(`SET session_replication_role = DEFAULT`)
	})
	acctA, acctB := pdAccount(), pdAccount()
	A := seedIntegration(t, db, ws1, u1, acctA, true)
	B := seedIntegration(t, db, ws1, u1, acctB, false)
	C := seedIntegration(t, db, ws2, u2, acctA, false) // same account as A, another workspace

	// A case with an alert of A and an alert of B; the workspace's flow-log
	// groups name both.
	s := &pdSeed{t: t, db: db, ws: ws1, user: u1}
	mixed := s.row("agent_case", map[string]any{"id": uuid.New(), "number": pdNextCase(t, db, ws1), "title": "mixed", "severity": "high", "state": "open", "opened_by": "system"})
	mixedAlert := func(w *pdWorld) uuid.UUID {
		return s.row("agent_alert", map[string]any{"id": uuid.New(), "connector_id": w.conn, "identity_id": w.identity, "detection": "D2",
			"severity": "high", "subject_label": "identity", "title": "m", "principal_arn": w.roleARN, "dedupe_key": "m-" + uuid.NewString(),
			"first_seen": time.Now().UTC().Add(-time.Hour), "last_seen": time.Now().UTC(), "state": "open"})
	}
	s.row("agent_case_alert", map[string]any{"added_by": "system", "case_id": mixed, "alert_id": mixedAlert(A)})
	s.row("agent_case_alert", map[string]any{"added_by": "system", "case_id": mixed, "alert_id": mixedAlert(B)})
	// Cases a person opened on a recorded call: one on A's, and one that holds an
	// alert of A and a call of B.
	pinned := func(title, event string) uuid.UUID {
		id := s.row("agent_case", map[string]any{"id": uuid.New(), "number": pdNextCase(t, db, ws1), "title": title, "severity": "medium", "state": "open", "opened_by": u1.String()})
		s.row("agent_case_evidence", map[string]any{"id": uuid.New(), "case_id": id, "source": "aws_stream", "event_id": event, "pinned_by": u1.String()})
		return id
	}
	eventOf := func(w *pdWorld) (out string) {
		db.Raw(`SELECT event_id FROM agent_evidence_event WHERE workspace_id = ? AND connector_id = ?`, ws1, w.conn).Scan(&out)
		return out
	}
	callOfA, callOfB := pinned("a call of A", eventOf(A)), pinned("a call of B", eventOf(B))
	s.row("agent_case_alert", map[string]any{"added_by": "system", "case_id": callOfB, "alert_id": mixedAlert(A)})
	mixedNote := s.row("agent_case_note", map[string]any{"id": uuid.New(), "case_id": mixed, "author_user_id": u1, "body": "mixed note"})
	s.row("agent_join_setting", map[string]any{"egress_hosts": "[]", "flow_log_groups": fmt.Sprintf(
		`[{"connector_id": %q, "region": "us-east-1", "log_group": "a"}, {"connector_id": %q, "region": "us-east-1", "log_group": "b"}]`, A.conn, B.conn)})

	conTables, chainTables, wsTables := pdConnectorTables(t, db), pdChainTables(t, db), pdWorkspaceTables(t, db)

	// Every connector table is in the registry.
	var unruled []string
	for _, tb := range append(append([]string{}, conTables...), chainTables...) {
		if _, ok := services.IntegrationPurgeRules[tb]; !ok {
			unruled = append(unruled, tb)
		}
	}
	if len(unruled) > 0 {
		sort.Strings(unruled)
		t.Fatalf("tables with a connector_id or a key chain to cloud_connector and no purge rule: %v", unruled)
	}

	// Seeding reached A in every table the test seeds (a weak seed would
	// make the zero-row check below vacuous).
	beforeA := pdCounts(t, db, conTables, "connector_id", A.conn)
	var emptyA []string
	for _, tb := range conTables {
		if beforeA[tb] == 0 {
			emptyA = append(emptyA, tb)
		}
	}
	t.Logf("connector tables with no row of A seeded (covered by the registry and the catalog only): %v", emptyA)
	beforeB := pdCounts(t, db, conTables, "connector_id", B.conn)
	beforeWS2 := pdCounts(t, db, wsTables, "workspace_id", ws2)

	// The removal's archive (the connector is already revoked), then the
	// purge through the production handler.
	if _, err := services.ArchiveAWSIntegration(context.Background(), db, ws1, A.conn, &u1, nil); err != nil {
		t.Fatalf("archive: %v", err)
	}
	vault := &pdVault{}
	prevAudit := config.AuditLogger
	config.AuditLogger = monitoring.NewAuditLogger(db)
	t.Cleanup(func() { config.AuditLogger = prevAudit })
	eng := pdAPI(db, ws1, u1, vault)

	// The wrong account is refused and deletes nothing.
	if code, body := pdPost(t, eng, "/authsec/discovery/aws/connectors/"+A.conn.String()+"/purge", map[string]any{"confirm": acctB}); code != http.StatusBadRequest {
		t.Fatalf("purge with the wrong account = %d %v, want 400", code, body)
	}
	// B is not removed: refused.
	if code, _ := pdPost(t, eng, "/authsec/discovery/aws/connectors/"+B.conn.String()+"/purge", map[string]any{"confirm": acctB}); code != http.StatusConflict {
		t.Fatalf("purge of a live integration = %d, want 409", code)
	}
	code, body := pdPost(t, eng, "/authsec/discovery/aws/connectors/"+A.conn.String()+"/purge", map[string]any{"confirm": acctA})
	if code != http.StatusOK {
		t.Fatalf("purge = %d %v", code, body)
	}
	data, _ := body["data"].(map[string]any)
	if kept, _ := data["kept"].(map[string]any); len(kept) != 0 {
		t.Errorf("kept = %v, want empty", kept)
	}
	t.Logf("deleted: %v", data["deleted"])
	t.Logf("redacted: %v", data["redacted"])

	// 1. No row of A in any connector table.
	for _, tb := range conTables {
		if n := pdCount(t, db, tb, "connector_id", A.conn); n != 0 {
			t.Errorf("%s: %d rows of A remain", tb, n)
		}
	}
	// 2. Every row seeded for A without a connector_id is gone.
	for tb, ids := range A.other {
		for _, id := range ids {
			if id == uuid.Nil {
				continue
			}
			if n := pdCount(t, db, tb, "id", id); n != 0 {
				t.Errorf("%s %s of A remains", tb, id)
			}
		}
	}
	for _, q := range []struct{ what, sql string }{
		{"A's publication still names its run", `SELECT count(*) FROM iga_publication WHERE scan_run_id = ?`},
		{"A's run still in a manifest", `SELECT count(*) FROM iga_publication WHERE manifest::text LIKE '%' || ?::text || '%'`},
		{"A's detection state", `SELECT count(*) FROM agent_detect_state WHERE scope_id = ?`},
		{"A's snapshots", `SELECT count(*) FROM iga_snapshot WHERE stable_id = 'cloud_identity:' || ?::text`},
	} {
		v := any(A.run)
		if strings.Contains(q.what, "detection") || strings.Contains(q.what, "snapshots") {
			v = A.identity
		}
		var n int64
		if err := db.Raw(q.sql, v).Scan(&n).Error; err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Errorf("%s: %d", q.what, n)
		}
	}
	if n := pdCount(t, db, "iga_operation", "idempotency_key", A.operationKey); n != 0 {
		t.Errorf("A's operation record remains")
	}
	var payload string
	db.Raw(`SELECT payload::text FROM iga_gov_event WHERE id = ?`, A.govEvent).Scan(&payload)
	if strings.Contains(payload, acctA) || !strings.Contains(payload, `"purged": true`) {
		t.Errorf("A's governance entry is not redacted: %s", payload)
	}
	var flow string
	db.Raw(`SELECT flow_log_groups::text FROM agent_join_setting WHERE workspace_id = ?`, ws1).Scan(&flow)
	if strings.Contains(flow, A.conn.String()) || !strings.Contains(flow, B.conn.String()) {
		t.Errorf("flow-log groups = %s, want B's only", flow)
	}
	var anyAcct int64
	db.Raw(`SELECT count(*) FROM iga_identity_accounts WHERE workspace_id = ? AND source_key LIKE '%' || ? || '%'`, ws1, acctA).Scan(&anyAcct)
	if anyAcct != 0 {
		t.Errorf("%d graph identities of account A remain", anyAcct)
	}

	// 3. B and the other workspace are untouched.
	afterB := pdCounts(t, db, conTables, "connector_id", B.conn)
	for _, tb := range conTables {
		if afterB[tb] != beforeB[tb] {
			t.Errorf("%s: B had %d rows, now %d", tb, beforeB[tb], afterB[tb])
		}
	}
	afterWS2 := pdCounts(t, db, wsTables, "workspace_id", ws2)
	for _, tb := range wsTables {
		if afterWS2[tb] != beforeWS2[tb] {
			t.Errorf("%s: the other workspace had %d rows, now %d", tb, beforeWS2[tb], afterWS2[tb])
		}
	}
	for tb, ids := range B.other {
		for _, id := range ids {
			if id != uuid.Nil && pdCount(t, db, tb, "id", id) != 1 {
				t.Errorf("%s %s of B is gone", tb, id)
			}
		}
	}
	if pdCount(t, db, "agent_case", "id", mixed) != 1 || pdCount(t, db, "agent_case_note", "id", mixedNote) != 1 {
		t.Errorf("the mixed case or its note is gone")
	}
	if n := pdCount(t, db, "agent_case", "id", callOfA); n != 0 {
		t.Errorf("the case opened on A's call is still there")
	}
	if pdCount(t, db, "agent_case", "id", callOfB) != 1 || pdCount(t, db, "agent_case_evidence", "case_id", callOfB) != 1 {
		t.Errorf("the case opened on B's call, or the call, is gone")
	}
	if n := pdCount(t, db, "agent_case_alert", "case_id", mixed); n != 1 {
		t.Errorf("the mixed case holds %d alerts, want B's one", n)
	}
	var bPayload string
	db.Raw(`SELECT payload::text FROM iga_gov_event WHERE id = ?`, B.govEvent).Scan(&bPayload)
	if !strings.Contains(bPayload, acctB) {
		t.Errorf("B's governance entry was redacted: %s", bPayload)
	}
	if pdCount(t, db, "cloud_connector", "id", C.conn) != 1 {
		t.Errorf("the other workspace's connector of the same account is gone")
	}

	// 4. The audit row; 5. the vault.
	var audits []string
	deadline := time.Now().Add(10 * time.Second)
	for len(audits) == 0 && time.Now().Before(deadline) {
		db.Raw(`SELECT CAST(to_jsonb(a) AS text) FROM audit_events a WHERE a.workspace_id = ? AND a.resource_id = ? AND a.action = 'purge'`,
			ws1.String(), A.conn.String()).Scan(&audits)
		if len(audits) == 0 {
			time.Sleep(200 * time.Millisecond)
		}
	}
	if len(audits) != 1 || !strings.Contains(audits[0], acctA) || !strings.Contains(audits[0], "cloud_identity") {
		t.Errorf("audit rows of the purge = %v, want one with the account id and counts", audits)
	}
	wantPaths := []string{services.EnforcementExternalIDPath(ws1, acctA), services.RemediationExternalIDPath(ws1, acctA)}
	for _, p := range wantPaths {
		found := false
		for _, d := range vault.destroyed {
			found = found || d == p
		}
		if !found {
			t.Errorf("vault secret %s was not destroyed (destroyed %v)", p, vault.destroyed)
		}
	}

	// 6. A second purge: 404 (the connector is gone).
	if code, _ := pdPost(t, eng, "/authsec/discovery/aws/connectors/"+A.conn.String()+"/purge", map[string]any{"confirm": acctA}); code != http.StatusNotFound {
		t.Errorf("second purge = %d, want 404", code)
	}

	// 7. Re-onboarding the account creates a new connector with no old data.
	repo := repositories.NewCloudConnectorRepository(db)
	fresh, created, err := repo.Upsert(&models.CloudConnector{WorkspaceID: ws1, Provider: models.CloudProviderAWS, ScopeKind: "account",
		ScopeID: acctA, Status: models.CloudConnectorActive, AuthRef: "kv/data/secret/workspaces/" + ws1.String() + "/cloud-discovery/aws/" + acctA})
	if err != nil {
		t.Fatalf("re-onboard: %v", err)
	}
	if !created || fresh.ID == A.conn {
		t.Errorf("re-onboarding reused the purged connector (created=%v id=%s)", created, fresh.ID)
	}
	for _, tb := range conTables {
		if n := pdCount(t, db, tb, "connector_id", fresh.ID); n != 0 && tb != "cloud_scan_schedule" {
			t.Errorf("%s: the new connector starts with %d old rows", tb, n)
		}
	}
}

func pdAccount() string {
	return fmt.Sprintf("%012d", (uint64(uuid.New().ID())<<8|uint64(uuid.New().ID()&0xff))%1_000_000_000_000)
}

func pdAPI(db *gorm.DB, ws, user uuid.UUID, vc *pdVault) *gin.Engine {
	gin.SetMode(gin.TestMode)
	ctl := platform.NewCloudAWSController(db).WithOnboardingService(services.NewAWSOnboardingService(db, vc))
	eng := gin.New()
	g := eng.Group("/authsec/discovery")
	g.Use(func(c *gin.Context) {
		c.Set("user_id", user.String())
		tenancy.Set(c, tenancy.Context{WorkspaceID: ws, PrincipalKind: "user"})
		c.Next()
	})
	g.POST("/aws/connectors/:id/purge", ctl.PurgeConnector)
	return eng
}

func pdPost(t *testing.T, eng *gin.Engine, path string, body any) (int, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	eng.ServeHTTP(w, req)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}
