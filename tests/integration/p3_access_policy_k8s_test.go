package integration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/igagov"
	"github.com/authsec-ai/authsec/internal/k8sgraph"
	"github.com/authsec-ai/authsec/internal/k8sread"
	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
	"github.com/authsec-ai/authsec/services"
)

// Kubernetes access policies (146, block only): a block on a Role takes the
// ServiceAccount out of every binding of it through the in-cluster agent
// (here: the instruction rows are answered as the agent would), records the
// binding's uid, removes it again when a later sweep shows it back, and puts
// it back at the end.

const kapCluster = "kap-cluster"

type kapLab struct {
	*apLab
	src           uuid.UUID
	role, booker  uuid.UUID
	idle, foreign uuid.UUID
}

// newKapLab's booker holds secret-reader through booker-secrets, and, with
// idle, through a RoleBinding of each name in more.
func newKapLab(t *testing.T, more ...string) *kapLab {
	t.Helper()
	l := newAPLab(t)
	if err := services.VerifyK8sAccessSchema(l.db); err != nil {
		t.Skip(err.Error())
	}
	k := &kapLab{apLab: l, src: uuid.New()}
	p3exec(t, l.db, `INSERT INTO discovery_sources (id, workspace_id, kind, display_name, cluster_name, actuation_token_hash, enforcement_bindings)
		VALUES (?, ?, ?, ?, ?, 'hash', true)`, k.src, l.ws, models.DiscoverySourceK8sWebhook, "agent-kap", kapCluster)
	t.Cleanup(func() {
		for _, table := range []string{"iga_gov_k8s_access", "provisioning_instructions", "iga_k8s_sweep"} {
			l.db.Exec(`DELETE FROM `+table+` WHERE workspace_id = ?`, l.ws)
		}
	})
	sa := func(name string) models.K8sSubject {
		return models.K8sSubject{Kind: models.K8sSubjectServiceAccount, Name: name, Namespace: "agents"}
	}
	at := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	snap := models.K8sRBACSnapshot{WorkspaceID: l.ws.String(), DiscoverySourceID: k.src.String(), Source: models.DiscoverySourceK8sWebhook,
		Cluster: kapCluster, ScanKind: "rbac", SweepStartedAt: at.Add(-30 * time.Second).Format(time.RFC3339), ObservedAt: at.Format(time.RFC3339),
		Complete: true, ClusterScoped: true, Namespaces: []string{"agents"},
		ServiceAccounts: []models.K8sServiceAccount{{Name: "booker", Namespace: "agents"}, {Name: "idle", Namespace: "agents"}},
		Roles: []models.K8sRole{{Kind: models.K8sKindRole, Name: "secret-reader", Namespace: "agents",
			Rules: []models.K8sPolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}}}}},
		Bindings: []models.K8sBinding{
			{Kind: models.K8sKindRoleBinding, Name: "booker-secrets", Namespace: "agents", UID: "uid-1",
				RoleRef: models.K8sRoleRef{Kind: models.K8sKindRole, Name: "secret-reader"}, Subjects: []models.K8sSubject{sa("booker")}},
		}}
	for _, name := range more {
		b := snap.Bindings[0]
		b.Name, b.UID, b.Subjects = name, "uid-"+name, []models.K8sSubject{sa("booker"), sa("idle")}
		snap.Bindings = append(snap.Bindings, b)
	}
	if _, err := services.NewK8sRBACManager(l.db, p3GraphOn(t, l.db)()).Ingest(l.ws, snap); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	id := func(table, key string) uuid.UUID {
		var ids []uuid.UUID
		l.db.Table(table).Where("workspace_id = ? AND source_key = ?", l.ws, key).Pluck("id", &ids)
		if len(ids) != 1 {
			t.Fatalf("%s %q: %v", table, key, ids)
		}
		return ids[0]
	}
	k.role = id("iga_policy", k8sgraph.RoleKey(kapCluster, models.K8sRole{Name: "secret-reader", Namespace: "agents"}))
	k.booker = id("iga_identity_accounts", k8sgraph.ServiceAccountKey(kapCluster, "agents", "booker"))
	k.idle = id("iga_identity_accounts", k8sgraph.ServiceAccountKey(kapCluster, "agents", "idle"))
	return k
}

// workloadOf is a workload that runs as identity, by a link in this state.
func (l *apLab) workloadOf(name string, identity uuid.UUID, state string) uuid.UUID {
	l.t.Helper()
	id := uuid.New()
	p3exec(l.t, l.db, `INSERT INTO iga_workload (id, workspace_id, runtime_kind, display_name, region, source_key) VALUES (?, ?, 'deployment', ?, '', ?)`,
		id, l.ws, name, "test\x1f"+id.String())
	p3exec(l.t, l.db, `INSERT INTO iga_relationship (workspace_id, relationship_type, source_workload_id, target_identity_account_id, basis, state, source_key)
		VALUES (?, 'executes_as', ?, ?, 'observed', ?, ?)`, l.ws, id, identity, state, "rel:"+id.String())
	return id
}

// wantAffected: the preview was asked who runs as the identity, and says this
// one workload (uuid.Nil: none known). AS-502.
func (l *apLab) wantAffected(pv *services.AccessPreview, identity, workload uuid.UUID) {
	l.t.Helper()
	if len(pv.AlsoAffected) != 1 || pv.AlsoAffected[0].IdentityAccountID != identity || !pv.AlsoAffected[0].WorkloadsChecked {
		l.t.Fatalf("also affected: %+v", pv.AlsoAffected)
	}
	got := pv.AlsoAffected[0].Workloads
	if got == nil || (workload == uuid.Nil) != (len(got) == 0) || (len(got) > 0 && (len(got) != 1 || got[0].ID != workload)) {
		l.t.Fatalf("workloads affected: %+v, want %s", got, workload)
	}
}

func (k *kapLab) intent(effect string, sas []uuid.UUID, access ...string) igagov.AccessIntent {
	end := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Second)
	in := igagov.AccessIntent{Effect: effect, Resource: igagov.AccessResource{ResourceID: k.role.String()}, Access: access, EndsAt: &end}
	for _, s := range sas {
		in.Roles = append(in.Roles, igagov.AccessRole{IdentityAccountID: s.String()})
	}
	return in
}

// step runs the k8s_access job of one row once.
func (k *kapLab) step(row uuid.UUID) {
	t := k.t
	t.Helper()
	p3exec(t, k.db, `UPDATE iga_gov_job SET status = 'complete', completed_at = now(), lease_owner = '', lease_expires_at = NULL
		WHERE workspace_id = ? AND kind = 'k8s_access' AND status IN ('queued','running')`, k.ws)
	if _, err := repositories.NewIGAGovJobRepository(k.db).EnqueueTx(k.db, &models.IGAGovJob{WorkspaceID: k.ws,
		Kind: repositories.GovJobK8sAccess, SubjectID: &row, DedupeKey: "k8s_access:" + row.String(), RunAfter: time.Now().Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	j := p3ClaimOwn(t, k.db, k.ws, "worker-k8s", 2*time.Minute, time.Now(), repositories.GovJobK8sAccess)
	if j == nil {
		t.Fatalf("no k8s_access job for %s", row)
	}
	err := services.NewGovAccess(k.db).K8sAccessHandler(context.Background(), services.NewPolicyJobRun(k.db, *j, "worker-k8s"))
	p3exec(t, k.db, `UPDATE iga_gov_job SET status = 'complete', completed_at = now() WHERE id = ?`, j.ID)
	if err != nil && !isRetryLater(err) {
		t.Fatalf("k8s_access %s: %v", row, err)
	}
}

func (k *kapLab) rowOf(policy uuid.UUID) models.IGAGovK8sAccess {
	k.t.Helper()
	var rows []models.IGAGovK8sAccess
	k.db.Where("workspace_id = ? AND policy_id = ?", k.ws, policy).Order("created_at").Find(&rows)
	if len(rows) != 1 {
		k.t.Fatalf("rows of %s: %d", policy, len(rows))
	}
	return rows[0]
}

// rowOn is the policy's newest row on a binding.
func (k *kapLab) rowOn(policy uuid.UUID, binding string) models.IGAGovK8sAccess {
	k.t.Helper()
	var row models.IGAGovK8sAccess
	if err := k.db.Where("workspace_id = ? AND policy_id = ? AND binding_name = ?", k.ws, policy, binding).Order("created_at DESC").First(&row).Error; err != nil {
		k.t.Fatalf("row on %s: %v", binding, err)
	}
	return row
}

// deployment is a row as the API answers it.
func (k *kapLab) deployment(policy uuid.UUID, binding string) (string, services.AccessDeploymentView) {
	k.t.Helper()
	v, err := k.svc.Get(context.Background(), k.ws, policy)
	if err != nil {
		k.t.Fatal(err)
	}
	for _, d := range v.Deployments { // newest first
		if strings.HasSuffix(d.TargetRef, "/"+binding) {
			return v.Status, d
		}
	}
	k.t.Fatalf("no deployment on %s: %+v", binding, v.Deployments)
	return "", services.AccessDeploymentView{}
}

// agentRefuses answers the row's open instruction as an agent that failed.
func (k *kapLab) agentRefuses(row models.IGAGovK8sAccess, why string) {
	k.t.Helper()
	p3exec(k.t, k.db, `UPDATE provisioning_instructions SET status = 'failed', applied_at = now(), error = ? WHERE workspace_id = ? AND id = ?`, why, k.ws, *row.InstructionID)
}

func (l *apLab) countEvents(policy uuid.UUID, event string) int {
	l.t.Helper()
	evs, err := l.svc.Events(context.Background(), l.ws, policy)
	if err != nil {
		l.t.Fatal(err)
	}
	n := 0
	for _, e := range evs {
		if e.Event == event {
			n++
		}
	}
	return n
}

// agentApplies answers the row's open instruction as the agent does.
func (k *kapLab) agentApplies(row models.IGAGovK8sAccess, kind string, result string) map[string]any {
	k.t.Helper()
	var inst models.ProvisioningInstruction
	if err := k.db.Where("workspace_id = ? AND id = ?", k.ws, *row.InstructionID).Take(&inst).Error; err != nil {
		k.t.Fatal(err)
	}
	if inst.Kind != kind || inst.Status != models.InstructionPending || inst.DiscoverySourceID != k.src {
		k.t.Fatalf("instruction %+v, want pending %s", inst, kind)
	}
	var payload map[string]any
	_ = json.Unmarshal(inst.Payload, &payload)
	p3exec(k.t, k.db, `UPDATE provisioning_instructions SET status = 'applied', applied_at = now(), result = ?::jsonb WHERE id = ?`, result, inst.ID)
	return payload
}

func TestAccessPolicyK8sLifecycle(t *testing.T) {
	k := newKapLab(t)
	ctx := context.Background()
	// The ServiceAccount's access names the role by its graph id: what the
	// console's picker sends as the policy's resource.
	grants, _, err := k8sread.New(k.db, k.ws).AccessFor(k.booker)
	if err != nil || len(grants) == 0 || grants[0].RoleID != k.role.String() {
		t.Fatalf("access of booker: %+v %v", grants, err)
	}
	in := k.intent("block", []uuid.UUID{k.booker}, "all")
	api := k.workloadOf("booker-api", k.booker, "stale")
	pv, err := k.svc.Preview(ctx, k.ws, in)
	if err == nil {
		k.wantAffected(pv, k.booker, api)
	}
	if err != nil || len(pv.Blockers) != 0 || !strings.Contains(pv.Sentence, "Block all access on Kubernetes Role agents/secret-reader (cluster "+kapCluster+")") ||
		!hasWarning(pv, "k8s_whole_binding") || len(pv.Documents) != 1 || !strings.Contains(string(pv.Documents[0].Document), `"booker-secrets"`) {
		t.Fatalf("preview: %+v %v", pv, err)
	}
	v, err := k.svc.Create(ctx, k.ws, k.user, services.AccessPolicyRequest{AccessIntent: in, Name: "Pause booker", Reason: "incident 12"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	row := k.rowOf(v.ID)
	if row.BindingKind != "RoleBinding" || row.BindingNamespace != "agents" || row.BindingName != "booker-secrets" || row.ConnectorID != k.src {
		t.Fatalf("row: %+v", row)
	}

	// Remove: one instruction to the agent; applied, the row is active.
	k.step(row.ID)
	row = k.rowOf(v.ID)
	payload := k.agentApplies(row, models.InstructionRemoveBindingSubject, `{"binding_uid":"uid-1","removed":true}`)
	if payload["name"] != "booker-secrets" || payload["namespace"] != "agents" || payload["role_name"] != "secret-reader" {
		t.Fatalf("payload: %v", payload)
	}
	k.step(row.ID)
	if row = k.rowOf(v.ID); row.State != models.R2StateActive || !strings.Contains(string(row.Removed), "uid-1") {
		t.Fatalf("after removal: %+v", row)
	}
	if got, _ := k.svc.Get(ctx, k.ws, v.ID); got.Status != services.AccessStatusActive || got.Resource.Provider != models.ProviderK8s ||
		got.Resource.Name != "agents/secret-reader" || got.Resource.AccountID != kapCluster || len(got.Deployments) != 1 ||
		got.Deployments[0].TargetRef != "k8s:"+kapCluster+"/rolebinding/agents/booker-secrets" {
		t.Fatalf("view: %+v", got)
	}
	if list, _, err := k.svc.List(ctx, k.ws, services.AccessListQuery{Provider: "k8s"}); err != nil || len(list) != 1 {
		t.Fatalf("list k8s: %v %v", list, err)
	}
	// Enforcement cannot be turned off while the agent still has a binding to put back.
	am := services.NewActuationManager(k.db)
	var inUse *services.ActuationInUseError
	if err := am.DisableActuation(k.ws, k.src); !errors.As(err, &inUse) || inUse.AccessPolicy != 1 {
		t.Fatalf("disable with an active block = %v, want ActuationInUseError{1 access policy}", err)
	}

	// A sweep well after the removal shows the subject back: removed again.
	p3exec(t, k.db, `UPDATE iga_gov_k8s_access SET last_readback_at = now() - interval '19 days' WHERE id = ?`, row.ID)
	p3exec(t, k.db, `UPDATE iga_policy_assignment SET state = 'current', last_confirmed_at = now() + interval '1 hour'
		WHERE workspace_id = ? AND policy_id = ?`, k.ws, k.role)
	k.step(row.ID)
	row = k.rowOf(v.ID)
	if row.Drift != "subject_readded" {
		t.Fatalf("drift: %+v", row)
	}
	// The agent hasn't picked that up for a while: it waits, nothing failed.
	p3exec(t, k.db, `UPDATE provisioning_instructions SET created_at = now() - interval '1 hour' WHERE id = ?`, *row.InstructionID)
	k.step(row.ID)
	if status, d := k.deployment(v.ID, "booker-secrets"); status != services.AccessStatusDrift || d.Error != "" ||
		!strings.Contains(d.StateReason, "waiting for the agent in cluster "+kapCluster) {
		t.Fatalf("waiting to remove it again: %s %+v", status, d)
	}
	// The binding was re-created meanwhile: the re-removal names the new uid,
	// which is what the end restores into.
	k.agentApplies(row, models.InstructionRemoveBindingSubject, `{"binding_uid":"uid-2","removed":true}`)
	p3exec(t, k.db, `UPDATE iga_policy_assignment SET state = 'ended', valid_to = now(), ended_reason = 'deleted' WHERE workspace_id = ? AND policy_id = ?`, k.ws, k.role)
	k.step(row.ID)
	if row = k.rowOf(v.ID); row.Drift != "" || row.State != models.R2StateActive || !strings.Contains(string(row.Removed), "uid-2") {
		t.Fatalf("after re-removal: %+v", row)
	}
	if row.LastReadbackAt == nil || !row.LastReadbackAt.Equal(*row.VerifiedAt) {
		t.Fatalf("re-removal confirmed at %v, last read back %v", row.VerifiedAt, row.LastReadbackAt)
	}

	// End: the subject is put back into the same binding.
	if _, err := k.svc.End(ctx, k.ws, k.user, v.ID, services.AccessReasonRequest{Reason: "done"}); err != nil {
		t.Fatal(err)
	}
	k.step(row.ID)
	row = k.rowOf(v.ID)
	payload = k.agentApplies(row, models.InstructionRestoreBindingSubject, `{"outcome":"restored"}`)
	if payload["binding_uid"] != "uid-2" {
		t.Fatalf("restore payload: %v", payload)
	}
	k.step(row.ID)
	if row = k.rowOf(v.ID); row.State != models.R2StateExpired || row.StateReason != "" {
		t.Fatalf("after restore: %+v", row)
	}
	if got, _ := k.svc.Get(ctx, k.ws, v.ID); got.Status != services.AccessStatusEnded {
		t.Fatalf("ended: %s", got.Status)
	}
	// A person ended it: its history says removed, not that its window ended.
	if r, e := k.countEvents(v.ID, services.GovEventAccessRemoved), k.countEvents(v.ID, services.GovEventAccessExpired); r != 1 || e != 0 {
		t.Fatalf("history after End: %d removed, %d expired", r, e)
	}
	// Restored and ended: now it can be turned off.
	if err := am.DisableActuation(k.ws, k.src); err != nil {
		t.Fatalf("disable after the block ended: %v", err)
	}
}

// A ServiceAccount with two bindings has a row for each: one that failed is
// never hidden behind the other, and stops counting once a Resume no longer
// covers its binding. A restore the agent refused says the ServiceAccount is
// still blocked, until a later deployment takes it out of the same binding
// again. A window that passed is the only end called expired, and what went
// wrong while a row was in force is never why its removal waits.
func TestAccessPolicyK8sSaysWhatHappened(t *testing.T) {
	k := newKapLab(t, "booker-more")
	ctx := context.Background()
	v, err := k.svc.Create(ctx, k.ws, k.user, services.AccessPolicyRequest{AccessIntent: k.intent("block", []uuid.UUID{k.booker}, "all"),
		Name: "two bindings", Reason: "t"})
	if err != nil {
		t.Fatal(err)
	}
	const good, bad = "booker-secrets", "booker-more"
	k.step(k.rowOn(v.ID, bad).ID)
	k.step(k.rowOn(v.ID, good).ID)

	// The agent hasn't picked the change up for a while: why it waits, not a problem.
	p3exec(t, k.db, `UPDATE provisioning_instructions SET created_at = now() - interval '1 hour' WHERE workspace_id = ?`, k.ws)
	k.step(k.rowOn(v.ID, good).ID)
	if status, d := k.deployment(v.ID, good); status != services.AccessStatusApplying || d.Error != "" ||
		!strings.Contains(d.StateReason, "waiting for the agent in cluster "+kapCluster) {
		t.Fatalf("waiting for the agent: %s %+v", status, d)
	}

	k.agentRefuses(k.rowOn(v.ID, bad), "forbidden")
	k.step(k.rowOn(v.ID, bad).ID)
	k.agentApplies(k.rowOn(v.ID, good), models.InstructionRemoveBindingSubject, `{"binding_uid":"uid-1","removed":true}`)
	k.step(k.rowOn(v.ID, good).ID)
	if status, d := k.deployment(v.ID, bad); status != services.AccessStatusFailed || d.State != models.R2StateFailed ||
		!strings.Contains(d.Error, "forbidden") || d.Left != "" {
		t.Fatalf("one binding of two failed: %s %+v", status, d)
	}
	if _, d := k.deployment(v.ID, good); d.State != models.R2StateActive || d.Error != "" || d.StateReason != "" {
		t.Fatalf("the other binding: %+v", d)
	}

	// Pause: the agent can't put the ServiceAccount back.
	stale := func() {
		t.Helper()
		p3exec(t, k.db, `UPDATE iga_gov_k8s_access SET state_reason = 'the cluster agent could not remove the subject again: forbidden' WHERE id = ?`,
			k.rowOn(v.ID, good).ID)
	}
	stale()
	if _, err := k.svc.Pause(ctx, k.ws, k.user, v.ID, services.AccessReasonRequest{Reason: "p"}); err != nil {
		t.Fatal(err)
	}
	if _, d := k.deployment(v.ID, good); d.State != models.R2StateExpiring || d.StateReason != "" {
		t.Fatalf("paused: %+v", d)
	}
	k.step(k.rowOn(v.ID, good).ID)
	k.agentRefuses(k.rowOn(v.ID, good), "conflict")
	k.step(k.rowOn(v.ID, good).ID)
	if status, d := k.deployment(v.ID, good); status != services.AccessStatusPaused || d.State != models.R2StateFailed ||
		d.EndReason != "restore_failed" || d.Left != "still_blocked" || !strings.Contains(d.Error, "could not put the subject back: conflict") {
		t.Fatalf("a refused restore: %s %+v", status, d)
	}
	// A row from before the end reason says it in its reason only.
	p3exec(t, k.db, `UPDATE iga_gov_k8s_access SET end_reason = 'failed' WHERE id = ?`, k.rowOn(v.ID, good).ID)
	if _, d := k.deployment(v.ID, good); d.Left != "still_blocked" {
		t.Fatalf("an older refused restore: %+v", d)
	}

	// The failed binding is deleted, and the policy resumed on the other one.
	p3exec(t, k.db, `UPDATE iga_policy_assignment SET state = 'ended', valid_to = now(), ended_reason = 'deleted'
		WHERE workspace_id = ? AND policy_id = ? AND source_key LIKE ?`, k.ws, k.role, "%"+bad+"%")
	p3exec(t, k.db, `UPDATE iga_gov_k8s_access SET created_at = created_at - interval '3 hours' WHERE workspace_id = ?`, k.ws)
	if _, err := k.svc.Resume(ctx, k.ws, k.user, v.ID, services.AccessReasonRequest{Reason: "r"}); err != nil {
		t.Fatal(err)
	}
	// refused is what the first deployment on the binding says it left.
	refused := func() string {
		t.Helper()
		got, err := k.svc.Get(ctx, k.ws, v.ID)
		if err != nil || len(got.Deployments) != 3 || !got.Deployments[1].CreatedAt.Equal(got.Deployments[2].CreatedAt) ||
			!got.Deployments[0].CreatedAt.After(got.Deployments[1].CreatedAt) {
			t.Fatalf("deployments: %+v %v", got, err)
		}
		for _, d := range got.Deployments[1:] {
			if strings.HasSuffix(d.TargetRef, "/"+good) {
				return d.Left
			}
		}
		return "no deployment"
	}
	k.step(k.rowOn(v.ID, good).ID)
	if left := refused(); left != "still_blocked" {
		t.Fatalf("resumed, not taken out yet: %q", left)
	}
	k.agentApplies(k.rowOn(v.ID, good), models.InstructionRemoveBindingSubject, `{"binding_uid":"uid-1","removed":true}`)
	k.step(k.rowOn(v.ID, good).ID)
	if status, d := k.deployment(v.ID, good); status != services.AccessStatusActive || d.State != models.R2StateActive {
		t.Fatalf("resumed on the binding that is left: %s %+v", status, d)
	}
	if left := refused(); left != "" {
		t.Fatalf("taken out again, so it had been put back: %q", left)
	}
	// One that found it already gone doesn't say it had been put back, until it
	// puts it back itself.
	p3exec(t, k.db, `UPDATE iga_gov_k8s_access SET removed = '{"binding_uid":"uid-1","removed":false}' WHERE id = ?`, k.rowOn(v.ID, good).ID)
	if left := refused(); left != "still_blocked" {
		t.Fatalf("already absent when resumed: %q", left)
	}

	// Its window passes: the one removal called expired.
	row := k.rowOn(v.ID, good)
	p3exec(t, k.db, `UPDATE iga_gov_k8s_access SET created_at = now() - interval '2 hours', expires_at = now() - interval '1 minute' WHERE id = ?`, row.ID)
	stale()
	k.step(row.ID)
	if _, d := k.deployment(v.ID, good); d.State != models.R2StateExpiring || d.StateReason != "" {
		t.Fatalf("its window passed: %+v", d)
	}
	k.step(row.ID)
	k.db.Where("id = ?", row.ID).Take(&row)
	k.agentApplies(row, models.InstructionRestoreBindingSubject, `{"outcome":"restored"}`)
	k.step(row.ID)
	if left := refused(); left != "" {
		t.Fatalf("put back at the end: %q", left)
	}
	if r, e := k.countEvents(v.ID, services.GovEventAccessRemoved), k.countEvents(v.ID, services.GovEventAccessExpired); r != 0 || e != 1 {
		t.Fatalf("history after its window: %d removed, %d expired", r, e)
	}
}

// An edit never gives the access back in between: the new version is in force
// when the old one ends, and puts the ServiceAccount back at its own end. One
// the edit drops is put back at once.
func TestAccessPolicyK8sEditKeepsItOut(t *testing.T) {
	const own, shared = "booker-secrets", "both"
	k := newKapLab(t, shared)
	ctx := context.Background()
	rowsOf := func(policy uuid.UUID, version int) []models.IGAGovK8sAccess {
		t.Helper()
		var rows []models.IGAGovK8sAccess
		if err := k.db.Where(`workspace_id = ? AND policy_id = ? AND version_id IN
			(SELECT id FROM iga_gov_access_policy_version WHERE policy_id = ? AND version_no = ?)`, k.ws, policy, policy, version).
			Find(&rows).Error; err != nil || len(rows) == 0 {
			t.Fatalf("rows of version %d: %d %v", version, len(rows), err)
		}
		return rows
	}
	again := func(row models.IGAGovK8sAccess) models.IGAGovK8sAccess {
		t.Helper()
		k.step(row.ID)
		if err := k.db.Where("id = ?", row.ID).Take(&row).Error; err != nil {
			t.Fatal(err)
		}
		return row
	}
	// apply puts a version in force, the agent answering result(row).
	apply := func(policy uuid.UUID, version int, result func(models.IGAGovK8sAccess) string) {
		t.Helper()
		for _, row := range rowsOf(policy, version) {
			row = again(row)
			k.agentApplies(row, models.InstructionRemoveBindingSubject, result(row))
			if row = again(row); row.State != models.R2StateActive {
				t.Fatalf("taken out: %+v", row)
			}
		}
	}

	v, err := k.svc.Create(ctx, k.ws, k.user, services.AccessPolicyRequest{
		AccessIntent: k.intent("block", []uuid.UUID{k.booker, k.idle}, "all"), Name: "edited", Reason: "t"})
	if err != nil {
		t.Fatal(err)
	}
	apply(v.ID, 1, func(row models.IGAGovK8sAccess) string {
		return `{"binding_uid":"uid-` + row.BindingName + `","removed":true}`
	})
	if _, err := k.svc.Edit(ctx, k.ws, k.user, v.ID, services.AccessPolicyRequest{AccessIntent: k.intent("block", []uuid.UUID{k.booker}, "all"),
		Name: "edited", Reason: "booker only", BaseVersionNo: 1}); err != nil {
		t.Fatal(err)
	}
	// The agent finds booker already out, and may name the binding or not.
	apply(v.ID, 2, func(row models.IGAGovK8sAccess) string {
		if row.BindingName == own {
			return `{"removed":false}`
		}
		return `{"binding_uid":"uid-both","removed":false}`
	})

	restored := func() (n int64) {
		k.db.Model(&models.ProvisioningInstruction{}).Where("workspace_id = ? AND kind = ?", k.ws, models.InstructionRestoreBindingSubject).Count(&n)
		return n
	}
	for _, row := range rowsOf(v.ID, 1) {
		if row = again(row); row.IdentityAccountID == k.idle {
			k.agentApplies(row, models.InstructionRestoreBindingSubject, `{"outcome":"restored"}`)
			row = again(row)
		}
		if row.State != models.R2StateExpired || row.EndReason != "superseded" {
			t.Fatalf("replaced by the edit: %+v", row)
		}
	}
	if n := restored(); n != 1 {
		t.Fatalf("the edit put %d back, want only the ServiceAccount it dropped", n)
	}

	// The end puts booker back into the bindings the first version took it from.
	if _, err := k.svc.End(ctx, k.ws, k.user, v.ID, services.AccessReasonRequest{Reason: "done"}); err != nil {
		t.Fatal(err)
	}
	for _, row := range rowsOf(v.ID, 2) {
		row = again(row)
		if p := k.agentApplies(row, models.InstructionRestoreBindingSubject, `{"outcome":"restored"}`); p["binding_uid"] != "uid-"+row.BindingName {
			t.Fatalf("restore payload: %v", p)
		}
		if row = again(row); row.State != models.R2StateExpired || row.StateReason != "" {
			t.Fatalf("put back at the end: %+v", row)
		}
	}
	if n := restored(); n != 3 {
		t.Fatalf("%d restores in all, want 3", n)
	}
}

func TestAccessPolicyK8sRefusals(t *testing.T) {
	k := newKapLab(t)
	ctx := context.Background()
	for _, c := range []struct {
		name string
		in   igagov.AccessIntent
		code string
	}{
		{"an allow", k.intent("allow", []uuid.UUID{k.booker}, "read"), services.GovCodeAccessInvalid},
		{"read only", k.intent("block", []uuid.UUID{k.booker}, "read"), services.GovCodeAccessInvalid},
		{"a ServiceAccount without a binding", k.intent("block", []uuid.UUID{k.idle}, "all"), services.GovCodeK8sNoBinding},
		{"an AWS role", k.intent("block", []uuid.UUID{k.apLab.role("NotAServiceAccount")}, "all"), services.GovCodeRoleIneligible},
	} {
		if got := previewCode(k.svc.Preview(ctx, k.ws, c.in)); got != c.code {
			t.Errorf("%s: preview %s, want %s", c.name, got, c.code)
		}
	}

	// An agent that may not change bindings is a blocker.
	p3exec(t, k.db, `UPDATE discovery_sources SET enforcement_bindings = false WHERE id = ?`, k.src)
	if got := previewCode(k.svc.Preview(ctx, k.ws, k.intent("block", []uuid.UUID{k.booker}, "all"))); got != services.GovCodeK8sAgentCannotAct {
		t.Fatalf("agent without bindings: %s", got)
	}
	p3exec(t, k.db, `UPDATE discovery_sources SET enforcement_bindings = true WHERE id = ?`, k.src)

	// An agent (0.6.1+) that reports which roles it may change refuses any
	// other role, and the refusal names it; the console reads the allowed roles
	// from the same report to write the command that adds it.
	p3exec(t, k.db, `UPDATE discovery_sources SET runtime = '{"binding_roles":["pod-reader"]}' WHERE id = ?`, k.src)
	v, err := k.svc.Preview(ctx, k.ws, k.intent("block", []uuid.UUID{k.booker}, "all"))
	if got := previewCode(v, err); got != services.GovCodeK8sAgentCannotAct {
		t.Fatalf("role not allowed: %s", got)
	}
	if msg := fmt.Sprint(v.Blockers); !strings.Contains(msg, "bindings of secret-reader yet") {
		t.Errorf("the refusal must name the role to allow: %s", msg)
	}
	if d := v.Blockers[0].Detail; d["role"] != "secret-reader" || fmt.Sprint(d["allowed_roles"]) != "[pod-reader]" || d["connector_id"] == nil {
		t.Errorf("the blocker must carry the role, the allowed roles and the connector: %v", d)
	}
	// No namespaces reported: every namespace. The role allowed: no blocker.
	p3exec(t, k.db, `UPDATE discovery_sources SET runtime = jsonb_build_object('binding_roles', jsonb_build_array('secret-reader')) WHERE id = ?`, k.src)
	if got := previewCode(k.svc.Preview(ctx, k.ws, k.intent("block", []uuid.UUID{k.booker}, "all"))); got != "" {
		t.Fatalf("role allowed in every namespace: %s", got)
	}
	// Every role (iga-agent 0.6.2+): no role to allow, ever; a namespace list,
	// when the chart sets one, still confines RoleBindings, as in the agent.
	p3exec(t, k.db, `UPDATE discovery_sources SET runtime = '{"binding_roles":["*"],"cluster_bindings":false}' WHERE id = ?`, k.src)
	if got := previewCode(k.svc.Preview(ctx, k.ws, k.intent("block", []uuid.UUID{k.booker}, "all"))); got != "" {
		t.Fatalf("every role allowed: %s", got)
	}
	p3exec(t, k.db, `UPDATE discovery_sources SET runtime = '{"binding_roles":["*"],"binding_namespaces":["elsewhere"],"cluster_bindings":false}' WHERE id = ?`, k.src)
	if got := previewCode(k.svc.Preview(ctx, k.ws, k.intent("block", []uuid.UUID{k.booker}, "all"))); got != services.GovCodeK8sAgentCannotAct {
		t.Fatalf("every role, confined to another namespace: %s", got)
	}
	p3exec(t, k.db, `UPDATE discovery_sources SET runtime = '{}' WHERE id = ?`, k.src)

	// A second block on the same subject and binding is refused.
	if _, err := k.svc.Create(ctx, k.ws, k.user, services.AccessPolicyRequest{AccessIntent: k.intent("block", []uuid.UUID{k.booker}, "all"),
		Name: "first", Reason: "t"}); err != nil {
		t.Fatal(err)
	}
	if got := previewCode(k.svc.Preview(ctx, k.ws, k.intent("block", []uuid.UUID{k.booker}, "all"))); got != services.GovCodeK8sPolicyConflict {
		t.Fatalf("second block: %s", got)
	}

	// Another workspace's role is 404.
	other := p3NewGov(t, k.db, "kap-other")
	foreign := uuid.New()
	p3exec(t, k.db, `INSERT INTO iga_policy (id, workspace_id, provider, policy_kind, display_name, source_key, continuity)
		VALUES (?, ?, 'k8s', 'k8s_role', 'theirs', ?, 'recognition_only')`, foreign, other.ws, k8sgraph.RoleKey(kapCluster, models.K8sRole{Name: "theirs", Namespace: "x"}))
	in := k.intent("block", []uuid.UUID{k.booker}, "all")
	in.Resource.ResourceID = foreign.String()
	if got := previewCode(k.svc.Preview(ctx, k.ws, in)); got != services.GovCodeResourceNotFound {
		t.Errorf("another workspace's role: %s", got)
	}
}
