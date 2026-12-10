package integration

// The k8s_node discovery source (migration 380): the iga-agent's node-process
// DaemonSet reports agent PROCESSES under its own connector, beside the
// cluster's webhook connector. The two never overwrite, retire or speak for
// each other, and neither crosses workspaces.

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/authsec-ai/authsec/models"
	"github.com/authsec-ai/authsec/services"
	"github.com/google/uuid"
)

func nodeReg(ws uuid.UUID, kind, instance, cluster string) map[string]any {
	return map[string]any{"workspace_id": ws.String(), "kind": kind, "instance_id": instance,
		"cluster_name": cluster, "display_name": cluster + " " + kind}
}

func nodeSighting(ws uuid.UUID, src uuid.UUID, source, fp, ns, name string) map[string]any {
	return map[string]any{"workspace_id": ws.String(), "source": source, "fingerprint": fp,
		"display_name": name, "discovery_source_id": src.String(),
		"metadata": map[string]any{
			"cluster":    map[string]any{"name": "kn-cluster"},
			"kubernetes": map[string]any{"namespace": ns, "workload_kind": "Deployment", "workload_name": "planner"},
			"detection":  map[string]any{"signals": []any{map[string]any{"kind": "process", "detail": name}}, "confidence": "high"},
		}}
}

func TestK8sNodeSource(t *testing.T) {
	l := newIngestLab(t)
	ws := l.wsA

	reg := func(kind, instance string) uuid.UUID {
		t.Helper()
		code, body := l.post("/agent-registration", "", nodeReg(ws, kind, instance, "kn-cluster"))
		if code != http.StatusCreated {
			t.Fatalf("register %s: %d %v", kind, code, body)
		}
		id, _ := uuid.Parse(body["discovery_source_id"].(string))
		return id
	}
	hook := reg(models.DiscoverySourceK8sWebhook, "k8s:kn-cluster")
	node := reg(models.DiscoverySourceK8sNode, "k8s-node:kn-cluster")
	if hook == node {
		t.Fatal("the node-process DaemonSet took the webhook's connector")
	}

	// The same fingerprint from both channels: two rows, neither overwriting
	// the other's metadata.
	fp := "kn-fp-" + uuid.NewString()[:8]
	if code, b := l.post("/sightings", "", nodeSighting(ws, hook, "k8s_webhook", fp, "apps", "deployed")); !is2xx(code) {
		t.Fatalf("webhook sighting: %d %v", code, b)
	}
	if code, b := l.post("/sightings", "", nodeSighting(ws, node, "k8s_node", fp, "apps", "running")); !is2xx(code) {
		t.Fatalf("node sighting: %d %v", code, b)
	}
	var rows []models.DiscoveredAgent
	if err := l.db.Where("workspace_id = ? AND fingerprint = ?", ws, fp).Order("source").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Source != "k8s_node" || rows[1].Source != "k8s_webhook" ||
		rows[0].DiscoverySourceID == nil || *rows[0].DiscoverySourceID != node {
		t.Fatalf("rows: %+v", rows)
	}

	// Never under the other channel's connector.
	if code, _ := l.post("/sightings", "", nodeSighting(ws, hook, "k8s_node", "kn-x1", "apps", "x")); code != http.StatusBadRequest {
		t.Errorf("node sighting under the webhook connector: %d, want 400", code)
	}
	if code, _ := l.post("/sightings", "", nodeSighting(ws, node, "k8s_webhook", "kn-x2", "apps", "x")); code != http.StatusBadRequest {
		t.Errorf("webhook sighting under the node connector: %d, want 400", code)
	}

	// A node sends no manifests: a node cannot vouch for absence.
	man := func(source string, src uuid.UUID) map[string]any {
		later := time.Now().Add(time.Minute).UTC()
		return map[string]any{"workspace_id": ws.String(), "source": source, "discovery_source_id": src.String(),
			"cluster": "kn-cluster", "complete": true, "namespaces": []string{"apps"}, "fingerprints": []string{},
			"sweep_started_at": later, "observed_at": later}
	}
	if code, _ := l.post("/resync-manifest", "", man("k8s_node", node)); code != http.StatusBadRequest {
		t.Errorf("k8s_node manifest: %d, want 400", code)
	}
	// The webhook's complete manifest retires its own absent row, never the
	// node's sighting of the same namespace.
	if code, b := l.post("/resync-manifest", "", man("k8s_webhook", hook)); !is2xx(code) {
		t.Fatalf("webhook manifest: %d %v", code, b)
	}
	var status = map[string]string{}
	rows = nil
	l.db.Where("workspace_id = ? AND fingerprint = ?", ws, fp).Find(&rows)
	for _, r := range rows {
		status[r.Source] = r.RuntimeStatus
	}
	if status["k8s_webhook"] != models.RuntimeStatusGone || status["k8s_node"] == models.RuntimeStatusGone {
		t.Fatalf("after the webhook manifest: %v", status)
	}

	// The node connector does not act.
	act := services.NewActuationManager(l.db)
	if err := act.RequestActuation(ws, node); !errors.Is(err, services.ErrNodeSourceNoActuation) {
		t.Errorf("request actuation on the node connector: %v", err)
	}
	if _, err := act.EnableActuation(ws, node); !errors.Is(err, services.ErrNodeSourceNoActuation) {
		t.Errorf("enable actuation on the node connector: %v", err)
	}
	var nodeAgent models.DiscoveredAgent
	l.db.Where("workspace_id = ? AND fingerprint = ? AND source = 'k8s_node'", ws, fp).First(&nodeAgent)
	if queued, reason := services.EnforceQuarantine(l.db, ws, &nodeAgent, false, "test"); queued || reason == "" {
		t.Errorf("quarantine through the node connector: queued=%v %q", queued, reason)
	}

	// Cross-workspace: B cannot report under A's node connector, and its own
	// node connector never sees A's rows.
	code, _ := l.post("/sightings", "", nodeSighting(l.wsB, node, "k8s_node", "kn-b1", "apps", "b"))
	if is2xx(code) {
		t.Errorf("workspace B reported under A's node connector: %d", code)
	}
	var n int64
	l.db.Model(&models.DiscoveredAgent{}).Where("fingerprint = ?", "kn-b1").Count(&n)
	if n != 0 {
		t.Errorf("a row was stored for B's report under A's connector")
	}
	codeB, bodyB := l.post("/agent-registration", "", nodeReg(l.wsB, models.DiscoverySourceK8sNode, "k8s-node:kn-cluster", "kn-cluster"))
	if codeB != http.StatusCreated || bodyB["discovery_source_id"] == node.String() {
		t.Errorf("B's node connector: %d %v", codeB, bodyB)
	}
}
