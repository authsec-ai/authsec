package igaread

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/models"
)

// A cluster's node-process DaemonSet (k8s_node) is a Kubernetes connection of
// its own: scoped to its cluster, reporting like a machine, only removable.
func TestConnK8sNode(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	recent := now.Add(-30 * time.Second)
	s := &models.DiscoverySource{ID: uuid.New(), Kind: models.DiscoverySourceK8sNode,
		DisplayName: "prod-1 (node processes)", ClusterName: "prod-1", Enabled: true,
		LastHeartbeatAt: &recent, CreatedAt: now.Add(-time.Hour)}

	c := connK8sNode(s, 2, now)
	if c.Provider != ConnProviderK8s || c.ScopeKind != connScopeCluster || c.ScopeID != "prod-1" ||
		c.NativeID != "prod-1" || c.Name != "prod-1 (node processes)" {
		t.Fatalf("identity: %+v", c)
	}
	if c.Connection.State != connConnected || c.Scan.State != connScanFinished || !c.Discovery.Ready {
		t.Fatalf("reporting: %+v %+v %+v", c.Connection, c.Scan, c.Discovery)
	}
	if c.Scan.ReportsEverySeconds != nil {
		t.Fatalf("cadence must not claim the machine's minute: %+v", c.Scan)
	}
	if c.ScopeSummary != "2 agents" || c.Graph.State != connGraphNA {
		t.Fatalf("summary, graph: %q %+v", c.ScopeSummary, c.Graph)
	}
	if c.Capabilities != connCapabilities[ConnProviderK8s] {
		t.Fatalf("capabilities: %+v", c.Capabilities)
	}
}
