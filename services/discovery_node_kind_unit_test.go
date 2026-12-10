package services

import (
	"testing"

	"github.com/authsec-ai/authsec/models"
)

func TestCheckNodeSourceKind(t *testing.T) {
	node, hook, vm := models.DiscoverySourceK8sNode, models.DiscoverySourceK8sWebhook, models.DiscoverySourceVMSensor
	for _, tc := range []struct {
		connector, sighting string
		ok                  bool
	}{
		{node, node, true},
		{hook, hook, true},
		{hook, node, false}, // a node report under the webhook's connector
		{node, hook, false}, // a webhook report under the node connector
		{vm, node, false},
		{node, vm, false},
		// Other kinds keep today's rule (the connector is in the workspace).
		{hook, models.DiscoverySourceRepoScan, true},
		{vm, hook, true},
	} {
		if err := checkNodeSourceKind(tc.connector, tc.sighting); (err == nil) != tc.ok {
			t.Errorf("connector %s, sighting %s: err = %v", tc.connector, tc.sighting, err)
		}
	}
	if !containsString(models.ValidDiscoverySourceKinds(), node) {
		t.Fatal("k8s_node is not a valid source kind")
	}
}
