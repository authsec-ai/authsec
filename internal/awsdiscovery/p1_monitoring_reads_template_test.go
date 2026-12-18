package awsdiscovery

import (
	"regexp"
	"sort"
	"strings"
	"testing"
)

// AWS unified onboarding P1 (track B): the discovery template 2026-12-17
// grants exactly the monitoring readiness reads, all Allow, under one Sid.
func TestP1DiscoveryTemplateGrantsMonitoringReads(t *testing.T) {
	if TemplateVersion < MonitoringReadsTemplateVersion || MonitoringReadsTemplateVersion != "2026-12-17" {
		t.Fatalf("versions: template %s, monitoring reads %s", TemplateVersion, MonitoringReadsTemplateVersion)
	}
	if n := strings.Count(CloudFormationTemplate, "'"+TemplateVersion+"'"); n != 3 {
		t.Fatalf("TemplateVersion %s in metadata, output and registration: %d, want 3", TemplateVersion, n)
	}
	i := strings.Index(CloudFormationTemplate, "- Sid: MonitoringReadiness")
	if i < 0 {
		t.Fatal("no MonitoringReadiness statement")
	}
	block := CloudFormationTemplate[i:]
	if j := strings.Index(block, "Resource: '*'"); j > 0 {
		block = block[:j]
	}
	if !strings.Contains(block, "Effect: Allow") {
		t.Fatal("MonitoringReadiness is not an Allow")
	}
	var got []string
	for _, m := range regexp.MustCompile(`(?m)^\s+- ([a-z0-9-]+:[A-Za-z]+)\s*$`).FindAllStringSubmatch(block, -1) {
		got = append(got, m[1])
	}
	want := append([]string(nil), MonitoringReadinessActions()...)
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("MonitoringReadiness grants %v, want %v", got, want)
	}
	for _, a := range want {
		verb := a[strings.IndexByte(a, ':')+1:]
		if !(strings.HasPrefix(verb, "Get") || strings.HasPrefix(verb, "List") || strings.HasPrefix(verb, "Describe")) {
			t.Fatalf("%s is not a read", a)
		}
	}
	found := false
	for _, p := range AdditionalPermissions() {
		if p.Surface == "monitoring-readiness" {
			found = true
		}
	}
	if !found {
		t.Fatal("the permission list does not show the monitoring readiness reads")
	}
}
