package services

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestAuditControlsNameOnlyTheEvidenceFound(t *testing.T) {
	known := map[string]bool{auditSecReviews: true, auditSecApprovals: true, auditSecAuditLog: true}
	for _, k := range PopulationKinds {
		if auditSectionOfKind[k] == "" {
			t.Errorf("record kind %s has no section", k)
		}
		known[auditSectionOfKind[k]] = true
	}
	for _, c := range auditControls {
		for _, s := range c.Sections {
			if !known[s] {
				t.Errorf("%s points at unknown section %q", c.Ref, s)
			}
		}
	}
	get := func(sections map[string]string, ref string) string {
		for _, c := range controlsWith(sections) {
			if c.Ref == ref {
				return c.Evidence
			}
		}
		t.Fatalf("no control %s", ref)
		return ""
	}
	for want, in := range map[string][2]string{
		AuditEvidencePresent:      {AuditEvidencePresent, AuditEvidencePresent},
		AuditEvidencePartial:      {AuditEvidencePresent, AuditEvidenceNotAvailable},
		AuditEvidenceNoRecords:    {AuditEvidenceNoRecords, AuditEvidenceNotAvailable},
		AuditEvidenceNotAvailable: {AuditEvidenceNotAvailable, AuditEvidenceNotAvailable},
	} {
		if got := get(map[string]string{auditSecAlerts: in[0], auditSecCases: in[1]}, "CC7.3"); got != want {
			t.Errorf("%v: %s, want %s", in, got, want)
		}
	}
	if got := get(nil, "A.8.15"); got != AuditEvidenceNotAvailable {
		t.Errorf("no sections: %s", got)
	}
}

func TestAuditReportPage(t *testing.T) {
	at := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	r := &AuditReport{
		WorkspaceID: uuid.New(), WorkspaceName: `<script>alert(1)</script>`, Window: MetricWindow{From: at.AddDate(0, -1, 0), To: at},
		GeneratedAt: at, PostureAsOf: at, Limits: auditReportLimits, Controls: controlsWith(nil),
		Records:       []PopulationKindStatus{{Kind: PopulationAlert, Status: MetricUnavailable}, {Kind: PopulationCase, Status: MetricAvailable, Count: 42}},
		AccessReviews: AuditAccessReviews{Status: AuditEvidenceNotAvailable},
		Approvals:     []AuditApprovals{{Label: "Session revocations", Status: AuditEvidencePresent, BreakGlass: 2, Unreviewed: 2, NoReviewRecord: true}},
		AuditLog:      &AuditVerifyReport{OK: true, RowsChecked: 5, Truncated: true},
		History:       &ChainVerification{OK: false, Problems: []string{"2026-12-02: chain_hash does not match"}},
		Response:      []MetricResult{{Label: "Time to contain", Unit: "seconds", Status: MetricAvailable, Median: fptr(90), P90: fptr(7200)}},
		Posture:       []MetricResult{{Label: "Agents governed", Unit: "ratio", Status: MetricAvailable, Value: fptr(0.3333)}},
	}
	b, err := r.HTML()
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	if strings.Contains(page, "<script") {
		t.Error("the workspace name is not escaped")
	}
	for _, want := range []string{"&lt;script&gt;", "42", "Not available", "the rest was not checked", "1 problem(s) found",
		"median 90 s, 90th percentile 2 h", "33.33%", "not an audit opinion",
		"AuthSec records no review of these", "dated when it was applied"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(page, "Intact") {
		t.Error("a partly checked log and a broken history must not read as intact")
	}
}
