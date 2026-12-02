package services

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The history metrics light up when the tables and columns they probe exist
// (iga_history_schema.go). A probe that names a column no migration creates
// is a metric that is "source missing" forever, and a unit test with a static
// probe hides it: posture.crown_jewel_reach probed iga_resources.crown_jewel
// (C3-1) while 179 put the classification on cloud_resource, and the static
// probe in TestHistoryPostureVariants faked the column. This test asks the
// real schema -- 001_bootstrap.sql, which bootstrap parity keeps equal to the
// migrated schema -- for every table and column the probes name.

// historyProbeKnownMissing are probes that name a column the schema does not
// have, each with the issue that tracks it. Never add one without an issue.
var historyProbeKnownMissing = map[string]string{
	// Responder groups attach to agents through responder_group_scope (W7),
	// not an agent column: posture.no_responder is always unavailable.
	"agent.responder_group_id": "AS-187",
	// agent_case has no assigned_at (186): the case-assignment variant of
	// soc.time_to_first_action never lights up.
	"agent_case.assigned_at": "AS-187",
}

// recordingProbe answers yes to everything and records what it was asked.
type recordingProbe struct{ asked map[string]bool }

func (r *recordingProbe) Has(table string, cols ...string) bool {
	r.asked[table] = true
	for _, c := range cols {
		r.asked[table+"."+c] = true
	}
	return true
}

// bootstrapColumns reads table -> columns from 001_bootstrap.sql: CREATE TABLE
// bodies and ALTER TABLE ... ADD COLUMN.
func bootstrapColumns(t *testing.T) map[string]map[string]bool {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "migrations", "master", "001_bootstrap.sql"))
	if err != nil {
		t.Fatalf("read bootstrap: %v", err)
	}
	out := map[string]map[string]bool{}
	add := func(table, col string) {
		table, col = strings.ToLower(table), strings.ToLower(col)
		if out[table] == nil {
			out[table] = map[string]bool{}
		}
		if col != "" {
			out[table][col] = true
		}
	}
	createRE := regexp.MustCompile(`(?i)^\s*CREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?"?([a-z0-9_]+)"?\s*\(`)
	colRE := regexp.MustCompile(`^\s*"?([a-z_][a-z0-9_]*)"?\s+[a-z]`)
	alterRE := regexp.MustCompile(`(?is)ALTER\s+TABLE\s+(?:ONLY\s+)?(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?:public\.)?"?([a-z0-9_]+)"?(.*?);`)
	addRE := regexp.MustCompile(`(?i)ADD\s+COLUMN\s+(?:IF\s+NOT\s+EXISTS\s+)?"?([a-z_][a-z0-9_]*)"?`)
	notColumn := map[string]bool{"constraint": true, "primary": true, "unique": true, "check": true,
		"foreign": true, "exclude": true, "like": true}
	text := string(raw)
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		m := createRE.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		table := m[1]
		add(table, "")
		depth := strings.Count(lines[i], "(") - strings.Count(lines[i], ")")
		for i++; i < len(lines) && depth > 0; i++ {
			l := lines[i]
			if c := strings.Index(l, "--"); c >= 0 {
				l = l[:c]
			}
			if depth == 1 {
				if cm := colRE.FindStringSubmatch(strings.ToLower(l)); cm != nil && !notColumn[cm[1]] {
					add(table, cm[1])
				}
			}
			depth += strings.Count(l, "(") - strings.Count(l, ")")
		}
		i--
	}
	for _, m := range alterRE.FindAllStringSubmatch(text, -1) {
		for _, a := range addRE.FindAllStringSubmatch(m[2], -1) {
			add(m[1], a[1])
		}
	}
	return out
}

func TestHistoryProbesNameRealColumns(t *testing.T) {
	schema := bootstrapColumns(t)
	// The parser itself: columns created in the table body and added later.
	for _, must := range []string{"cloud_resource.native_id", "cloud_resource.crown_jewel", "agent_alert.outcome", "iga_resources.source_key"} {
		tbl, col, _ := strings.Cut(must, ".")
		if !schema[tbl][col] {
			t.Fatalf("bootstrap parser missed %s", must)
		}
	}
	if schema["iga_resources"]["crown_jewel"] {
		t.Fatal("iga_resources.crown_jewel exists: C3-1's premise changed, re-read the metric")
	}

	rec := &recordingProbe{asked: map[string]bool{}}
	probePosture(rec)
	probeSOC(rec)
	var asked []string
	for k := range rec.asked {
		asked = append(asked, k)
	}
	sort.Strings(asked)
	for _, k := range asked {
		tbl, col, isCol := strings.Cut(k, ".")
		ok := schema[tbl] != nil && (!isCol || schema[tbl][col])
		if issue, known := historyProbeKnownMissing[k]; known {
			if ok {
				t.Errorf("%s exists now: drop it from historyProbeKnownMissing (%s)", k, issue)
			}
			continue
		}
		if !ok {
			t.Errorf("a history probe names %s, which no migration creates: the metric would be unavailable forever", k)
		}
	}
}
