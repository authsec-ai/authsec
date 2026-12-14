package services

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// TestIntegrationPurgeRegistryCoversConnectorTables fails when a migration
// adds a table with a connector_id column, or a key to cloud_connector, that
// IntegrationPurgeRules does not name: the purge must be told what to do with
// it (AS-231). The live-catalog version, with key chains, is the integration
// test TestIntegrationPurgeDeletesEveryLastBit.
func TestIntegrationPurgeRegistryCoversConnectorTables(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "migrations", "master", "*.sql"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no migrations found: %v", err)
	}
	createRe := regexp.MustCompile(`(?is)CREATE TABLE (?:IF NOT EXISTS )?(?:public\.)?(\w+)\s*\((.*?)\n\);`)
	colRe := regexp.MustCompile(`(?im)^\s*connector_id\s+uuid|REFERENCES\s+(?:public\.)?cloud_connector\b`)
	addColRe := regexp.MustCompile(`(?is)ALTER TABLE (?:ONLY )?(?:IF EXISTS )?(?:public\.)?(\w+)\s+ADD COLUMN (?:IF NOT EXISTS )?connector_id\b`)
	addFKRe := regexp.MustCompile(`(?is)ALTER TABLE (?:ONLY )?(?:IF EXISTS )?(?:public\.)?(\w+)\s+ADD CONSTRAINT \w+\s+FOREIGN KEY [^;]*?REFERENCES\s+(?:public\.)?cloud_connector\b`)
	found := map[string]string{}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		sql := strings.ReplaceAll(string(raw), "\r\n", "\n")
		for _, m := range createRe.FindAllStringSubmatch(sql, -1) {
			if colRe.MatchString(m[2]) {
				found[strings.ToLower(m[1])] = filepath.Base(f)
			}
		}
		for _, re := range []*regexp.Regexp{addColRe, addFKRe} {
			for _, m := range re.FindAllStringSubmatch(sql, -1) {
				found[strings.ToLower(m[1])] = filepath.Base(f)
			}
		}
	}
	if len(found) < 40 {
		t.Fatalf("found only %d connector tables; the migration parser is broken", len(found))
	}
	var missing []string
	for table, file := range found {
		if _, ok := IntegrationPurgeRules[table]; !ok {
			missing = append(missing, table+" ("+file+")")
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("tables holding a connector_id or a key to cloud_connector with no purge rule in IntegrationPurgeRules:\n  %s",
			strings.Join(missing, "\n  "))
	}
}

// TestIntegrationPurgeRulesAreImplemented checks every rule's form, and that
// every "delete" table is the target of a statement of the purge.
func TestIntegrationPurgeRulesAreImplemented(t *testing.T) {
	var src strings.Builder
	for _, f := range []string{"integration_purge.go", "agent_identity_purge.go",
		filepath.Join("..", "internal", "igagraph", "purge_connector.go")} {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src.Write(raw)
	}
	code := src.String()
	for table, rule := range IntegrationPurgeRules {
		kind, _, _ := strings.Cut(rule, ":")
		kind = strings.Fields(kind)[0]
		switch kind {
		case "delete":
			if !regexp.MustCompile(`DELETE FROM ` + table + `\b`).MatchString(code) {
				t.Errorf("%s: rule %q, but no purge statement deletes from it", table, rule)
			}
		case "redact":
			if !regexp.MustCompile(`UPDATE ` + table + `\b`).MatchString(code) {
				t.Errorf("%s: rule %q, but no purge statement updates it", table, rule)
			}
		case "cascade", "other":
		default:
			t.Errorf("%s: rule %q has no known kind (delete, cascade, redact, other)", table, rule)
		}
	}
}
