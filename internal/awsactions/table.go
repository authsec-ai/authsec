package awsactions

import (
	_ "embed"
	"sort"
	"strings"
	"sync"
)

// The vendored service reference (servicereference.tsv, written by
// gen/main.go; DECISION C3-4). Read once, on first use.

//go:embed servicereference.tsv
var serviceReferenceTSV string

// refFlags are one action's access-level annotations in the AWS service
// reference.
type refFlags struct {
	write, list, permissions, tagging bool
}

type refAction struct {
	name  string // as AWS spells it (case matters only for display)
	flags refFlags
}

type refTable struct {
	// byService: lower-case service -> its actions, sorted by lower-case name.
	byService map[string][]refAction
	// index: "service:action" lower-case -> flags.
	index map[string]refFlags
	// source is the header line naming where and when the table was read.
	source string
}

var (
	tableOnce sync.Once
	table     *refTable
)

func reference() *refTable {
	tableOnce.Do(func() { table = parseReference(serviceReferenceTSV) })
	return table
}

func parseReference(text string) *refTable {
	t := &refTable{byService: map[string][]refAction{}, index: map[string]refFlags{}}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			if strings.HasPrefix(line, "# Source:") {
				t.source = strings.TrimSpace(strings.TrimPrefix(line, "# Source:"))
			}
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) != 3 {
			continue // the table test refuses a malformed line
		}
		svc := strings.ToLower(parts[0])
		f := refFlags{
			write:       strings.Contains(parts[2], "W"),
			list:        strings.Contains(parts[2], "L"),
			permissions: strings.Contains(parts[2], "P"),
			tagging:     strings.Contains(parts[2], "T"),
		}
		t.byService[svc] = append(t.byService[svc], refAction{name: parts[1], flags: f})
		t.index[svc+":"+strings.ToLower(parts[1])] = f
	}
	for svc := range t.byService {
		acts := t.byService[svc]
		sort.Slice(acts, func(i, j int) bool { return strings.ToLower(acts[i].name) < strings.ToLower(acts[j].name) })
	}
	return t
}

// ReferenceSource names the service reference the vendored table was read
// from, and when (the generator's header).
func ReferenceSource() string { return reference().source }

// Vendored reports whether the service's actions are in the vendored table.
func Vendored(service string) bool {
	_, ok := reference().byService[strings.ToLower(service)]
	return ok
}
