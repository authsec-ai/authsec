package services

// The console shows only the current state (PURGE-REQUIREMENT §1-2,
// DECISIONS PV-1..PV-8 in .claude/specs/P2-DECISIONS.md D-89).
//
// A current-state read (Integrations, Agents, Identities, Resources, Access,
// Attack surface, Overview, Coverage, and the open items of the actions
// pages) never shows what a removed or purged integration collected. Removal
// keeps the rows (D-89: nothing is deleted until the purge), so every such
// read filters them out with the predicates below. History reads (a closed
// alert or case, an answered ask, a released stop) keep a removed account's
// items when the caller names a closed state; the purge deletes them.
//
// The predicates are SQL fragments for a statement already bound to the
// workspace (a tenancy transaction, or a workspace_id = ? filter on the
// table the alias names): they compare the row's own workspace_id, so they
// never widen a read beyond its workspace.

import (
	"fmt"

	"github.com/authsec-ai/authsec/internal/readscope"
)

// The connector predicates below are internal/readscope's, the one
// definition of the read categories (REVIEW-pr124 P1 #7): current inventory
// is a row of no integration or of a connected / access-lost one; a row of a
// removing, removed, purging or purged one -- or whose connector row is gone
// -- is not.

// notRemovedConnectorSQL is true unless col (a uuid column of the row
// aliased alias) names a cloud connector that is not current inventory. A
// NULL col (a row of no connector: a model provider finding, a gateway
// alert) is current.
func notRemovedConnectorSQL(alias, col string) string {
	return readscope.RowSQL(readscope.CurrentInventory, alias, col)
}

// notRemovedConnectorTextSQL is notRemovedConnectorSQL for a text
// expression (a jsonb field such as subject->>'connector_id'). An empty or
// absent value is current.
func notRemovedConnectorTextSQL(alias, expr string) string {
	return readscope.RowTextSQL(readscope.CurrentInventory, alias, expr)
}

// notRemovedConnectorAnySQL is true unless the uuid[] column col names only
// connectors that are not current (a row of several connectors stays while
// one is current).
func notRemovedConnectorAnySQL(alias, col string) string {
	return readscope.RowAnySQL(readscope.CurrentInventory, alias, col)
}

// notEndedAgentSQL is true unless col (a uuid column) names a W7 agent that
// has ended (retired, merged, transferred, not an agent). A NULL col is
// current, and so is an agent deleted at source: whether it is gone is the
// open question its ask puts.
func notEndedAgentSQL(alias, col string) string {
	// TENANT-EXEMPT: a predicate correlated on the outer row's own workspace_id; the caller binds that workspace.
	return fmt.Sprintf(`NOT EXISTS (SELECT 1 FROM agent ea WHERE ea.workspace_id = %[1]s.workspace_id
	   AND ea.id = %[1]s.%[2]s AND ea.state NOT IN ('active', 'deleted_at_source'))`, alias, col)
}

// caseCurrentSQL is true unless col (a uuid column) names a case whose every
// alert, and every call a person opened it on, is of a removed or purged
// integration: such a case is that integration's history (the removal closes
// it, D-89). A case with neither, or with any current one, is current.
func caseCurrentSQL(alias, col string) string {
	// TENANT-EXEMPT: a predicate correlated on the outer row's own workspace_id; the caller binds that workspace.
	return fmt.Sprintf(`NOT ((EXISTS (SELECT 1 FROM agent_case_alert cca WHERE cca.workspace_id = %[1]s.workspace_id AND cca.case_id = %[1]s.%[2]s)
	         OR EXISTS (SELECT 1 FROM `+agentCasePinSQL+` WHERE p.workspace_id = %[1]s.workspace_id AND p.case_id = %[1]s.%[2]s))
	   AND NOT EXISTS (SELECT 1 FROM `+agentCasePinSQL+` WHERE p.workspace_id = %[1]s.workspace_id AND p.case_id = %[1]s.%[2]s
	                    AND `+notRemovedConnectorSQL("e", "connector_id")+`)
	   AND NOT EXISTS (SELECT 1 FROM agent_case_alert cca JOIN agent_alert cal ON cal.workspace_id = cca.workspace_id AND cal.id = cca.alert_id
	                    WHERE cca.workspace_id = %[1]s.workspace_id AND cca.case_id = %[1]s.%[2]s
	                      AND `+notRemovedConnectorSQL("cal", "connector_id")+`))`, alias, col)
}

// notPurgedConnectorSQL is true unless col names a purged connector (or one
// whose row is gone): a history read (a resolved alert, a closed case) keeps
// a removed integration's items until the purge, never after it.
func notPurgedConnectorSQL(alias, col string) string {
	return readscope.RowSQL(readscope.HistoricalInvestigation, alias, col)
}

// historyStatesOnly is true when a list names states and every one is an
// ended state (one of ended): the read is of history, which keeps a removed
// integration's items until the purge.
func historyStatesOnly(states []string, ended ...string) bool {
	if len(states) == 0 {
		return false
	}
	for _, s := range states {
		found := false
		for _, e := range ended {
			if s == e {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// suppressionCurrentSQL is true for an agent_alert_suppression row that is
// not about an identity a removed (or purged) integration collected.
// TENANT-EXEMPT: a predicate correlated on the outer row's own workspace_id; the caller binds that workspace.
var suppressionCurrentSQL = `(agent_alert_suppression.identity_id IS NULL OR NOT EXISTS (SELECT 1 FROM cloud_identity si
	    WHERE si.workspace_id = agent_alert_suppression.workspace_id AND si.id = agent_alert_suppression.identity_id
	      AND NOT ` + notRemovedConnectorSQL("si", "connector_id") + `))`
