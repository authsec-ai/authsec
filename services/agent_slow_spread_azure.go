package services

import (
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/models"
)

// R-SLOW-SPREAD for Azure: which resource providers (Microsoft.Storage,
// Microsoft.Web, ...) each app and managed identity created, changed or deleted
// something in, by the activity log. Azure doesn't log reads there.
//
// What AuthSec could not see is not new, as for AWS, with the subscription in
// the region's place: one counts only when its administrative events arrived
// from the start of the read to the window with no break over slowSpreadMaxGap.
// A quiet subscription therefore doesn't count.
//
// People are left out: the activity log doesn't tell a person's tool from the
// portal. So are the apps AuthSec is connected with and Microsoft's own.

// azureSubscriptionSQL is the subscription of a stored event.
const azureSubscriptionSQL = `CASE WHEN lower(split_part(body->'resources'->>0, '/', 2)) = 'subscriptions'
	THEN lower(split_part(body->'resources'->>0, '/', 3)) ELSE '' END`

// slowSpreadAzureCallsSQL selects the changes an app made in Azure.
const slowSpreadAzureCallsSQL = `provider = 'azure' AND principal_kind = 'ServicePrincipal' AND principal <> ''
	AND body->>'event_type' = 'AzureActivity' AND COALESCE(body->>'read_only', 'false') <> 'true'
	AND lower(body->>'event_category') = 'administrative'`

// slowSpreadAzureCandidates is slowSpreadCandidates for Azure.
func slowSpreadAzureCandidates(tx *gorm.DB, ws uuid.UUID, now time.Time) ([]slowSpreadCandidate, error) {
	from, start := now.Add(-detect.SlowSpreadHistory-detect.SlowSpreadWindow), now.Add(-detect.SlowSpreadWindow)
	type place struct {
		connector    uuid.UUID
		subscription string
	}
	var seen []struct {
		ConnectorID  uuid.UUID
		Subscription string
		Day          time.Time
	}
	if err := tx.Raw(`SELECT DISTINCT connector_id, `+azureSubscriptionSQL+` AS subscription, (event_time AT TIME ZONE 'UTC')::date AS day
	                   FROM agent_evidence_event
	                   WHERE workspace_id = ? AND provider = 'azure' AND connector_id IS NOT NULL AND event_time >= ? AND event_time < ?
	                     AND record_class = 'default' AND `+notRemovedConnectorSQL("agent_evidence_event", "connector_id")+`
	                     AND body->>'event_type' = 'AzureActivity' AND lower(body->>'event_category') = 'administrative'
	                   ORDER BY 1, 2, 3`, ws, from, start).Scan(&seen).Error; err != nil {
		return nil, err
	}
	days := map[place][]time.Time{}
	for _, x := range seen {
		if x.Subscription != "" {
			k := place{x.ConnectorID, x.Subscription}
			days[k] = append(days[k], x.Day)
		}
	}
	visible := map[place]bool{}
	var connectors []uuid.UUID
	for k, d := range days {
		if slowSpreadUnbroken(d, from, start) {
			visible[k] = true
			connectors = append(connectors, k.connector)
		}
	}
	if len(visible) == 0 {
		return nil, nil
	}
	var rows []struct {
		ConnectorID  uuid.UUID
		Principal    string
		EventSource  string
		Subscription string
		First        time.Time
	}
	if err := tx.Raw(`SELECT DISTINCT ON (connector_id, principal, event_source) connector_id, principal, event_source,
	                          `+azureSubscriptionSQL+` AS subscription, event_time AS first
	                   FROM agent_evidence_event
	                   WHERE workspace_id = ? AND connector_id IN ? AND event_time >= ? AND event_time <= ? AND event_source <> ''
	                     AND `+slowSpreadAzureCallsSQL+`
	                   ORDER BY connector_id, principal, event_source, event_time, subscription`, ws, connectors, from, now).Scan(&rows).Error; err != nil {
		return nil, err
	}
	var out []slowSpreadCandidate
	for i := 0; i < len(rows); {
		c := slowSpreadCandidate{connector: rows[i].ConnectorID, principal: rows[i].Principal, calls: slowSpreadAzureCallsSQL}
		for ; i < len(rows) && rows[i].ConnectorID == c.connector && rows[i].Principal == c.principal; i++ {
			if !rows[i].First.Before(start) && !visible[place{c.connector, rows[i].Subscription}] {
				continue
			}
			c.firsts = append(c.firsts, detect.ServiceFirst{Service: rows[i].EventSource, First: rows[i].First})
		}
		if detect.SlowSpread(c.firsts, now, time.Time{}) != nil {
			out = append(out, c)
		}
	}
	return out, nil
}

// azureSignInsRead is detect.EvalContext.AzureSignInsRead: whether the
// connection's service principal sign-in logs reached AuthSec since from with
// no break over slowSpreadMaxGap. Any app's sign-in counts, so a tenant where
// no app signs in for days is not known to be read. It runs in tx, and only for
// a credential that looks unused; a failed statement fails tx's next one.
func azureSignInsRead(tx *gorm.DB, ws, connector uuid.UUID, now time.Time) func(from time.Time) bool {
	return func(from time.Time) bool {
		var days []time.Time
		if err := tx.Raw(`SELECT DISTINCT (event_time AT TIME ZONE 'UTC')::date AS day FROM agent_evidence_event
		                   WHERE workspace_id = ? AND connector_id = ? AND provider = 'azure' AND event_time >= ? AND event_time <= ?
		                     AND event_source = 'azure:entra-signin' AND principal_kind = 'ServicePrincipal'
		                   ORDER BY 1`, ws, connector, from, now).Scan(&days).Error; err != nil {
			return false
		}
		return slowSpreadUnbroken(days, from, from.Add(detect.DormantKeyAfter))
	}
}

// labelAzureSubject sets what an alert says an Azure identity is. An agent is one the
// inventory declares (an Entra agent identity, or an agent that Foundry,
// Copilot Studio or the agent registry names with this identity) or a person
// registered; one AuthSec only inferred is a suggested agent.
func labelAzureSubject(tx *gorm.DB, ws uuid.UUID, ident *arIdentity, sub *agentruntime.Subject) error {
	var row struct{ Vendor, Agent, Suggested bool }
	err := tx.Raw(`SELECT COALESCE((SELECT attrs->>'microsoft_first_party' = 'true' FROM cloud_identity WHERE workspace_id = ? AND id = ?), false) AS vendor,
	                      COALESCE(bool_or(evidence_mode = 'declared' OR status = 'registered'), false) AS agent, count(*) > 0 AS suggested
	                 FROM discovered_agents
	                WHERE workspace_id = ? AND source = ? AND lower(metadata->>'object_id') = ? AND status <> ? AND runtime_status <> ?`,
		ws, ident.ID, ws, models.DiscoverySourceAzure, strings.ToLower(ident.NativeID), models.DiscoveredAgentIgnored, models.RuntimeStatusGone).Scan(&row).Error
	if err != nil {
		return err
	}
	sub.VendorApp = row.Vendor
	switch {
	case ident.Kind == models.CloudIdentityEntraAgentIdentity, ident.Kind == models.CloudIdentityEntraAgentUser, row.Agent:
		sub.Label = agentruntime.LabelAgent
	case row.Suggested:
		sub.Label = agentruntime.LabelSuggestedAgent
	}
	return nil
}
