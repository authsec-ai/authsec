package igaread

// What waits on an identity, on the identity list (AS-464): how many of its
// alerts and findings are open, a filter and a facet for the identities that
// have one, and an order that puts the customer's own identities before the
// ones AuthSec's setup and AWS itself made.
//
// The counts are agent_runtime's (AgentRuntimeFacts), so a row says what the
// identity's own page says. The filter runs in SQL, on the same rows.

import (
	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/models"
)

// IdentityListRow is the §5.3 identity list row: the identity, and what waits
// on it.
type IdentityListRow struct {
	IdentityRow
	// Attention is null when it was not read: the count timed out, no source
	// is installed, or the identity is retired (its ARN may name its
	// successor). Nothing open is zeros, never null.
	Attention *IdentityAttention `json:"attention"`
}

// IdentityAttention counts what is open about an identity.
type IdentityAttention struct {
	// IdentityID is the inventory's id, which alerts and findings are filed
	// under (their lists' identity_id filter); null when nothing is.
	IdentityID   *uuid.UUID      `json:"identity_id"`
	OpenAlerts   GraphOpenAlerts `json:"open_alerts"`
	OpenFindings int             `json:"open_findings"`
}

// identityAttentionOpen is the attention filter's and facet's one value.
const identityAttentionOpen = "open"

// identityAttentionSQL is whether an active identity has an open alert or an
// open finding: the rows AgentRuntimeFacts counts (services.arOpenAlerts,
// openFindings), matched as it matches them, by ARN and immutable id. Needs
// iga_identity_accounts as ia; bind-variable free, so a facet can group by it.
const identityAttentionSQL = `(ia.lifecycle = 'active' AND EXISTS (
        SELECT 1 FROM cloud_identity ci
         WHERE ci.workspace_id = ia.workspace_id AND ci.native_id = ` + IdentityARNSQL + `
           AND ci.kind IN ('` + models.CloudIdentityIAMRole + `', '` + models.CloudIdentityIAMUser + `')
           AND (ia.immutable_key = '' OR ia.immutable_key = COALESCE(ci.attrs->>'unique_id', ''))
           AND (EXISTS (SELECT 1 FROM agent_alert al
                         WHERE al.workspace_id = ci.workspace_id AND al.identity_id = ci.id
                           AND al.state IN ('open', 'reopened') AND al.suppressed_by IS NULL)
             OR EXISTS (SELECT 1 FROM agent_finding fi
                         WHERE fi.workspace_id = ci.workspace_id AND fi.identity_id = ci.id
                           AND fi.state = 'open'))))`

// identityOriginRankSQL orders identities by who made them: the customer's own,
// then those carrying AuthSec's setup tag, then the service-linked roles only
// AWS can make (their path is reserved). It is an order for reading, never a
// verdict: a tag is a claim (IdentityTaggedAsAuthSecSQL).
const identityOriginRankSQL = `(CASE WHEN ` + IdentityARNSQL + ` LIKE '%:role/aws-service-role/%' THEN 2
       WHEN ` + IdentityTaggedAsAuthSecSQL + ` THEN 1 ELSE 0 END)`

// identityAttention reads the page's counts as OPTIONAL work, by identity. An
// identity it could not read is absent.
func identityAttention(q *Query, rows []listsIdentityScan) (map[uuid.UUID]*IdentityAttention, error) {
	out := map[uuid.UUID]*IdentityAttention{}
	if agentRuntimeSource() == nil {
		return out, nil
	}
	in := make([]agentRuntimeIdentityIn, 0, len(rows))
	for _, r := range rows {
		if r.Lifecycle == models.IGALifecycleActive && agentRuntimeIdentityKind(r.AccountKind) {
			in = append(in, agentRuntimeIdentityIn{id: r.ID, arn: NativeOfKey(r.SourceKey), immutable: r.ImmutableKey})
		}
	}
	var read *agentRuntimeRead
	ok, err := q.Optional(func(tx *gorm.DB) error {
		var err error
		read, err = readAgentRuntime(func() (*gorm.DB, error) { return tx, nil }, q.WS, in, nil)
		return err
	})
	if err != nil || !ok {
		return out, err
	}
	for _, r := range rows {
		if r.Lifecycle != models.IGALifecycleActive {
			continue
		}
		// A group makes no call and holds no key: nothing is filed under one.
		a := &IdentityAttention{}
		if read != nil {
			if ar := read.identities[r.ID]; ar != nil {
				a.IdentityID, a.OpenAlerts, a.OpenFindings = ar.IdentityID, ar.OpenAlerts, ar.OpenFindings
			}
		}
		out[r.ID] = a
	}
	return out, nil
}
