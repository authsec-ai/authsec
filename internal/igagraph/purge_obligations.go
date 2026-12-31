package igagraph

import (
	"fmt"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/models"
)

// AWSWrite is something AuthSec wrote into an AWS account for one of the
// records a purge of an integration deletes, and that may still be there:
// an access-policy deployment or a time-bound grant (a managed policy
// attached to a role), a session revocation (a deny policy attached to a
// role), or an enforcement control (a permissions boundary set on a role).
// The purge (services/integration_purge.go) refuses while one is live in
// another account AuthSec still manages, and reports the ones in the removed
// account (left_in_aws).
type AWSWrite struct {
	Kind        string     `json:"kind" gorm:"column:kind"`
	ID          uuid.UUID  `json:"id" gorm:"column:id"`
	PolicyID    *uuid.UUID `json:"policy_id" gorm:"column:policy_id"`
	PolicyName  string     `json:"policy_name" gorm:"column:policy_name"`
	AccountID   string     `json:"account_id" gorm:"column:account_id"`
	RoleARN     string     `json:"role_arn" gorm:"column:role_arn"`
	AWSPolicy   string     `json:"aws_policy_arn" gorm:"column:aws_policy"`
	State       string     `json:"state" gorm:"column:state"`
	ConnectorID uuid.UUID  `json:"connector_id" gorm:"column:connector_id"`
}

// AWSWrite kinds.
const (
	AWSWriteAccessPolicy      = "access_policy"
	AWSWriteTimeBoundGrant    = "time_bound_grant"
	AWSWriteSessionRevocation = "session_revocation"
	AWSWriteEnforcement       = "enforcement_control"
)

// PurgeAWSWrites lists the AWS writes of the governance rows PurgeConnector
// would delete for in (the same selection: the integration's own rows, the
// rows about the objects only it supports, and every deployment of the
// access policies whose resource is one of those objects) that may still be
// live in AWS. Terminated ones (expired, revoked, removed, rejected,
// cancelled, never deployed) are not listed: deleting their record leaves
// nothing behind. Read-only; in the caller's workspace transaction.
func PurgeAWSWrites(tx *gorm.DB, ws uuid.UUID, in PurgeInput) ([]AWSWrite, error) {
	u := newPurger(tx, ws, in)
	if _, err := u.own(); err != nil {
		return nil, err
	}
	policies, err := u.ids(`SELECT DISTINCT v.policy_id FROM iga_gov_access_policy_version v
		WHERE v.workspace_id = @ws
		  AND v.intent->'resource'->>'resource_id' IN (
		      SELECT x::text FROM unnest(` + nResource + `) x UNION ALL SELECT x::text FROM unnest(` + nWorkload + `) x
		      UNION ALL SELECT x::text FROM unnest(` + nIdentity + `) x)`)
	if err != nil {
		return nil, err
	}
	u.p["policies"] = uuidArray(policies)
	var out []AWSWrite
	// A grant or deployment may be live when deployed and not ended, or
	// while an AWS write may be in flight (pending_op, outcome_unknown).
	if err := u.tx.Raw(`SELECT CASE WHEN g.policy_id IS NULL THEN 'time_bound_grant' ELSE 'access_policy' END AS kind,
		       g.id, g.policy_id, COALESCE(p.name, g.policy_name) AS policy_name, g.account_id, g.role_arn,
		       g.policy_arn AS aws_policy, g.state, g.connector_id
		  FROM iga_gov_temp_grant g
		  LEFT JOIN iga_gov_policy p ON p.workspace_id = g.workspace_id AND p.id = g.policy_id
		 WHERE g.workspace_id = @ws
		   AND (g.connector_id = @conn OR g.identity_account_id = ANY(`+nIdentity+`) OR g.policy_id = ANY(CAST(@policies AS uuid[])))
		   AND (g.state IN ('deploying', 'active', 'expiring', 'outcome_unknown') OR g.pending_op <> ''
		        OR (g.state = 'failed' AND g.deployed_at IS NOT NULL AND g.ended_at IS NULL))
		 ORDER BY g.account_id, g.role_arn, g.id`, u.p).Scan(&out).Error; err != nil {
		return nil, err
	}
	var rev []AWSWrite
	if err := u.tx.Raw(`SELECT 'session_revocation' AS kind, r.id, NULL::uuid AS policy_id, r.policy_name, r.account_id,
		       r.role_arn, r.policy_arn AS aws_policy, r.state, r.connector_id
		  FROM iga_gov_session_revocation r
		 WHERE r.workspace_id = @ws AND (r.connector_id = @conn OR r.identity_account_id = ANY(`+nIdentity+`))
		   AND (r.state IN ('deploying', 'active', 'removing', 'outcome_unknown') OR r.pending_op <> ''
		        OR (r.state = 'failed' AND r.deployed_at IS NOT NULL AND r.ended_at IS NULL))
		 ORDER BY r.account_id, r.role_arn, r.id`, u.p).Scan(&rev).Error; err != nil {
		return nil, err
	}
	var ctl []AWSWrite
	if err := u.tx.Raw(`SELECT 'enforcement_control' AS kind, c.id, c.policy_id, COALESCE(p.name, '') AS policy_name, c.account_id,
		       c.role_arn, c.boundary_policy_arn AS aws_policy, c.state, c.connector_id
		  FROM iga_gov_control c
		  LEFT JOIN iga_gov_policy p ON p.workspace_id = c.workspace_id AND p.id = c.policy_id
		 WHERE c.workspace_id = @ws AND (c.connector_id = @conn OR c.identity_account_id = ANY(`+nIdentity+`))
		   AND c.state IN ('active', 'removing')
		 ORDER BY c.account_id, c.role_arn, c.id`, u.p).Scan(&ctl).Error; err != nil {
		return nil, err
	}
	out = append(append(out, rev...), ctl...)
	return out, nil
}

// PurgeOwnership counts, per node class, the graph objects of an integration
// a purge would delete (Owned: only it supports them) and those it would
// keep because another source still supports them (Shared). Read-only, for
// the reconcile report (cmd/purge-reconcile).
func PurgeOwnership(tx *gorm.DB, ws uuid.UUID, in PurgeInput) (owned, shared map[string]int64, err error) {
	u := newPurger(tx, ws, in)
	if _, err := u.own(); err != nil {
		return nil, nil, err
	}
	owned, shared = map[string]int64{}, map[string]int64{}
	for _, class := range models.NodeClasses {
		col, table := models.SupportColumn(class), models.NodeTable(class)
		var n int64
		if err := u.tx.Raw(`SELECT count(*) FROM unnest(CAST(@n_`+class+` AS uuid[]))`, u.p).Scan(&n).Error; err != nil {
			return nil, nil, err
		}
		if n > 0 {
			owned[table] = n
		}
		var m int64
		if err := u.tx.Raw(fmt.Sprintf(`SELECT count(DISTINCT n.id) FROM %[1]s n
			 WHERE n.workspace_id = @ws
			   AND EXISTS (SELECT 1 FROM iga_object_support s WHERE s.workspace_id = n.workspace_id AND s.%[2]s = n.id AND s.connector_id = @conn)
			   AND EXISTS (SELECT 1 FROM iga_object_support s WHERE s.workspace_id = n.workspace_id AND s.%[2]s = n.id
			                  AND s.state <> 'ended' AND s.connector_id IS DISTINCT FROM @conn)`, table, col), u.p).Scan(&m).Error; err != nil {
			return nil, nil, err
		}
		if m > 0 {
			shared[table] = m
		}
	}
	return owned, shared, nil
}
