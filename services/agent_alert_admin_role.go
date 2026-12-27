package services

import (
	"encoding/json"
	"strings"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/models"
)

// AS-447: an identity that opens an administrator role in its first 24 hours
// raises D7 like any later one. Every other new role is still learned silently.
//
// The role is an administrator when the last scan's inventory says so, never
// by its name: one of its policies allows every action (or every IAM action)
// on every resource with no condition, no policy of its own denies nearly
// everything, and its permissions boundary, if it has one, allows as much. A
// role the inventory doesn't hold, or whose boundary can't be read, is not
// called an administrator.
//
// What happened before AuthSec watched the account stays silent: it is what
// teaches AuthSec which roles an identity normally opens.

// agentAdminPolicy is one policy of a role, its document classified and
// dropped.
type agentAdminPolicy struct {
	RoleID     uuid.UUID       `gorm:"column:role_id"`
	RoleARN    string          `gorm:"column:role_arn"`
	Attachment string          `gorm:"column:attachment_kind"`
	Document   json.RawMessage `gorm:"column:document"`
}

// openedAdminRoles is EvalContext.AdminRole for events, in the identity's
// transaction: nil (and no statement) when they open no role b does not know.
func openedAdminRoles(tx *gorm.DB, ws uuid.UUID, env *agentDetectEnv, b *detect.Baseline, events []agentruntime.Event) (func(agentruntime.Event) bool, error) {
	want := map[string]bool{}
	var arns []string
	for _, e := range events {
		role := openedRole(e)
		if role == "" || want[role] || env.historical(e) || b.Seen(detect.KindRole, role) {
			continue
		}
		want[role] = true
		arns = append(arns, role)
	}
	if len(arns) == 0 {
		return nil, nil
	}
	admins, err := adminRoles(tx, ws, arns)
	if err != nil {
		return nil, err
	}
	return func(e agentruntime.Event) bool {
		_, ok := admins[openedRole(e)]
		return ok && !env.historical(e)
	}, nil
}

// adminRoles are the administrators among the roles arns name, by ARN: their
// ids in ws's inventory.
func adminRoles(tx *gorm.DB, ws uuid.UUID, arns []string) (map[string]uuid.UUID, error) {
	var rows []agentAdminPolicy
	if err := tx.Raw(`SELECT i.id AS role_id, i.native_id AS role_arn, a.attachment_kind, p.document
	                    FROM cloud_identity i
	                    JOIN cloud_policy_attachment a ON a.workspace_id = i.workspace_id AND a.principal_identity_id = i.id
	                    JOIN cloud_policy p ON p.workspace_id = a.workspace_id AND p.id = a.policy_row_id
	                   WHERE i.workspace_id = ? AND i.kind = ? AND i.native_id IN ? AND `+notRemovedConnectorSQL("i", "connector_id"),
		ws, models.CloudIdentityIAMRole, arns).Scan(&rows).Error; err != nil {
		return nil, err
	}
	policies := map[string][]agentAdminPolicy{}
	for _, r := range rows {
		policies[r.RoleARN] = append(policies[r.RoleARN], r)
	}
	admins := map[string]uuid.UUID{}
	for arn, ps := range policies {
		if adminByPolicies(ps) {
			admins[arn] = ps[0].RoleID
		}
	}
	return admins, nil
}

// openedRole is the role a successful sts:AssumeRole opened ("" otherwise).
func openedRole(e agentruntime.Event) string {
	if e.EventSource != "sts.amazonaws.com" || e.EventName != "AssumeRole" || e.ErrorCode != "" {
		return ""
	}
	return strings.TrimSpace(e.RequestFacts[agentruntime.FactRoleARN])
}

// adminByPolicies reports whether a role with these policies is an
// administrator. A few narrow denies leave it one.
func adminByPolicies(ps []agentAdminPolicy) bool {
	admin := false
	for _, p := range ps {
		if p.Attachment == "boundary" {
			switch trackingBoundaryCtl(p.Document).Result {
			case TrackingControlDoesNotLimit, TrackingControlPartiallyLimits, TrackingControlMayLimit:
				continue
			}
			return false
		}
		switch agentruntime.PolicyDenyClass(p.Document) {
		case agentruntime.PolicyDenyAll, agentruntime.PolicyDenyBroad:
			return false
		}
		admin = admin || agentruntime.PolicyAdminClass(p.Document) == agentruntime.PolicyAdminFull
	}
	return admin
}
