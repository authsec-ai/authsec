package services

import (
	"context"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsactions"
	"github.com/authsec-ai/authsec/internal/igaread"
)

// Reach (SPEC-authsec-iga-backend.md §6.3, C3): the Go API the attacker-reach
// (C5) and exposure (C6) tracks build on. Every call reads one workspace's
// published graph in one snapshot under row-level security for ws; another
// workspace's identity is igaread's NotFound. The result is the same
// igaread.ReachView GET /api/iga/v1/identities/:id/reach serves: resources
// with their allowed actions and classes (awsactions), classification, every
// configured path, denies and boundaries kept, and what is not evaluated.

// IdentityReach is what an AWS identity (iga_identity_accounts id) of ws can
// reach by configured path.
func IdentityReach(ctx context.Context, db *gorm.DB, ws, identityID uuid.UUID, opts igaread.ReachOptions) (*igaread.ReachView, error) {
	return igaread.NewReader(db, nil).ReachFor(ctx, ws, identityID, opts)
}

// AccessKeyReach is IdentityReach for an AWS access key id (AKIA...): the
// key's identity, with the key on the view. An unknown key is NotFound.
func AccessKeyReach(ctx context.Context, db *gorm.DB, ws uuid.UUID, keyID string, opts igaread.ReachOptions) (*igaread.ReachView, error) {
	return igaread.NewReader(db, nil).ReachForAccessKey(ctx, ws, keyID, opts)
}

// ClassifyAction is the action classifier (awsactions.Classify) for callers
// that hold only an action name: an evidence event's eventName mapped to its
// IAM action, a policy statement's Action.
func ClassifyAction(action string) awsactions.Result { return awsactions.Classify(action) }

// ReachCapabilities is the /capabilities block "reach": the route, the action
// classes, the classifier's vendored source, the walk's bounds, and the
// crown-jewel tag (migration 260). Reach itself serves whenever the graph
// read is available (the route's 503 otherwise).
func ReachCapabilities(db *gorm.DB) map[string]any {
	classes := make([]string, 0, len(awsactions.Classes))
	for _, c := range awsactions.Classes {
		classes = append(classes, string(c))
	}
	return map[string]any{
		"available":        true,
		"reason":           nil,
		"route":            "/api/iga/v1/identities/:id/reach",
		"claim":            igaread.ReachClaim,
		"action_classes":   classes,
		"action_reference": awsactions.ReferenceSource(),
		"assume_hops_max":  igaread.DefaultGraphBudgets.AssumeHops,
		"crown_jewel_tag":  CrownJewelTagCapabilities(db),
	}
}
