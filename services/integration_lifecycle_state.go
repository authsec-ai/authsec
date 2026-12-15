package services

// The lifecycle contract of an AWS integration, computed once
// (internal/integrationlifecycle; review of PR #124 §13; contract
// wt/CONTRACT-lifecycle.md), and the guards every route that changes or scans
// an integration runs: setup, scan, reconnect and purge are allowed only when
// the lifecycle says so, with one stable 409 code per refusal.

import (
	"context"
	"errors"
	"net/http"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/integrationlifecycle"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
	repositories "github.com/authsec-ai/authsec/repository"
)

// IntegrationLifecycle is connector c's lifecycle and capabilities.
// accessLost is the /connections access-lost rule's answer for it (false
// when not read: a connector in status error reads access_lost alone).
func IntegrationLifecycle(c *models.CloudConnector, accessLost bool) integrationlifecycle.Lifecycle {
	return c.Lifecycle(accessLost)
}

// Lifecycle refusal codes (contract §6), beside the purge's own.
const (
	IntegrationCodeRemoving        = integrationlifecycle.CodeRemoving
	IntegrationCodeRemoved         = integrationlifecycle.CodeRemoved
	IntegrationCodePurging         = integrationlifecycle.CodePurging
	IntegrationCodePurgeIncomplete = integrationlifecycle.CodePurgeIncomplete
)

// LifecycleRefusal is the 409 of action in l's state, nil when allowed. The
// detail names the connector and its state.
func LifecycleRefusal(l integrationlifecycle.Lifecycle, action integrationlifecycle.Action, id uuid.UUID) *GovError {
	r := l.Allowed(action)
	if r.Code == "" {
		return nil
	}
	return govErr(http.StatusConflict, r.Code, r.Message, map[string]any{"connector_id": id, "state": l.State})
}

// RequireAWSIntegration reads an AWS connector of ws and refuses action
// when its lifecycle does not allow it (409, LifecycleRefusal). A connector
// that is not there, or not AWS, is repositories.ErrCloudConnectorNotFound.
func RequireAWSIntegration(ctx context.Context, db *gorm.DB, ws, id uuid.UUID, action integrationlifecycle.Action) (*models.CloudConnector, error) {
	var c models.CloudConnector
	err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		res := tx.Where("workspace_id = ? AND id = ?", ws, id).Limit(1).Find(&c)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return repositories.ErrCloudConnectorNotFound
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if c.Provider != models.CloudProviderAWS {
		return nil, repositories.ErrCloudConnectorNotFound
	}
	if ge := LifecycleRefusal(c.Lifecycle(false), action, id); ge != nil {
		return &c, ge
	}
	return &c, nil
}

// IsLifecycleRefusal reports whether err is a lifecycle guard's 409.
func IsLifecycleRefusal(err error) (*GovError, bool) {
	var ge *GovError
	if !errors.As(err, &ge) {
		return nil, false
	}
	switch ge.Code {
	case integrationlifecycle.CodeNotRemoved, integrationlifecycle.CodeRemoving, integrationlifecycle.CodeRemoved,
		integrationlifecycle.CodePurging, integrationlifecycle.CodePurgeIncomplete:
		return ge, true
	}
	return nil, false
}

// lifecycleRefusalTx is the lifecycle guard on the caller's workspace
// transaction: connector id is read again there and action refused (the
// lifecycle's 409) when its lifecycle does not allow it.
func lifecycleRefusalTx(tx *gorm.DB, ws, id uuid.UUID, action integrationlifecycle.Action) error {
	var c models.CloudConnector
	res := tx.Where("workspace_id = ? AND id = ?", ws, id).Limit(1).Find(&c)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return repositories.ErrCloudConnectorNotFound
	}
	if ge := LifecycleRefusal(c.Lifecycle(false), action, id); ge != nil {
		return ge
	}
	return nil
}
