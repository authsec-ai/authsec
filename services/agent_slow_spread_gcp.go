package services

import (
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/models"
)

// Google Cloud's part of the rules that need stored events or the inventory.

// slowSpreadGCP is R-SLOW-SPREAD for Google Cloud: the services each service
// account changed something in, by the activity log, which is always on. Reads
// are left out: their logs are turned on service by service, so a service can
// look new because its log is.
var slowSpreadGCP = slowSpreadCloud{provider: agentruntime.ProviderGCP, place: `account_id`,
	seen: `body->>'event_category' = 'activity'`,
	calls: `provider = 'gcp' AND principal_kind = 'ServiceAccount' AND principal <> ''
	AND body->>'event_category' = 'activity'`}

// gcpKeyUseRead is detect.EvalContext.GCPKeyUseRead: whether the project's Data
// Access logs reached AuthSec since from with no break over slowSpreadMaxGap.
// Any service's count: which services write one is a setting AuthSec can't see.
// It runs in tx, and only for a key that looks unused.
func gcpKeyUseRead(tx *gorm.DB, ws uuid.UUID, now time.Time) func(project string, from time.Time) bool {
	return func(project string, from time.Time) bool {
		var days []time.Time
		if err := tx.Raw(`SELECT DISTINCT (event_time AT TIME ZONE 'UTC')::date AS day FROM agent_evidence_event
		                   WHERE workspace_id = ? AND provider = 'gcp' AND account_id = ? AND event_time >= ? AND event_time <= ?
		                     AND body->>'event_category' = 'data_access'
		                   ORDER BY 1`, ws, project, from, now).Scan(&days).Error; err != nil {
			return false
		}
		return slowSpreadUnbroken(days, from, now)
	}
}

// gcpIdentityByEmail finds a service account by its address, in the connector's
// own inventory first: an account of one project works in others.
func gcpIdentityByEmail(tx *gorm.DB, ws, connector uuid.UUID, email string) *gorm.DB {
	return tx.Table("cloud_identity").Select("id, connector_id, kind, native_id, name, attrs").
		Where("workspace_id = ? AND kind = ? AND lower(attrs->>'email') = ?", ws, models.CloudIdentityGCPServiceAccount, email).
		Order("connector_id <> '" + connector.String() + "'") // gorm ignores an expression here
}

// gcpModelCallWindow is how far back a model call makes an AI workload.
const gcpModelCallWindow = 30 * 24 * time.Hour

// labelGCPSubject calls a service account an AI workload when Google's logs
// show it using a Vertex AI model. AuthSec has no inventory of Google Cloud
// agents, and these calls are in the Data Access logs, which are off by default.
func labelGCPSubject(tx *gorm.DB, ws uuid.UUID, email string, sub *agentruntime.Subject) error {
	if sub.Label != "" {
		return nil
	}
	var ai bool
	if err := tx.Raw(`SELECT EXISTS (SELECT 1 FROM agent_evidence_event
	                   WHERE workspace_id = ? AND principal = ? AND provider = 'gcp' AND event_source = 'gcp:aiplatform.googleapis.com'
	                     AND outcome = 'success' AND event_name LIKE '%.PredictionService.%' AND event_time >= ?)`,
		ws, email, time.Now().Add(-gcpModelCallWindow)).Scan(&ai).Error; err != nil {
		return err
	}
	if ai {
		sub.Label = agentruntime.LabelAIWorkload
	}
	return nil
}
