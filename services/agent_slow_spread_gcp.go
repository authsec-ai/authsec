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
	type key struct {
		project string
		day     time.Time
	}
	read := map[key]bool{} // a batch can hold many tries
	return func(project string, from time.Time) bool {
		k := key{project, from.UTC().Truncate(24 * time.Hour)}
		ok, known := read[k]
		if !known {
			ok = logUnbroken(tx, k.day, now.UTC().Truncate(24*time.Hour), now, `workspace_id = ? AND provider = 'gcp' AND account_id = ?
			                     AND body->>'event_category' = 'data_access'`, ws, project)
			read[k] = ok
		}
		return ok
	}
}

// gcpIdentityByEmail finds a service account by its address, whichever
// connector scanned it: an account of one project works in others. An account
// deleted and made again has the same address; the one seen last counts.
func gcpIdentityByEmail(tx *gorm.DB, ws uuid.UUID, email string) *gorm.DB {
	return tx.Table("cloud_identity").Select("id, connector_id, kind, native_id, name, attrs").
		Where("workspace_id = ? AND kind = ? AND lower(attrs->>'email') = ?", ws, models.CloudIdentityGCPServiceAccount, email).
		Order("last_seen_at DESC")
}

// gcpModelCallWindow is how far back a model call makes an AI workload.
const gcpModelCallWindow = 30 * 24 * time.Hour

// labelGCPSubject calls a service account an AI workload when Google's logs
// show it using a Vertex AI model. AuthSec has no inventory of Google Cloud
// agents, and these calls are in the Data Access logs, which are off by default.
func labelGCPSubject(tx *gorm.DB, ws uuid.UUID, email string, notAI bool, sub *agentruntime.Subject) error {
	if sub.Label != "" || notAI {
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
