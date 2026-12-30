package services

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
)

// ExposureSettingNow is one setting as the last reading showed it.
type ExposureSettingNow struct {
	Setting string `json:"setting"`
	On      bool   `json:"on"`
}

// ExposureResourceReading is what the last reading of a finding's resource
// showed. A fix that blocks public access leaves the bucket's policy as it is:
// PublicStatements then says what would be public again without the block.
type ExposureResourceReading struct {
	ReadAt time.Time `json:"read_at"`
	// Settings are those a fix of the finding changes, on the resource itself.
	Settings []ExposureSettingNow `json:"settings"`
	// AccountSettings are the account's own Block Public Access settings (S3
	// only; null when they couldn't be read). AWS applies the stricter of the two.
	AccountSettings []ExposureSettingNow `json:"account_settings"`
	// PolicyPublic is S3's own verdict on the bucket policy (null: not S3, or unread).
	PolicyPublic     *bool                          `json:"policy_public"`
	PublicStatements []awsdiscovery.PublicStatement `json:"public_statements"`
}

func blockSettings(b awsdiscovery.PublicAccessBlock) []ExposureSettingNow {
	if !b.Known {
		return nil
	}
	return []ExposureSettingNow{{"block_public_acls", b.BlockPublicAcls}, {"ignore_public_acls", b.IgnorePublicAcls},
		{"block_public_policy", b.BlockPublicPolicy}, {"restrict_public_buckets", b.RestrictPublicBuckets}}
}

// readExposureResourceNow is nil for a finding whose resource isn't in the
// inventory (deleted, or a kind that has no settings of its own).
func readExposureResourceNow(tx *gorm.DB, ws uuid.UUID, v *ExposureView) (*ExposureResourceReading, error) {
	switch v.Kind {
	case ExposurePublicS3:
		return readBucketNow(tx, ws, v.ResourceRef)
	case ExposureCognitoUnauth:
		return readPoolNow(tx, "allow_unauthenticated", `SELECT allow_unauthenticated AS on, last_seen_at FROM cloud_cognito_identity_pool
		    WHERE workspace_id = ? AND arn = ?`, ws, v.ResourceRef)
	case ExposureCognitoSelfSign:
		return readPoolNow(tx, "allow_admin_create_user_only", `SELECT NOT self_sign_up AS on, last_seen_at FROM cloud_cognito_user_pool
		    WHERE workspace_id = ? AND arn = ?`, ws, v.ResourceRef)
	}
	return nil, nil
}

func readPoolNow(tx *gorm.DB, setting, q string, args ...any) (*ExposureResourceReading, error) {
	var rows []struct {
		On         bool
		LastSeenAt time.Time
	}
	if err := tx.Raw(q, args...).Scan(&rows).Error; err != nil || len(rows) == 0 {
		return nil, err
	}
	return &ExposureResourceReading{ReadAt: rows[0].LastSeenAt.UTC(), Settings: []ExposureSettingNow{{setting, rows[0].On}},
		PublicStatements: []awsdiscovery.PublicStatement{}}, nil
}

func readBucketNow(tx *gorm.DB, ws uuid.UUID, arn string) (*ExposureResourceReading, error) {
	var rows []struct {
		Account, Bucket, Statements string
		PolicyPublic                *bool
		LastSeenAt                  time.Time
	}
	if err := tx.Raw(`SELECT account_block::text AS account, bucket_block::text AS bucket, public_statements::text AS statements, policy_public, last_seen_at
	    FROM cloud_s3_public_access WHERE workspace_id = ? AND bucket_arn = ?`, ws, arn).Scan(&rows).Error; err != nil || len(rows) == 0 {
		return nil, err
	}
	var account, bucket awsdiscovery.PublicAccessBlock
	out := &ExposureResourceReading{ReadAt: rows[0].LastSeenAt.UTC(), PolicyPublic: rows[0].PolicyPublic, PublicStatements: []awsdiscovery.PublicStatement{}}
	for _, x := range []struct {
		text string
		into any
	}{{rows[0].Account, &account}, {rows[0].Bucket, &bucket}, {rows[0].Statements, &out.PublicStatements}} {
		if err := json.Unmarshal([]byte(x.text), x.into); err != nil {
			return nil, fmt.Errorf("stored posture of %s: %w", arn, err)
		}
	}
	out.AccountSettings = blockSettings(account)
	if out.Settings = blockSettings(bucket); out.Settings == nil {
		out.Settings = []ExposureSettingNow{}
	}
	return out, nil
}
