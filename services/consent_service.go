package services

import (
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/authsec-ai/authsec/models"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// DefaultConsentTTL is the default time-to-live for a remembered consent grant.
const DefaultConsentTTL = 30 * 24 * time.Hour // 30 days

// Bounds for the length of time a person may grant on the consent page.
const (
	MinConsentTTL = 5 * time.Minute
	MaxConsentTTL = 365 * 24 * time.Hour
)

// ConsentDurationPresets are the lengths the consent page offers, keyed by the
// value its form posts. "once" (no remembered grant) and "custom" are handled
// by ParseConsentDuration.
var ConsentDurationPresets = map[string]time.Duration{
	"1h":  time.Hour,
	"1d":  24 * time.Hour,
	"7d":  7 * 24 * time.Hour,
	"30d": 30 * 24 * time.Hour,
}

var consentDurationUnits = map[string]time.Duration{
	"minutes": time.Minute,
	"hours":   time.Hour,
	"days":    24 * time.Hour,
}

// ErrInvalidConsentDuration is returned for a duration the consent page should never post.
var ErrInvalidConsentDuration = errors.New("invalid consent duration")

// ParseConsentDuration turns the consent form's choice into how long the grant
// lasts. A zero duration means "just this once": nothing is stored. A custom
// length is amount x unit (minutes, hours or days) and must fall between
// MinConsentTTL and MaxConsentTTL.
func ParseConsentDuration(choice, amount, unit string) (time.Duration, error) {
	switch choice {
	case "once":
		return 0, nil
	case "custom":
		per, ok := consentDurationUnits[unit]
		if !ok {
			return 0, fmt.Errorf("%w: unknown unit %q", ErrInvalidConsentDuration, unit)
		}
		var n int64
		if _, err := fmt.Sscanf(amount, "%d", &n); err != nil || fmt.Sprint(n) != amount || n <= 0 {
			return 0, fmt.Errorf("%w: amount must be a whole number above zero", ErrInvalidConsentDuration)
		}
		if n > int64(MaxConsentTTL/per) {
			return 0, fmt.Errorf("%w: longer than %s", ErrInvalidConsentDuration, MaxConsentTTL)
		}
		ttl := time.Duration(n) * per
		if ttl < MinConsentTTL {
			return 0, fmt.Errorf("%w: shorter than %s", ErrInvalidConsentDuration, MinConsentTTL)
		}
		return ttl, nil
	default:
		if ttl, ok := ConsentDurationPresets[choice]; ok {
			return ttl, nil
		}
		return 0, fmt.Errorf("%w: unknown choice %q", ErrInvalidConsentDuration, choice)
	}
}

// ConsentService manages OAuth consent grants (remembered consent).
type ConsentService struct {
	db *gorm.DB
}

func NewConsentService(db *gorm.DB) *ConsentService {
	return &ConsentService{db: db}
}

// CheckExistingConsent looks for an active (non-expired, non-revoked) consent grant
// that covers all requestedScopes. It also validates each RS scope in the stored grant
// against userEffectiveScopes (RBAC revocation) and rsSupportedScopes (RS withdrawal).
// A stored grant containing a scope missing from either set is revoked in the DB (stale).
//
// Returns:
//   - grant non-nil: valid, up-to-date grant found and covers all requestedScopes
//   - stale true: a grant existed but was revoked (RBAC or RS withdrawal detected)
//   - err non-nil: unexpected DB error (ErrRecordNotFound is normalized to nil, false, nil)
func (s *ConsentService) CheckExistingConsent(
	workspaceID, userID, clientID, resourceServerID uuid.UUID,
	requestedScopes []string,
	userEffectiveScopes []string,
	rsSupportedScopes []string,
) (*models.OAuthConsentGrant, bool, error) {
	var grant models.OAuthConsentGrant
	err := s.db.Where(
		"workspace_id = ? AND user_id = ? AND oauth_client_id = ? AND resource_server_id = ? AND revoked_at IS NULL AND expires_at > ?",
		workspaceID, userID, clientID, resourceServerID, time.Now(),
	).First(&grant).Error

	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, false, nil // no active grant — normal control flow, not an error
	}
	if err != nil {
		return nil, false, err
	}

	// Build lookup sets for staleness check
	effectiveSet := make(map[string]struct{}, len(userEffectiveScopes))
	for _, s := range userEffectiveScopes {
		effectiveSet[s] = struct{}{}
	}
	rsSet := make(map[string]struct{}, len(rsSupportedScopes))
	for _, s := range rsSupportedScopes {
		rsSet[s] = struct{}{}
	}

	// Staleness check: verify each RS scope in the stored grant is still grantable.
	// OIDC core scopes are AS-level and not governed by RBAC or RS scopes_supported.
	var staleScopes []string
	for _, s := range grant.GrantedScopes {
		if IsOIDCCoreScope(s) {
			continue
		}
		if _, ok := effectiveSet[s]; !ok {
			staleScopes = append(staleScopes, s+" (rbac_revoked)")
			continue
		}
		if _, ok := rsSet[s]; !ok {
			staleScopes = append(staleScopes, s+" (rs_withdrawn)")
		}
	}
	if len(staleScopes) > 0 {
		now := time.Now()
		if err := s.db.Model(&grant).Update("revoked_at", now).Error; err != nil {
			// The grant is stale but the revocation failed to persist — return the error
			// so the caller knows the stale grant may still be active in the DB.
			log.Printf("[CONSENT] grant %s revocation write failed (stale scopes: %v): %v", grant.ID, staleScopes, err)
			return nil, false, fmt.Errorf("revoking stale grant %s: %w", grant.ID, err)
		}
		log.Printf("[CONSENT] grant %s revoked (stale scopes: %v)", grant.ID, staleScopes)
		return nil, true, nil
	}

	// Coverage check: stored grant must cover all requested scopes
	grantedSet := make(map[string]struct{}, len(grant.GrantedScopes))
	for _, s := range grant.GrantedScopes {
		grantedSet[s] = struct{}{}
	}
	for _, s := range requestedScopes {
		if _, ok := grantedSet[s]; !ok {
			return nil, false, nil // coverage gap → need re-consent
		}
	}

	return &grant, false, nil
}

// UpsertConsent creates or updates a consent grant for the given (user x client x RS).
// If a grant already exists, it's updated with the new scopes and TTL.
// timeLimited makes ExpiresAt the end of the client's access (see
// models.OAuthConsentGrant.TimeLimited), not only of the remembered decision.
func (s *ConsentService) UpsertConsent(
	workspaceID, userID, clientID, resourceServerID uuid.UUID,
	grantedScopes []string,
	ttl time.Duration,
	timeLimited bool,
) (*models.OAuthConsentGrant, error) {
	if ttl == 0 {
		ttl = DefaultConsentTTL
	}

	grant := models.OAuthConsentGrant{
		WorkspaceID:      workspaceID,
		UserID:           userID,
		OAuthClientID:    clientID,
		ResourceServerID: resourceServerID,
		GrantedScopes:    pq.StringArray(grantedScopes),
		ExpiresAt:        time.Now().Add(ttl),
		TimeLimited:      timeLimited,
	}

	// Upsert: on conflict (workspace_id, user_id, oauth_client_id, resource_server_id) → update
	result := s.db.Clauses(clause.OnConflict{
		Columns: []clause.Column{
			{Name: "workspace_id"},
			{Name: "user_id"},
			{Name: "oauth_client_id"},
			{Name: "resource_server_id"},
		},
		DoUpdates: clause.AssignmentColumns([]string{"granted_scopes", "expires_at", "time_limited", "revoked_at", "updated_at"}),
	}).Create(&grant)

	if result.Error != nil {
		return nil, result.Error
	}

	// Clear any prior revocation on upsert
	if grant.RevokedAt != nil {
		s.db.Model(&grant).Update("revoked_at", nil)
	}

	return &grant, nil
}

// RevokeConsentByUser revokes the caller's own consent grant in the
// workspace the caller is signed in to, and returns it so the caller can
// revoke the tokens it backs.
func (s *ConsentService) RevokeConsentByUser(grantID, userID, workspaceID uuid.UUID) (*models.OAuthConsentGrant, error) {
	return s.revoke(s.db.Where("id = ? AND user_id = ? AND workspace_id = ?", grantID, userID, workspaceID))
}

// RevokeConsentByTenant revokes a consent grant only when it belongs to
// workspaceID (admin path), and returns it.
func (s *ConsentService) RevokeConsentByTenant(grantID, workspaceID uuid.UUID) (*models.OAuthConsentGrant, error) {
	return s.revoke(s.db.Where("id = ? AND workspace_id = ?", grantID, workspaceID))
}

func (s *ConsentService) revoke(scoped *gorm.DB) (*models.OAuthConsentGrant, error) {
	var grant models.OAuthConsentGrant
	err := s.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where(scoped).Where("revoked_at IS NULL").
			Clauses(clause.Locking{Strength: "UPDATE"}).First(&grant).Error; err != nil {
			return err
		}
		now := time.Now()
		grant.RevokedAt = &now
		return tx.Model(&grant).Update("revoked_at", now).Error
	})
	if err != nil {
		return nil, err
	}
	return &grant, nil
}

// ConsentWithdrawn reports whether the user withdrew (or an admin revoked)
// consent for this client on this resource server and has not consented
// again since. Refreshes of tokens issued under that consent are refused
// (AS-068).
func (s *ConsentService) ConsentWithdrawn(workspaceID, userID, clientID, resourceServerID uuid.UUID) (bool, error) {
	var n int64
	err := s.db.Model(&models.OAuthConsentGrant{}).
		Where("workspace_id = ? AND user_id = ? AND oauth_client_id = ? AND resource_server_id = ? AND revoked_at IS NOT NULL",
			workspaceID, userID, clientID, resourceServerID).
		Count(&n).Error
	return n > 0, err
}

// ConsentExpired reports whether the person gave this client time-limited
// consent that has now run out (and was not revoked, which ConsentWithdrawn
// covers). Refreshes of tokens issued under it are refused, so a "1 hour"
// grant really ends after an hour.
func (s *ConsentService) ConsentExpired(workspaceID, userID, clientID, resourceServerID uuid.UUID) (bool, error) {
	var n int64
	err := s.db.Model(&models.OAuthConsentGrant{}).
		Where("workspace_id = ? AND user_id = ? AND oauth_client_id = ? AND resource_server_id = ? AND time_limited = true AND revoked_at IS NULL AND expires_at <= ?",
			workspaceID, userID, clientID, resourceServerID, time.Now()).
		Count(&n).Error
	return n > 0, err
}

// MarkReconsented records that the user consented again without asking to be
// remembered: a revoked or time-limited grant is cleared and left expired, so it
// no longer withdraws consent or ends the new session's refreshes, but still
// never skips the consent screen.
func (s *ConsentService) MarkReconsented(workspaceID, userID, clientID, resourceServerID uuid.UUID) error {
	return s.db.Model(&models.OAuthConsentGrant{}).
		Where("workspace_id = ? AND user_id = ? AND oauth_client_id = ? AND resource_server_id = ? AND (revoked_at IS NOT NULL OR time_limited = true)",
			workspaceID, userID, clientID, resourceServerID).
		Updates(map[string]interface{}{"revoked_at": nil, "time_limited": false, "expires_at": time.Now(), "updated_at": time.Now()}).Error
}

// ListByUser returns all active (non-revoked) consent grants for a user.
func (s *ConsentService) ListByUser(workspaceID, userID uuid.UUID) ([]models.OAuthConsentGrant, error) {
	var grants []models.OAuthConsentGrant
	err := s.db.Where(
		"workspace_id = ? AND user_id = ? AND revoked_at IS NULL AND expires_at > ?",
		workspaceID, userID, time.Now(),
	).Order("created_at DESC").Find(&grants).Error
	return grants, err
}

// ListByTenant returns all consent grants for a tenant (admin view), with optional filters.
func (s *ConsentService) ListByTenant(workspaceID uuid.UUID, userID, clientID, rsID *uuid.UUID) ([]models.OAuthConsentGrant, error) {
	query := s.db.Where("workspace_id = ?", workspaceID)
	if userID != nil {
		query = query.Where("user_id = ?", *userID)
	}
	if clientID != nil {
		query = query.Where("oauth_client_id = ?", *clientID)
	}
	if rsID != nil {
		query = query.Where("resource_server_id = ?", *rsID)
	}

	var grants []models.OAuthConsentGrant
	err := query.Order("created_at DESC").Find(&grants).Error
	return grants, err
}
