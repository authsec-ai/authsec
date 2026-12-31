package admin

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/controllers/shared"
	"github.com/authsec-ai/authsec/database"
	"github.com/authsec-ai/authsec/internal/logintickets"
	"github.com/authsec-ai/authsec/internal/operatorauth"
	sharedmodels "github.com/authsec-ai/authsec/internal/sharedmodels"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/models"
	"github.com/authsec-ai/authsec/monitoring"
	"github.com/authsec-ai/authsec/services"
	"github.com/authsec-ai/authsec/utils"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/datatypes"
)

type AdminAuthController struct {
	adminUserRepo      *database.AdminUserRepository
	adminWorkspaceRepo *database.AdminWorkspaceRepository
	otpRepo            *database.OTPRepository
	pendingRepo        *database.PendingRegistrationRepository
	antiReplayService  *services.AntiReplayService
	passwordReset      *services.AdminPasswordReset
}

// RegisterInput represents the input for admin user registration
type RegisterInput struct {
	Email           string `json:"email" binding:"required,email"`
	Password        string `json:"password" binding:"required,min=10"`
	Name            string `json:"name" binding:"required"`
	WorkspaceDomain string `json:"workspace_domain" binding:"required"`
}

// ForgotPasswordInput represents the input for forgot password
type ForgotPasswordInput struct {
	Email string `json:"email" binding:"required,email"`
	// WorkspaceDomain names the workspace when the email is an admin in more
	// than one (AS-038). Optional otherwise.
	WorkspaceDomain string `json:"workspace_domain,omitempty"`
}

// ResetPasswordInput represents the input for password reset
type ResetPasswordInput struct {
	Email       string `json:"email" binding:"required,email"`
	NewPassword string `json:"new_password" binding:"required,min=6"`
	// ResetToken is the verify step's reset_token. Browsers send its cookie.
	ResetToken string `json:"reset_token,omitempty"`
	// WorkspaceDomain names the workspace when the email is an admin in more
	// than one (AS-038). Optional otherwise.
	WorkspaceDomain string `json:"workspace_domain,omitempty"`
}

// maxResetPassword is the longest password bcrypt hashes, in bytes.
const maxResetPassword = 72

// CompletePasswordResetInput is the emailed code with the new password.
type CompletePasswordResetInput struct {
	Email       string `json:"email" binding:"required,email"`
	OTP         string `json:"otp" binding:"required"`
	NewPassword string `json:"new_password" binding:"required"`
	// WorkspaceDomain names the workspace when the email is an admin in more
	// than one (AS-038). Optional otherwise.
	WorkspaceDomain string `json:"workspace_domain,omitempty"`
}

// NewAdminAuthController creates a new admin auth controller
func NewAdminAuthController() (*AdminAuthController, error) {
	db := config.GetDatabase()
	if db == nil {
		return nil, fmt.Errorf("database not initialized")
	}

	redisClient := config.GetRedisClient()
	if redisClient == nil {
		return nil, fmt.Errorf("redis client not initialized")
	}

	return &AdminAuthController{
		adminUserRepo:      database.NewAdminUserRepository(db),
		adminWorkspaceRepo: database.NewAdminWorkspaceRepository(db),
		otpRepo:            database.NewOTPRepository(db),
		pendingRepo:        database.NewPendingRegistrationRepository(db),
		antiReplayService:  services.NewAntiReplayService(redisClient),
		passwordReset:      services.NewAdminPasswordReset(db),
	}, nil
}

// AdminLogin handles admin user login
// @Summary Admin user login
// @Description Authenticates an admin user and returns a JWT token for admin operations
// @Tags Admin Authentication
// @Accept json
// @Produce json
// @Param input body models.AdminLoginInput true "Admin login credentials"
// @Success 200 {object} models.LoginResponse "Successful login response with JWT token"
// @Failure 400 {object} map[string]string "Bad request - invalid input"
// @Failure 401 {object} map[string]string "Unauthorized - invalid credentials or account disabled"
// @Failure 500 {object} map[string]string "Internal server error"
// auditWorkspaceID renders a nullable workspace UUID for audit logging,
// returning "" when the workspace is unknown (e.g. pre-auth flows). The real
// workspace UUID — never a realm literal like "admin" — belongs in
// audit_events.workspace_id.
func auditWorkspaceID(id *uuid.UUID) string {
	if id == nil {
		return ""
	}
	return id.String()
}

// @Router /authsec/uflow/auth/admin/login [post]
func (aac *AdminAuthController) AdminLogin(c *gin.Context) {
	startTime := time.Now()
	requestID := c.GetString("request_id")
	clientIP := c.ClientIP()
	userAgent := c.GetHeader("User-Agent")

	var input models.AdminLoginInput
	if err := c.ShouldBindJSON(&input); err != nil {
		// Audit: Failed login - invalid input
		if config.AuditLogger != nil {
			config.AuditLogger.LogAuthentication(requestID, "", "admin", "", "admin_login", clientIP, userAgent, false, "invalid input: "+err.Error())
		}
		monitoring.RecordAuthFailure("admin", "invalid_input", "admin")

		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Validate input
	if input.Email == "" || input.Password == "" {
		// Audit: Failed login - missing credentials
		if config.AuditLogger != nil {
			config.AuditLogger.LogAuthentication(requestID, "", "admin", "", "admin_login", clientIP, userAgent, false, "missing email or password")
		}
		monitoring.RecordAuthFailure("admin", "missing_credentials", "admin")

		c.JSON(http.StatusBadRequest, gin.H{"error": "Email and password are required"})
		return
	}

	// ========== ANTI-REPLAY ATTACK VALIDATION ==========
	// Validate nonce and timestamp to prevent replay attacks
	if input.Nonce != "" || input.Timestamp != 0 {
		log.Printf("[AdminLogin][Anti-Replay] Validating request for email: %s, nonce: %s, timestamp: %d", input.Email, input.Nonce, input.Timestamp)

		secureReq := &models.SecureLoginRequest{
			Email:           input.Email,
			Password:        input.Password,
			WorkspaceDomain: input.WorkspaceDomain,
			Nonce:           input.Nonce,
			Timestamp:       input.Timestamp,
			Challenge:       input.Challenge,
			Signature:       input.Signature,
		}

		if err := aac.antiReplayService.ValidateLoginRequest(secureReq); err != nil {
			log.Printf("[AdminLogin][Anti-Replay] REPLAY ATTACK DETECTED for email %s: %v", input.Email, err)
			if config.AuditLogger != nil {
				config.AuditLogger.LogAuthentication(requestID, "", "admin", "", "admin_login", clientIP, userAgent, false, "replay attack detected: "+err.Error())
			}
			monitoring.RecordAuthFailure("admin", "replay_attack", "admin")

			c.JSON(http.StatusUnauthorized, gin.H{
				"error": "Request validation failed",
				"hint":  "Possible replay attack detected. Please generate a new request with fresh nonce and timestamp.",
			})
			return
		}
		log.Printf("[AdminLogin][Anti-Replay] Validation SUCCESS for email: %s", input.Email)
	} else {
		// Optional: Log warning for requests without anti-replay protection (legacy clients)
		log.Printf("[AdminLogin][Anti-Replay] WARNING: Login request without anti-replay protection for email: %s", input.Email)
	}
	// ========== END ANTI-REPLAY VALIDATION ==========

	// The workspace: the one the domain names (its own or a verified custom
	// domain), else the workspace of the one eligible console account with
	// this email (no domain: the first match, as before). The password step
	// itself, its lockout and the eligibility rule are the shared operator
	// sign-in (operatorauth, AS-250), the same as /uflow/login.
	input.Email = strings.ToLower(strings.TrimSpace(input.Email))
	var ws uuid.UUID
	if input.WorkspaceDomain != "" {
		id, err := resolveWorkspaceIDByDomain(input.WorkspaceDomain)
		if err != nil {
			if config.AuditLogger != nil {
				config.AuditLogger.LogAuthentication(requestID, "", "admin", "", "admin_login", clientIP, userAgent, false, "workspace domain did not resolve")
			}
			monitoring.RecordAuthFailure("admin", "user_not_found", "admin")
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid credentials for this tenant", "code": "invalid_credentials",
				"hint": "User not found. Ensure you are using the correct tenant domain."})
			return
		}
		ws = id
	} else {
		found, err := aac.adminUserRepo.GetAdminUserByEmail(input.Email)
		if err != nil || found.WorkspaceID == nil {
			if config.AuditLogger != nil {
				config.AuditLogger.LogAuthentication(requestID, "", "admin", "", "admin_login", clientIP, userAgent, false, "user not found in main database")
			}
			monitoring.RecordAuthFailure("admin", "user_not_found", "admin")
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid credentials", "code": "invalid_credentials",
				"hint": "User not found. Ensure you are using the correct tenant domain."})
			return
		}
		ws = *found.WorkspaceID
	}

	db := config.GetDatabase().DB
	principal, _, err := operatorauth.PasswordSignIn(c.Request.Context(), db, adminPasswordGate(db), ws, input.Email, input.Password)
	if err != nil {
		reason := err.Error()
		if r, ok := operatorauth.AsRefusal(err); ok {
			reason = r.Code
		}
		if config.AuditLogger != nil {
			config.AuditLogger.LogAuthentication(requestID, ws.String(), "admin", "", "admin_login", clientIP, userAgent, false, reason)
		}
		monitoring.RecordAuthFailure("admin", reason, "admin")
		respondSignInRefusal(c, err)
		return
	}

	adminUser, err := aac.adminUserRepo.GetAdminUserByEmailAndTenant(database.WithWorkspace(c.Request.Context(), ws), input.Email)
	if err != nil || adminUser.ID != principal.UserID {
		monitoring.RecordAuthFailure("admin", "user_not_found", "admin")
		c.JSON(http.StatusUnauthorized, operatorauth.ErrInvalidCredentials.Body())
		return
	}

	// Check if password reset is required
	if adminUser.PasswordResetRequired {
		if config.AuditLogger != nil {
			config.AuditLogger.LogAuthentication(requestID, auditWorkspaceID(adminUser.WorkspaceID), "admin", adminUser.ID.String(), "admin_login", clientIP, userAgent, false, "password reset required")
		}
		monitoring.RecordAuthFailure("admin", "password_reset_required", "admin")

		c.JSON(http.StatusUnauthorized, gin.H{
			"error":   "Password reset required",
			"message": "Your account requires a password reset. Please use the forgot password flow.",
		})
		return
	}

	// Update last login
	if err := aac.adminUserRepo.UpdateLastLogin(adminUser.ID); err != nil {
		// Log error but don't fail the login
		fmt.Printf("Failed to update last login: %v\n", err)
	}

	// Determine MFA requirements
	mfaRequired := adminUser.MFAEnabled
	webauthnRequired := false
	otpRequired := false
	var mfaMethod string
	var methods []string

	if mfaRequired && len(adminUser.MFAMethod) > 0 {
		// Use default method if set, otherwise use first method
		if adminUser.MFADefaultMethod != "" {
			mfaMethod = adminUser.MFADefaultMethod
		} else {
			mfaMethod = adminUser.MFAMethod[0]
		}

		// Copy all available methods
		methods = make([]string, len(adminUser.MFAMethod))
		copy(methods, adminUser.MFAMethod)

		// Check what type of MFA is required
		for _, method := range adminUser.MFAMethod {
			if method == "webauthn" {
				webauthnRequired = true
			}
			if method == "otp" || method == "totp" {
				otpRequired = true
			}
		}
	}

	// Determine workspace_domain to return (custom domain support)
	// Prefer Origin header (where user is accessing from) over Host header (API backend)
	currentDomain := c.GetHeader("Origin")
	if currentDomain != "" {
		// Parse Origin to extract domain
		currentDomain = strings.TrimPrefix(currentDomain, "https://")
		currentDomain = strings.TrimPrefix(currentDomain, "http://")
		if idx := strings.Index(currentDomain, "/"); idx != -1 {
			currentDomain = currentDomain[:idx] // strip path
		}
	} else {
		// Fallback to Host header if Origin not present
		currentDomain = c.Request.Host
	}
	if idx := strings.Index(currentDomain, ":"); idx != -1 {
		currentDomain = currentDomain[:idx] // strip port
	}

	// Skip custom domain check for API backend domains (infrastructure domains)
	isAPIBackendDomain := strings.Contains(currentDomain, ".api.") ||
		currentDomain == "api.authsec.dev" ||
		strings.HasPrefix(currentDomain, "dev") && strings.Contains(currentDomain, ".authsec.dev")

	// Check workspace_domains table for primary domain
	var workspaceDomainToReturn string
	if adminUser.WorkspaceID != nil {
		workspaceDomainRepo := database.NewWorkspaceDomainsRepository(config.GetDatabase())
		primaryDomain, err := workspaceDomainRepo.GetPrimaryDomainByWorkspaceID(*adminUser.WorkspaceID)
		if err != nil {
			// No custom domain configured, use stored workspace_domain
			workspaceDomainToReturn = adminUser.WorkspaceDomain
			log.Printf("DEBUG AdminLogin: Using stored workspace_domain=%s", workspaceDomainToReturn)
		} else if primaryDomain != nil {
			workspaceDomainToReturn = primaryDomain.Domain
			log.Printf("DEBUG AdminLogin: primaryWorkspaceDomain=%s from workspace_domains table", workspaceDomainToReturn)

			// Check if current domain is a verified custom domain for this tenant
			// Skip this check if the current domain is an API backend domain
			if !isAPIBackendDomain && currentDomain != primaryDomain.Domain {
				customDomain, err := workspaceDomainRepo.GetDomainByHostname(currentDomain)
				if err == nil && customDomain != nil && customDomain.WorkspaceID == *adminUser.WorkspaceID && customDomain.IsVerified {
					// User is on a verified custom domain - use it
					workspaceDomainToReturn = currentDomain
					log.Printf("DEBUG AdminLogin: Using custom domain %s", currentDomain)
				}
			} else if isAPIBackendDomain {
				log.Printf("DEBUG AdminLogin: Skipping custom domain check for API backend domain: %s", currentDomain)
			}
		}
	} else {
		workspaceDomainToReturn = adminUser.WorkspaceDomain
	}
	log.Printf("DEBUG AdminLogin: Returning workspaceDomain=%s", workspaceDomainToReturn)

	// Build response with MFA information
	response := gin.H{
		"workspace_id":      adminUser.WorkspaceID,
		"workspace_domain":  workspaceDomainToReturn,
		"email":             adminUser.Email,
		"first_login":       adminUser.LastLogin == nil,
		"otp_required":      otpRequired,
		"webauthn_required": webauthnRequired,
		"mfa_required":      mfaRequired,
		"mfa_method":        mfaMethod,
		"methods":           methods,
	}

	// If MFA is required, don't generate token yet
	// Client should call MFA verification endpoint next
	if !mfaRequired {
		// Generate JWT token for admin (only if MFA not required)
		token, err := aac.generateAdminJWTToken(adminUser)
		if err != nil {
			// Audit: Failed login - token generation error
			if config.AuditLogger != nil {
				config.AuditLogger.LogAuthentication(requestID, auditWorkspaceID(adminUser.WorkspaceID), "admin", adminUser.ID.String(), "admin_login", clientIP, userAgent, false, "token generation failed: "+err.Error())
			}
			monitoring.RecordAuthFailure("admin", "token_generation_failed", "admin")

			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate token"})
			return
		}
		response["token"] = token
	} else {
		// The MFA step and the session callback require proof that this
		// password check happened.
		if adminUser.WorkspaceID == nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid credentials"})
			return
		}
		ticket, err := logintickets.Issue(config.GetDatabase().DB, logintickets.RealmAdmin, *adminUser.WorkspaceID, adminUser.ID, adminUser.Email, "password")
		if err != nil {
			log.Printf("AdminLogin: failed to issue login ticket: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to start sign-in"})
			return
		}
		response[logintickets.ResponseField] = ticket
	}

	// Include temporary password status if applicable
	if adminUser.TemporaryPassword {
		response["password_change_required"] = true
		response["temporary_password"] = true // Keep for backwards compatibility
		response["message"] = "Please change your password on first login"
	}

	// Audit: Successful login
	if config.AuditLogger != nil {
		config.AuditLogger.LogAuthentication(requestID, auditWorkspaceID(adminUser.WorkspaceID), "admin", adminUser.ID.String(), "admin_login", clientIP, userAgent, true, "")
	}
	monitoring.RecordAuthRequest("admin", "success", "admin")

	// Record metrics
	monitoring.RecordDBQuery("SELECT", "users", "admin", time.Since(startTime))

	c.JSON(http.StatusOK, response)
}

// AdminRegister handles admin user registration
// @Summary Register a new admin user and tenant
// @Description Creates a new admin user account and associated tenant in the global database
// @Tags Admin Authentication
// @Accept json
// @Produce json
// @Param input body RegisterInput true "Admin registration data"
// @Success 201 {object} object "Admin user and tenant created successfully"
// @Failure 400 {object} map[string]string "Bad request - invalid input"
// @Failure 409 {object} map[string]string "Conflict - admin user or tenant already exists"
// @Failure 500 {object} map[string]string "Internal server error"
// AdminRegister handles admin user registration initiation
// @Summary Initiate admin user registration
// @Description Initiates admin user registration by creating a pending registration with OTP
// @Tags Admin Authentication
// @Accept json
// @Produce json
// @Param input body RegisterInput true "Admin registration details"
// @Success 201 {object} map[string]string "Registration initiated successfully"
// @Failure 400 {object} map[string]string "Bad request"
// @Failure 409 {object} map[string]string "User or tenant already exists"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /authsec/uflow/auth/admin/register [post]
func (aac *AdminAuthController) AdminRegister(c *gin.Context) {
	var input RegisterInput
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Validate input
	if input.Email == "" || input.Password == "" || input.WorkspaceDomain == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Email, password, and workspace_domain are required"})
		return
	}

	// Check if admin user already exists
	_, err := aac.adminUserRepo.GetAdminUserByEmail(input.Email)
	if err == nil {
		c.JSON(http.StatusConflict, gin.H{"error": "Admin user already exists"})
		return
	}

	// Check if tenant domain already exists
	workspaceDomain := fmt.Sprintf("%s.%s", strings.ToLower(input.WorkspaceDomain), config.AppConfig.WorkspaceDomainSuffix)
	// A system address (api, login, the console's label...) is refused (F4).
	if shared.RefuseReservedWorkspaceDomain(c, workspaceDomain) {
		return
	}
	db := config.GetDatabase()
	var count int
	// TENANT-EXEMPT: pre-auth sign-up; workspace_domain is unique across the tenant registry.
	err = db.QueryRow("SELECT COUNT(*) FROM workspaces WHERE workspace_domain = $1", workspaceDomain).Scan(&count)
	if err != nil {
		log.Printf("Failed to check tenant domain existence: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to check tenant domain"})
		return
	}
	if count > 0 {
		c.JSON(http.StatusConflict, gin.H{"error": "Tenant domain already exists"})
		return
	}

	// Check if pending registration already exists
	existingPending, err := aac.pendingRepo.GetPendingRegistration(input.Email)
	if err == nil && existingPending != nil {
		// Send the pending sign-up's code again (or a new one if it is about
		// to expire).
		entry, _, err := aac.otpRepo.IssueOTP(database.OTPScope{Purpose: database.OTPPurposeWorkspaceSignup}, input.Email, 30*time.Minute, utils.GenerateOTP)
		if err != nil {
			log.Printf("Failed to issue OTP: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create OTP"})
			return
		}

		// Send OTP via email — fire-and-forget. OTP persisted, response returns now.
		go func(addr, code string, expiresAt time.Time) {
			if err := utils.SendOTPEmail(addr, code, utils.WorkspaceSignupCode, expiresAt); err != nil {
				log.Printf("WARN: Failed to send OTP email to %s: %v", addr, err)
			}
		}(input.Email, entry.OTP, entry.ExpiresAt)

		c.JSON(http.StatusOK, gin.H{
			"message": "OTP sent to your email",
			"email":   input.Email,
		})
		return
	}

	// Hash the password for storage in pending registration
	hashedPassword, err := utils.HashPassword(input.Password)
	if err != nil {
		log.Printf("Failed to hash password: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to hash password"})
		return
	}

	// The new workspace's id. The first admin gets an id of their own when
	// the registration completes (AS-083).
	newWorkspaceID := uuid.New()

	// Create pending registration.
	// ProjectID is generated up-front and persisted on pending_registrations so
	// the verify-otp handler reuses the same UUID when inserting the Default
	// Project row. Previously this was uuid.Nil ("admin doesn't belong to a
	// project") — but downstream end-user signup calls resolveCustomLoginProjectID
	// which reads the first project's id and rejects uuid.Nil. Generate a real
	// UUID here so the project row inserted at verify-otp time is queryable.
	pendingReg := &models.PendingRegistration{
		Email:           input.Email,
		PasswordHash:    hashedPassword,
		WorkspaceID:     newWorkspaceID,
		ProjectID:       uuid.New(),
		ClientID:        newWorkspaceID, // Same as tenant for admin
		WorkspaceDomain: workspaceDomain,
		ExpiresAt:       time.Now().Add(24 * time.Hour), // 24 hours for admin registration
	}

	if err := aac.pendingRepo.CreatePendingRegistration(pendingReg); err != nil {
		log.Printf("Failed to create pending registration: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create pending registration"})
		return
	}

	entry, _, err := aac.otpRepo.IssueOTP(database.OTPScope{Purpose: database.OTPPurposeWorkspaceSignup}, input.Email, 30*time.Minute, utils.GenerateOTP)
	if err != nil {
		log.Printf("Failed to issue OTP: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create OTP"})
		return
	}

	// Send OTP via email — fire-and-forget. OTP already persisted.
	go func(addr, code string, expiresAt time.Time) {
		if err := utils.SendOTPEmail(addr, code, utils.WorkspaceSignupCode, expiresAt); err != nil {
			log.Printf("WARN: Failed to send OTP email to %s: %v", addr, err)
		}
	}(input.Email, entry.OTP, entry.ExpiresAt)

	c.JSON(http.StatusCreated, gin.H{
		"message": "Admin registration initiated. Please check your email for OTP to complete registration.",
		"email":   input.Email,
	})
}

// AdminForgotPassword handles admin password reset request
// @Summary Request admin password reset
// @Description Initiates a password reset process for admin users
// @Tags Admin Authentication
// @Accept json
// @Produce json
// @Param input body ForgotPasswordInput true "Admin email for password reset"
// @Success 200 {object} map[string]string "Reset code sent if email exists"
// @Failure 400 {object} map[string]string "Bad request - invalid input"
// @Router /authsec/uflow/auth/admin/forgot-password [post]
func (aac *AdminAuthController) AdminForgotPassword(c *gin.Context) {
	var input ForgotPasswordInput
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	input.Email = strings.ToLower(strings.TrimSpace(input.Email))
	start := time.Now()

	// Anti-enumeration: normalize response timing
	defer func() {
		time.Sleep(time.Until(start.Add(1 * time.Second)))
	}()

	// Check if admin user exists. An email that is an admin in several
	// workspaces resolves only with a workspace domain (AS-038); the generic
	// answer below does not reveal which case applied.
	adminUser, err := aac.adminUserRepo.ResolveAdminForPasswordReset(input.Email, input.WorkspaceDomain)
	if err != nil {
		// Differentiate between "not found" vs real DB error
		if errors.Is(err, sql.ErrNoRows) || errors.Is(err, database.ErrAmbiguousAdminEmail) {
			// Don't reveal user existence
			c.JSON(http.StatusOK, gin.H{"message": "If the email exists, a reset code has been sent"})
			return
		}
		// Real DB failure — stop early
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Internal server error"})
		return
	}

	log.Printf("AdminForgotPassword: located admin user %s for %s", adminUser.ID, input.Email)

	// ✅ Optional: Add rate limiting to prevent abuse
	// if tooManyRequests(input.Email, c.ClientIP()) {
	//     c.JSON(http.StatusTooManyRequests, gin.H{"message": "Please wait before requesting another code"})
	//     return
	// }

	// The code is this one account's: its workspace is part of it.
	entry, _, err := aac.otpRepo.IssueOTP(adminResetScope(adminUser), input.Email, 30*time.Minute, utils.GenerateOTP)
	if err != nil {
		log.Printf("AdminForgotPassword: failed to issue OTP for %s: %v", input.Email, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Internal server error"})
		return
	}

	// Send OTP email — fire-and-forget. OTP is persisted in DB; user can resend if needed.
	go func(addr, code string, expiresAt time.Time) {
		if err := utils.SendOTPEmail(addr, code, utils.AdminPasswordResetCode, expiresAt); err != nil {
			log.Printf("WARN: AdminForgotPassword: failed to send OTP email to %s: %v", addr, err)
		}
	}(input.Email, entry.OTP, entry.ExpiresAt)

	log.Printf("AdminForgotPassword: OTP dispatched (async) for %s", input.Email)

	// Generic success response — don't expose whether the email exists.
	c.JSON(http.StatusOK, gin.H{"message": "If the email exists, a reset code has been sent"})
}

// AdminVerifyOTP handles OTP verification for admin password reset
// @Summary Verify OTP for admin password reset
// @Description Verifies the OTP code sent for admin password reset
// @Tags Admin Authentication
// @Accept json
// @Produce json
// @Param input body models.VerifyOTPInput true "OTP verification data"
// @Success 200 {object} map[string]string "OTP verified successfully"
// @Failure 400 {object} map[string]string "Bad request - invalid input"
// @Failure 401 {object} map[string]string "Unauthorized - invalid OTP"
// @Router /authsec/uflow/auth/admin/forgot-password/verify-otp [post]
func (aac *AdminAuthController) AdminVerifyOTP(c *gin.Context) {
	var input models.VerifyOTPInput
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	input.Email = strings.ToLower(input.Email)

	// Its time must not tell whether the email has a code.
	floor := time.Now().Add(time.Second)
	defer func() { time.Sleep(time.Until(floor)) }()

	proof, err := aac.passwordReset.VerifyCode(c.Request.Context(), input.Email, input.OTP)
	if errors.Is(err, services.ErrResetCodeInvalid) {
		log.Printf("AdminVerifyOTP: OTP validation failed for %s", input.Email)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid or expired OTP"})
		return
	}
	if err != nil {
		log.Printf("AdminVerifyOTP: Failed to verify OTP for %s: %v", input.Email, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to verify OTP"})
		return
	}

	log.Printf("AdminVerifyOTP: OTP verified successfully for %s", input.Email)
	shared.SetResetProof(c, shared.AdminResetProof, proof)
	c.JSON(http.StatusOK, gin.H{"message": "OTP verified successfully", "reset_token": proof.String()})
}

// AdminResetPassword handles admin password reset
// @Summary Reset admin password
// @Description Completes the password reset process for admin users
// @Tags Admin Authentication
// @Accept json
// @Produce json
// @Param input body ResetPasswordInput true "New password and verification data"
// @Success 200 {object} map[string]string "Password reset successfully"
// @Failure 400 {object} map[string]string "Bad request - invalid input"
// @Failure 401 {object} map[string]string "Unauthorized - invalid verification"
// @Router /authsec/uflow/auth/admin/forgot-password/reset [post]
func (aac *AdminAuthController) AdminResetPassword(c *gin.Context) {
	var input ResetPasswordInput
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	input.Email = strings.ToLower(input.Email)

	// The caller must be the one who verified the code, not only know the email.
	proof, ok := shared.ResetProof(c, shared.AdminResetProof, input.ResetToken)
	if ok {
		_, err := aac.otpRepo.GetVerifiedOTP(database.OTPScope{Purpose: database.OTPPurposeAdminPasswordReset, AnyWorkspace: true}, input.Email, proof)
		ok = err == nil
	}
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No verified reset code found. Please request a new password reset"})
		return
	}

	// Get the one admin account this reset applies to. The first admin with
	// this email in any workspace used to be rewritten (AS-038).
	adminUser, err := aac.adminUserRepo.ResolveAdminForPasswordReset(input.Email, input.WorkspaceDomain)
	if err != nil {
		if errors.Is(err, database.ErrAmbiguousAdminEmail) {
			c.JSON(http.StatusConflict, gin.H{"error": "This email is an admin in more than one workspace; include workspace_domain"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "Admin user not found"})
		return
	}

	// The verified code must be this account's, not the same email's in
	// another workspace.
	if _, err := aac.otpRepo.GetVerifiedOTP(adminResetScope(adminUser), input.Email, proof); err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No verified reset code found. Please request a new password reset"})
		return
	}

	// Update password
	adminUser.Password = input.NewPassword
	if err := adminUser.HashPassword(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to hash password"})
		return
	}

	// Update the user with new password hash.
	// UpdateAdminUser already appends updated_at internally — omit it here to avoid duplicate column.
	updates := map[string]interface{}{
		"password_hash":                 adminUser.PasswordHash,
		"temporary_password":            false,
		"temporary_password_expires_at": nil,
		"failed_login_attempts":         0,
		"account_locked_at":             nil,
		"password_reset_required":       false,
	}

	if err := aac.adminUserRepo.UpdateAdminUser(adminUser.ID, updates); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update password"})
		return
	}

	// Clean up the used OTP
	if err := aac.otpRepo.DeleteOTPsByEmail(adminResetScope(adminUser), input.Email); err != nil {
		log.Printf("AdminResetPassword: failed to delete the used code: %v", err)
	}
	shared.ClearResetProof(c, shared.AdminResetProof)

	c.JSON(http.StatusOK, gin.H{"message": "Password reset successfully"})
}

// adminResetScope selects the password-reset codes issued for this account.
func adminResetScope(admin *models.AdminUser) database.OTPScope {
	ws := uuid.Nil
	if admin.WorkspaceID != nil {
		ws = *admin.WorkspaceID
	}
	return database.OTPScopeFor(database.OTPPurposeAdminPasswordReset, ws)
}

// AdminCompletePasswordReset sets a new password with the emailed code
// @Summary Complete an admin password reset
// @Description Sets a new password if the emailed code is valid. The code is used once, in the same transaction as the change; it is not verified beforehand. Every failed proof gets the same 401.
// @Tags Admin Authentication
// @Accept json
// @Produce json
// @Param input body CompletePasswordResetInput true "Email, emailed code and new password"
// @Success 200 {object} map[string]string "Password reset"
// @Failure 400 {object} map[string]string "invalid_body"
// @Failure 401 {object} map[string]string "reset_code_invalid"
// @Failure 422 {object} map[string]string "password_policy"
// @Router /authsec/uflow/auth/admin/forgot-password/complete [post]
func (aac *AdminAuthController) AdminCompletePasswordReset(c *gin.Context) {
	var input CompletePasswordResetInput
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "email, otp and new_password are required", "code": "invalid_body"})
		return
	}
	// Before the account is looked at, so it says nothing about it.
	policyErr := utils.ValidatePassword(input.NewPassword)
	if policyErr == nil && len(input.NewPassword) > maxResetPassword {
		policyErr = fmt.Errorf("password exceeds maximum length of %d bytes", maxResetPassword)
	}
	if policyErr != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{
			"error": "The password does not meet the policy.", "code": "password_policy",
			"reason": policyErr.Error(),
			"password_policy": gin.H{"min_length": 10, "max_length": maxResetPassword,
				"requires": []string{"upper", "lower", "number", "symbol"}},
		})
		return
	}
	// One floor for every answer below: its time must not tell whether the
	// account exists.
	floor := time.Now().Add(time.Second)
	defer func() { time.Sleep(time.Until(floor)) }()

	email := strings.ToLower(strings.TrimSpace(input.Email))
	done, err := aac.passwordReset.Complete(c.Request.Context(), email, input.WorkspaceDomain,
		strings.TrimSpace(input.OTP), input.NewPassword)
	if errors.Is(err, services.ErrResetCodeInvalid) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "The code is wrong or has expired.", "code": "reset_code_invalid"})
		return
	}
	if err != nil {
		log.Printf("AdminCompletePasswordReset: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Internal server error"})
		return
	}
	auditSignIn(c, done.WorkspaceID, done.UserID, "password_reset", true, "")
	c.JSON(http.StatusOK, gin.H{"message": "Password reset. Sign in with the new password."})
}

// AdminCompleteRegistration handles admin registration completion after OTP verification
// @Summary Complete admin registration
// @Description Completes admin registration by verifying OTP and creating admin user and tenant
// @Tags Admin Authentication
// @Accept json
// @Produce json
// @Param input body models.VerifyOTPInput true "OTP verification data"
// @Success 200 {object} map[string]string "Admin registration completed successfully"
// @Failure 400 {object} map[string]string "Bad request - invalid input"
// @Failure 401 {object} map[string]string "Unauthorized - invalid OTP"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /authsec/uflow/auth/admin/complete-registration [post]
func (aac *AdminAuthController) AdminCompleteRegistration(c *gin.Context) {
	var input models.VerifyOTPInput
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	input.Email = strings.ToLower(input.Email)

	otpEntry, err := aac.otpRepo.GetValidOTP(database.OTPScope{Purpose: database.OTPPurposeWorkspaceSignup}, input.Email, input.OTP)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid or expired OTP"})
		return
	}

	// Get pending registration
	pendingReg, err := aac.pendingRepo.GetPendingRegistration(input.Email)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Registration session expired. Please initiate registration again"})
		return
	}

	// Begin transaction for registration completion
	db := config.GetDatabase()
	tx, err := db.Begin()
	if err != nil {
		log.Printf("Failed to begin transaction: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to begin registration transaction"})
		return
	}
	defer func() {
		if r := recover(); r != nil {
			tx.Rollback()
		}
	}()

	if err := aac.otpRepo.VerifyOTPTx(tx, otpEntry.ID); err != nil {
		tx.Rollback()
		log.Printf("Failed to mark OTP as verified: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to verify OTP"})
		return
	}

	// Phase 6: tenants table dropped. Workspace creation moved below; project FKs now
	// reference workspaces(id). We must create the workspace first so projects FK is valid.
	// A pending registration made before a name was reserved is refused
	// here too (F4): nothing is created.
	if err := config.CheckWorkspaceDomain(pendingReg.WorkspaceDomain); err != nil {
		tx.Rollback()
		shared.RespondReservedWorkspaceName(c, err)
		return
	}
	workspaceSlug := strings.SplitN(pendingReg.WorkspaceDomain, ".", 2)[0]
	workspaceName := strings.TrimSpace(fmt.Sprintf("%s %s", pendingReg.FirstName, pendingReg.LastName))
	if workspaceName == "" {
		workspaceName = pendingReg.Email
	}
	// Admin registration only ever creates a NEW workspace; a pending row
	// naming an existing one (e.g. from end-user /user/register/initiate)
	// must not make its email that workspace's owner.
	// TENANT-EXEMPT: sign-up creates the tenant registry row (workspaces has no workspace_id).
	wsRes, err := tx.Exec(`
		INSERT INTO workspaces (id, name, slug, owner_user_id, workspace_type, workspace_domain, email, password_hash, provider, source, status, vault_mount, created_at, updated_at)
		VALUES ($1, $2, $3, $4, 'personal', $5, $6, $7, 'local', 'admin_registration', 'active', NULL, NOW(), NOW())
		ON CONFLICT (id) DO NOTHING
	`, pendingReg.WorkspaceID, workspaceName, workspaceSlug, pendingReg.WorkspaceID, pendingReg.WorkspaceDomain, pendingReg.Email, pendingReg.PasswordHash)
	if err != nil {
		tx.Rollback()
		log.Printf("Failed to create workspace: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create workspace"})
		return
	}
	if n, err := wsRes.RowsAffected(); err != nil || n != 1 {
		tx.Rollback()
		log.Printf("Admin registration refused: workspace %s already exists", pendingReg.WorkspaceID)
		c.JSON(http.StatusConflict, gin.H{"error": "Registration session is not valid for a new workspace. Please initiate registration again"})
		return
	}
	// The workspace this sign-up just created, from the OTP-verified pending
	// registration: the rest of its rows are written on the scoped layer.
	wctx := database.WithWorkspace(c.Request.Context(), pendingReg.WorkspaceID)

	// Auto-verify the workspace's OWN subdomain as a verified workspace_domains
	// row, but ONLY when it falls under the deployment's configured base domain
	// (WorkspaceDomainSuffix). The operator owns that wildcard + tunnel, so its
	// subdomains are one trust boundary — this is safe and removes the manual
	// "invalid origin" verification step after every fresh bootstrap. Domains
	// OUTSIDE the base (true custom domains) still go through normal DNS-TXT
	// verification. Per-subdomain RP-ID isolation is preserved.
	if suffix := config.AppConfig.WorkspaceDomainSuffix; suffix != "" &&
		(pendingReg.WorkspaceDomain == suffix || strings.HasSuffix(pendingReg.WorkspaceDomain, "."+suffix)) {
		// The upsert only ever touches this workspace's row: a domain that is
		// already another workspace's must not be verified or made primary
		// for it, so the registration is refused instead.
		res, derr := tenancy.ExecContext(wctx, tx, `
			INSERT INTO workspace_domains
			  (workspace_id, domain, kind, is_primary, is_verified, verification_token, verification_method, verification_txt_name, verification_txt_value, verified_at, created_at, updated_at)
			VALUES ($1, $2, 'system', true, true, 'single-node-bootstrap', 'bootstrap', $3, 'single-node-bootstrap', NOW(), NOW(), NOW())
			ON CONFLICT (domain) DO UPDATE SET is_verified = true, is_primary = true,
			  verified_at = COALESCE(workspace_domains.verified_at, NOW()), updated_at = NOW()
			  WHERE workspace_domains.workspace_id = $1
		`, pendingReg.WorkspaceDomain, "_authsec-domain."+pendingReg.WorkspaceDomain)
		if derr != nil {
			tx.Rollback()
			log.Printf("Failed to auto-verify workspace domain %s: %v", pendingReg.WorkspaceDomain, derr)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to verify workspace domain"})
			return
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			tx.Rollback()
			log.Printf("Admin registration refused: domain %s belongs to another workspace", pendingReg.WorkspaceDomain)
			c.JSON(http.StatusConflict, gin.H{"error": "Workspace domain already exists"})
			return
		}
	}

	// Phase E: the `projects` table was dropped. Admin signup no longer creates a
	// project row; user identity is (workspace_id, email). project_id is left unset.

	// Step 2: Create admin user (stored in regular users table)
	userRepo := database.NewUserRepository(db)
	username := pendingReg.Email
	adminUser := models.ExtendedUser{
		User: sharedmodels.User{
			// No ID: CreateUserTx gives the admin a fresh id, independent of
			// the workspace's (AS-083).
			Email:           pendingReg.Email,
			Name:            strings.TrimSpace(fmt.Sprintf("%s %s", pendingReg.FirstName, pendingReg.LastName)),
			PasswordHash:    pendingReg.PasswordHash,
			ClientID:        pendingReg.WorkspaceID, // client_id column removed from pending_registrations; use workspace_id
			WorkspaceID:     pendingReg.WorkspaceID,
			WorkspaceDomain: pendingReg.WorkspaceDomain,
			Provider:        "local",
			ProviderID:      pendingReg.Email,
			Username:        &username,
			ProviderData:    datatypes.JSON("{}"),
			Active:          true,
		},
	}

	if err := userRepo.CreateUserTx(database.WithWorkspace(c.Request.Context(), pendingReg.WorkspaceID), tx, &adminUser); err != nil {
		tx.Rollback()
		log.Printf("Failed to create admin user: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create admin user"})
		return
	}

	// Phase 6: tenant_mappings table dropped — workspace_id == client owner relationship
	// is now resolved directly via clients.workspace_id.

	// Assign admin role BEFORE committing transaction (workspace-scoped)
	roleID, err := database.NewAdminSeedRepository(config.GetDatabase()).EnsureAdminRoleAndPermissionsTx(database.WithWorkspace(c.Request.Context(), pendingReg.WorkspaceID), tx)
	if err != nil {
		tx.Rollback()
		log.Printf("Failed to ensure admin role/permissions: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create admin role"})
		return
	}

	// Insert into role_bindings within transaction (user_roles is deprecated)
	// scope_type and scope_id are NULL for workspace-wide role assignments.
	// The user was created in this transaction, so it has no binding yet; the
	// role must be the new workspace's.
	_, err = tenancy.ExecContext(wctx, tx, `
		INSERT INTO role_bindings (id, workspace_id, user_id, role_id, scope_type, scope_id, created_at, updated_at)
		SELECT $2::uuid, r.workspace_id, $3::uuid, r.id, NULL, NULL, NOW(), NOW()
		  FROM roles r
		 WHERE r.workspace_id = $1 AND r.id = $4
	`, uuid.New(), adminUser.ID, roleID)
	if err != nil {
		tx.Rollback()
		log.Printf("Failed to assign admin role: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to assign admin role"})
		return
	}

	// Patch workspace owner_user_id now that the admin user row exists.
	// TENANT-EXEMPT: the tenant registry row this sign-up created (workspaces has no workspace_id).
	if _, err := tx.Exec(`UPDATE workspaces SET owner_user_id = $1 WHERE id = $2`, adminUser.ID, pendingReg.WorkspaceID); err != nil {
		tx.Rollback()
		log.Printf("Failed to update workspace owner: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update workspace owner"})
		return
	}

	// Bind the admin user to the workspace with the admin role.
	if _, err := tenancy.ExecContext(wctx, tx, `
		INSERT INTO workspace_memberships (id, workspace_id, user_id, role_id, status, created_at, updated_at)
		SELECT $2::uuid, r.workspace_id, $3::uuid, r.id, 'active', NOW(), NOW()
		  FROM roles r
		 WHERE r.workspace_id = $1 AND r.id = $4
		ON CONFLICT (workspace_id, user_id) DO NOTHING
	`, uuid.New(), adminUser.ID, roleID); err != nil {
		tx.Rollback()
		log.Printf("Failed to create workspace_membership: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create workspace membership"})
		return
	}

	// Delete pending registration
	if err := aac.pendingRepo.DeletePendingRegistrationsByEmailTx(tx, input.Email); err != nil {
		tx.Rollback()
		log.Printf("Failed to delete pending registration: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to complete registration"})
		return
	}

	// Commit global transaction so the migration service can see the tenant record
	if err := tx.Commit(); err != nil {
		log.Printf("Failed to commit transaction: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to complete registration"})
		return
	}

	// Single-tenant: no per-tenant DB provisioning. The master DB row above is
	// the workspace; all workspace-scoped tables key off workspace_id.

	// Save secret to Vault + register with Hydra — fire-and-forget. Vault can
	// be unreachable for 5+ seconds before timing out; Hydra registration is
	// another network round trip. Both are best-effort post-commit work that
	// the user doesn't need to wait for. Failures are logged and surface via
	// the Hydra reconciler on its next tick (services/hydra_reconciler.go).
	go func(workspaceID string) {
		if _, err := config.SaveSecretToVault(workspaceID, workspaceID); err != nil {
			log.Printf("WARN: Failed to save secret to vault for workspace %s: %v", workspaceID, err)
		}
	}(pendingReg.WorkspaceID.String())

	// The Playground (PLAYGROUND_ENABLED) is ready on first login; best effort.
	services.EnsurePlaygroundAfterSignup(pendingReg.WorkspaceID)

	log.Printf("Admin registration completed for email: %s", input.Email)

	c.JSON(http.StatusCreated, gin.H{
		"message":      "Admin registration completed successfully",
		"email":        input.Email,
		"workspace_id": pendingReg.WorkspaceID.String(),
		"user_id":      adminUser.ID.String(),
	})
}

// generateAdminJWTToken generates JWT token for admin users using auth-manager token service
func (aac *AdminAuthController) generateAdminJWTToken(adminUser *models.AdminUser) (string, error) {
	if adminUser == nil {
		return "", errors.New("admin user is required")
	}

	// Fetch admin roles from database
	var roles []string
	if adminUser.WorkspaceID != nil && *adminUser.WorkspaceID != uuid.Nil {
		// Get roles for this admin user in their tenant
		rolesFromDB, err := aac.adminUserRepo.GetAdminRoles(database.WithWorkspace(context.Background(), *adminUser.WorkspaceID), adminUser.ID)
		if err == nil {
			roles = rolesFromDB
		} else {
			log.Printf("Warning: Failed to fetch admin roles for user %s: %v", adminUser.ID, err)
			// Continue with empty roles - auth-manager will fetch from DB on each request
		}
	}

	// If no roles found in DB, default to "admin" role for backward compatibility
	if len(roles) == 0 {
		roles = []string{"admin"}
	}

	// Use centralized auth-manager token service with actual tenant data
	token, err := config.TokenService.GenerateAdminToken(
		adminUser.ID,
		adminUser.Email,
		adminUser.WorkspaceID,     // Pass actual workspace_id
		adminUser.WorkspaceDomain, // Pass workspace_domain
		roles,                     // Pass admin roles
	)
	if err != nil {
		return "", fmt.Errorf("failed to generate admin token: %w", err)
	}

	return token, nil
}

// AdminLoginPrecheck validates admin email and returns tenant context
// @Summary Precheck admin email before login
// @Description Validates if admin user exists and returns tenant context for login flow
// @Tags Admin Authentication
// @Accept json
// @Produce json
// @Param input body models.AdminPrecheckInput true "Admin email for precheck"
// @Success 200 {object} models.AdminPrecheckResponse "Email validation result with tenant context"
// @Failure 400 {object} map[string]string "Bad request - invalid input"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /authsec/uflow/auth/admin/login/precheck [post]
func (aac *AdminAuthController) AdminLoginPrecheck(c *gin.Context) {
	var input models.AdminPrecheckInput
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Get admin user with configured providers
	user, providers, err := aac.adminUserRepo.GetAdminUserWithProviders(input.Email)
	if err != nil && err != sql.ErrNoRows {
		log.Printf("ERROR: Failed to get admin user for precheck: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to validate email"})
		return
	}

	// If user doesn't exist, return bootstrap flow
	if user == nil {
		c.JSON(http.StatusOK, models.AdminPrecheckResponse{
			Exists:           false,
			NextStep:         "bootstrap",
			RequiresPassword: false,
		})
		return
	}

	// User exists - determine which domain to return
	// Return the CURRENT domain they're accessing from (preserves custom domain UX)
	// For WebAuthn RP ID coordination, the actual login will return original workspace_domain
	currentDomain := input.CurrentDomain
	if currentDomain == "" {
		// Try Origin header (where user is accessing from)
		origin := c.GetHeader("Origin")
		if origin != "" {
			currentDomain = strings.TrimPrefix(origin, "https://")
			currentDomain = strings.TrimPrefix(currentDomain, "http://")
			if idx := strings.Index(currentDomain, "/"); idx != -1 {
				currentDomain = currentDomain[:idx] // strip path
			}
		} else {
			// Fallback to Host header if Origin not present (backwards compatibility)
			currentDomain = c.Request.Host
		}
	}
	log.Printf("DEBUG AdminLoginPrecheck: currentDomain=%s (from Origin or Host), email=%s", currentDomain, input.Email)

	// Get tenant's primary domain from workspace_domains table (sole source of truth).
	var primaryWorkspaceDomain string
	if user.WorkspaceID != nil {
		workspaceDomainRepo := database.NewWorkspaceDomainsRepository(config.GetDatabase())
		primaryDomain, err := workspaceDomainRepo.GetPrimaryDomainByWorkspaceID(*user.WorkspaceID)
		if err != nil {
			log.Printf("WARN: No primary domain in workspace_domains for workspace %s: %v", user.WorkspaceID, err)
			// Fall back to workspaces.workspace_domain
			var wsDomain string
			if dbErr := config.DB.Table("workspaces").Select("workspace_domain").Where("id = ?", user.WorkspaceID).Row().Scan(&wsDomain); dbErr == nil && wsDomain != "" {
				primaryWorkspaceDomain = wsDomain
			}
		} else if primaryDomain != nil {
			primaryWorkspaceDomain = primaryDomain.Domain
		}
	}

	// Check if current domain is a verified custom domain for this tenant
	workspaceDomainToReturn := primaryWorkspaceDomain // default to primary domain

	// Skip custom domain check for API backend domains (infrastructure domains)
	isAPIBackendDomain := strings.Contains(currentDomain, ".api.") ||
		currentDomain == "api.authsec.dev" ||
		strings.HasPrefix(currentDomain, "dev") && strings.Contains(currentDomain, ".authsec.dev")

	if !isAPIBackendDomain && currentDomain != primaryWorkspaceDomain && user.WorkspaceID != nil {
		log.Printf("DEBUG AdminLoginPrecheck: Checking if %s is a verified custom domain", currentDomain)
		// Check if current domain is a verified custom domain
		workspaceDomainRepo := database.NewWorkspaceDomainsRepository(config.GetDatabase())
		customDomain, err := workspaceDomainRepo.GetDomainByHostname(currentDomain)
		if err != nil {
			log.Printf("DEBUG AdminLoginPrecheck: GetDomainByHostname error: %v", err)
		} else if customDomain == nil {
			log.Printf("DEBUG AdminLoginPrecheck: No custom domain found for %s", currentDomain)
		} else {
			log.Printf("DEBUG AdminLoginPrecheck: Found domain - WorkspaceID=%s, IsVerified=%v", customDomain.WorkspaceID, customDomain.IsVerified)
		}
		if err == nil && customDomain != nil && customDomain.WorkspaceID == *user.WorkspaceID && customDomain.IsVerified {
			// User is on a verified custom domain - return it to prevent redirect
			workspaceDomainToReturn = currentDomain
			log.Printf("DEBUG AdminLoginPrecheck: Using custom domain %s", currentDomain)
		}
	} else if isAPIBackendDomain {
		log.Printf("DEBUG AdminLoginPrecheck: Skipping custom domain check for API backend domain: %s", currentDomain)
	}
	log.Printf("DEBUG AdminLoginPrecheck: Returning workspaceDomain=%s", workspaceDomainToReturn)

	// Prepare login response
	response := models.AdminPrecheckResponse{
		Exists:             true,
		DisplayName:        user.Name,
		WorkspaceDomain:    workspaceDomainToReturn,
		NextStep:           "login",
		RequiresPassword:   true,
		AvailableProviders: providers,
	}

	if user.WorkspaceID != nil {
		response.WorkspaceID = user.WorkspaceID.String()
	}

	c.JSON(http.StatusOK, response)
}

// AdminBootstrap creates a new tenant with admin user
// @Summary Bootstrap new tenant with admin user
// @Description Creates new tenant and admin user, sends OTP for verification
// @Tags Admin Authentication
// @Accept json
// @Produce json
// @Param input body models.AdminBootstrapInput true "Bootstrap details"
// @Success 201 {object} models.AdminBootstrapResponse "Bootstrap initiated, OTP sent"
// @Failure 400 {object} map[string]string "Bad request - invalid input"
// @Failure 409 {object} map[string]string "Conflict - tenant or user already exists"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /authsec/uflow/auth/admin/login/bootstrap [post]
func (aac *AdminAuthController) AdminBootstrap(c *gin.Context) {
	var input models.AdminBootstrapInput
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Validate password confirmation if provided
	if input.ConfirmPassword != "" && input.Password != input.ConfirmPassword {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Passwords do not match"})
		return
	}

	// Validate tenant domain format
	workspaceDomain := strings.ToLower(input.WorkspaceDomain)
	if !strings.HasSuffix(workspaceDomain, config.AppConfig.WorkspaceDomainSuffix) {
		workspaceDomain = fmt.Sprintf("%s.%s", workspaceDomain, config.AppConfig.WorkspaceDomainSuffix)
	}
	if shared.RefuseReservedWorkspaceDomain(c, workspaceDomain) { // F4
		return
	}

	// Check if admin user already exists
	existingUser, err := aac.adminUserRepo.GetAdminUserByEmail(input.Email)
	if err != nil && err != sql.ErrNoRows {
		log.Printf("ERROR: Failed to check existing admin user: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to validate user"})
		return
	}
	if existingUser != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "Admin user already exists"})
		return
	}

	// Check if workspace domain already exists.
	// Phase 6: tenants table deleted, workspaces.workspace_domain is the new home.
	db := config.GetDatabase()
	var count int
	// TENANT-EXEMPT: pre-auth bootstrap; workspace_domain is unique across the tenant registry.
	err = db.QueryRow("SELECT COUNT(*) FROM workspaces WHERE workspace_domain = $1", workspaceDomain).Scan(&count)
	if err != nil {
		log.Printf("ERROR: Failed to check workspace domain: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to check workspace domain"})
		return
	}
	if count > 0 {
		c.JSON(http.StatusConflict, gin.H{"error": "Workspace domain already exists"})
		return
	}

	// Check for existing pending registration
	existingPending, err := aac.pendingRepo.GetPendingRegistration(input.Email)
	if err != nil && err != sql.ErrNoRows {
		log.Printf("ERROR: Failed to check pending registration: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to check pending registration"})
		return
	}

	// Hash password
	hashedPassword, err := utils.HashPassword(input.Password)
	if err != nil {
		log.Printf("ERROR: Failed to hash password: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to hash password"})
		return
	}

	// Generate UUIDs
	workspaceID := uuid.New()
	clientID := workspaceID // Same as tenant for admin

	// If pending registration exists, update it; otherwise create new
	if existingPending != nil {
		// Update existing pending registration
		existingPending.PasswordHash = hashedPassword
		existingPending.WorkspaceDomain = workspaceDomain
		existingPending.WorkspaceID = workspaceID
		existingPending.ClientID = clientID
		existingPending.ExpiresAt = time.Now().Add(24 * time.Hour)

		if err := aac.pendingRepo.UpdatePendingRegistration(existingPending); err != nil {
			log.Printf("ERROR: Failed to update pending registration: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update pending registration"})
			return
		}
	} else {
		// Create new pending registration.
		// ProjectID is generated up-front; see comment in AdminRegister above.
		pendingReg := &models.PendingRegistration{
			Email:           input.Email,
			PasswordHash:    hashedPassword,
			WorkspaceID:     workspaceID,
			ProjectID:       uuid.New(),
			ClientID:        clientID,
			WorkspaceDomain: workspaceDomain,
			ExpiresAt:       time.Now().Add(24 * time.Hour),
		}

		if err := aac.pendingRepo.CreatePendingRegistration(pendingReg); err != nil {
			log.Printf("ERROR: Failed to create pending registration: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create pending registration"})
			return
		}
	}

	// The code to email: the live one again if a sign-up for this email is
	// already waiting on it, else a new one.
	entry, _, err := aac.otpRepo.IssueOTP(database.OTPScope{Purpose: database.OTPPurposeWorkspaceSignup}, input.Email, 30*time.Minute, utils.GenerateOTP)
	if err != nil {
		log.Printf("ERROR: Failed to issue OTP: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create OTP"})
		return
	}

	// Send OTP via email — fire-and-forget. SMTP can take 10+ seconds; the
	// OTP is already persisted in the DB so the user-facing response can return
	// immediately. Failures are logged but don't fail the request — the user
	// will hit "resend OTP" if email doesn't arrive.
	go func(email, code string, expiresAt time.Time) {
		if err := utils.SendOTPEmail(email, code, utils.WorkspaceSignupCode, expiresAt); err != nil {
			log.Printf("WARN: Failed to send OTP email to %s: %v", email, err)
		} else {
			log.Printf("INFO: OTP email sent successfully to: %s", email)
		}
	}(input.Email, entry.OTP, entry.ExpiresAt)

	log.Printf("INFO: Bootstrap initiated for: %s, tenant: %s", input.Email, workspaceDomain)

	c.JSON(http.StatusCreated, models.AdminBootstrapResponse{
		Message:         "Bootstrap initiated. Please check your email for OTP to complete registration.",
		Status:          "pending_verification",
		WorkspaceID:     workspaceID.String(),
		WorkspaceDomain: workspaceDomain,
	})
}

// AdminResendOTP emails the code of an in-flight admin signup again (i.e.
// there's a pending_registrations row for this email): the live code, or a new
// one when the live code is about to expire (database.OTPRepository.IssueOTP).
// This powers the "Resend code" button on the OTP verification screen.
//
// Why this exists separately from AdminBootstrap:
//   - AdminBootstrap binds required password + workspace_domain (it's the
//     ground-truth signup path). The UI on the verify screen no longer has
//     those — it just has the email — so reusing bootstrap there would 400.
//   - Resend is intentionally narrower: it does NOT create/update pending
//     state, only emails the code. Anti-abuse via the existing strict-auth
//     rate-limit middleware in routes.
//
// @Summary Resend admin signup OTP
// @Description Emails the code of an in-flight admin signup again (a new one only when the live code is about to expire). Returns 404 if there's no pending registration for this email.
// @Tags Admin Authentication
// @Accept json
// @Produce json
// @Param input body object true "{ email: string }"
// @Success 200 {object} map[string]string "OTP regenerated and emailed"
// @Failure 400 {object} map[string]string "Bad request"
// @Failure 404 {object} map[string]string "No pending registration for this email"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /authsec/uflow/auth/admin/login/resend-otp [post]
func (aac *AdminAuthController) AdminResendOTP(c *gin.Context) {
	var input struct {
		Email string `json:"email" binding:"required,email"`
	}
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	email := strings.ToLower(strings.TrimSpace(input.Email))

	// Must have a pending_registrations row for this email. If the admin has
	// already completed signup (admin_users row exists, pending row is gone),
	// the resend has no signup to resend FOR — surface as 404 so the UI can
	// route them back to login.
	pending, err := aac.pendingRepo.GetPendingRegistration(email)
	if err != nil && err != sql.ErrNoRows {
		log.Printf("ERROR: AdminResendOTP pending lookup failed for %s: %v", email, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to look up pending registration"})
		return
	}
	if pending == nil {
		c.JSON(http.StatusNotFound, gin.H{
			"error":   "no_pending_registration",
			"message": "No in-flight signup for this email. Start a new bootstrap.",
		})
		return
	}

	// Resend the live code, so an earlier email that arrives late still holds
	// a working one; a new code only when the live one is about to expire.
	entry, reused, err := aac.otpRepo.IssueOTP(database.OTPScope{Purpose: database.OTPPurposeWorkspaceSignup}, email, 30*time.Minute, utils.GenerateOTP)
	if err != nil {
		log.Printf("ERROR: AdminResendOTP failed to issue OTP for %s: %v", email, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create OTP"})
		return
	}

	// Fire-and-forget mail send — same pattern as AdminBootstrap.
	go func(em, code string, expiresAt time.Time) {
		if err := utils.SendOTPEmail(em, code, utils.WorkspaceSignupCode, expiresAt); err != nil {
			log.Printf("WARN: AdminResendOTP email send failed for %s: %v", em, err)
		} else {
			log.Printf("INFO: AdminResendOTP email sent successfully to: %s", em)
		}
	}(email, entry.OTP, entry.ExpiresAt)

	log.Printf("INFO: AdminResendOTP code sent for: %s (reused=%t)", email, reused)
	c.JSON(http.StatusOK, gin.H{
		"status":  "ok",
		"message": "The code has been sent again. Please check your email.",
	})
}

// GetAuthChallenge generates a challenge for anti-replay protection
// @Summary Get authentication challenge
// @Description Generates a server-issued challenge for use in login requests to prevent replay attacks
// @Tags Admin Authentication
// @Accept json
// @Produce json
// @Success 200 {object} models.AuthChallenge "Challenge generated successfully"
// @Failure 500 {object} map[string]string "Internal server error"
// @Router /authsec/uflow/auth/admin/challenge [get]
func (aac *AdminAuthController) GetAuthChallenge(c *gin.Context) {
	challenge, err := aac.antiReplayService.GenerateChallenge()
	if err != nil {
		log.Printf("ERROR: Failed to generate auth challenge: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate challenge"})
		return
	}

	log.Printf("INFO: Auth challenge generated: %s, expires at: %v", challenge.Challenge, challenge.ExpiresAt)

	c.JSON(http.StatusOK, gin.H{
		"challenge":  challenge.Challenge,
		"expires_at": challenge.ExpiresAt.Unix(),
		"created_at": challenge.CreatedAt.Unix(),
	})
}
