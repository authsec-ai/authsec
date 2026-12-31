package enduser

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/authsec-ai/authsec/middlewares"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
)

func TestResolveEndUserLookup(t *testing.T) {
	validUUID := uuid.New()
	clientUUID := uuid.New()

	t.Run("parses user id", func(t *testing.T) {
		byID, userID, clientID, email, err := resolveEndUserLookup(validUUID.String(), "")
		assert.NoError(t, err)
		assert.True(t, byID)
		assert.Equal(t, validUUID, userID)
		assert.Equal(t, uuid.Nil, clientID)
		assert.Equal(t, "", email)
	})

	t.Run("requires client for email", func(t *testing.T) {
		byID, _, _, _, err := resolveEndUserLookup("user@example.com", "")
		assert.Error(t, err)
		assert.False(t, byID)
		assert.Equal(t, "client_id is required when using email identifier", err.Error())
	})

	t.Run("rejects invalid client id", func(t *testing.T) {
		_, _, _, _, err := resolveEndUserLookup("user@example.com", "invalid")
		assert.Error(t, err)
		assert.Equal(t, "invalid client_id", err.Error())
	})

	t.Run("parses email with client", func(t *testing.T) {
		byID, userID, clientID, email, err := resolveEndUserLookup("user@example.com", clientUUID.String())
		assert.NoError(t, err)
		assert.False(t, byID)
		assert.Equal(t, uuid.Nil, userID)
		assert.Equal(t, clientUUID, clientID)
		assert.Equal(t, "user@example.com", email)
	})
}

func TestAuthMiddleware_WithValidToken(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// Use AuthMiddlewareWithConfig so the signing secret matches generateTestJWT()
	testSecret := "7f9b2a3c8e6d4f1b9a0c3e7d2f5b8a1c9e3d6f2a4b7c8e0d1f9a2b3c"
	authConfig := &middlewares.AuthConfig{
		JWTSecret:        testSecret,
		JWTDefaultSecret: testSecret,
		ExpectedIssuer:   "authsec-ai/auth-manager",
		ExpectedAudience: "authsec-api",
	}

	// Create a test route that requires authentication
	r := gin.New()
	r.Use(middlewares.AuthMiddlewareWithConfig(authConfig))
	r.GET("/protected", func(c *gin.Context) {
		// Check if user info is properly extracted
		// The workspace is carried by the tenancy context (Phase 6).
		workspaceID, exists := middlewares.GetWorkspaceIDFromToken(c)
		assert.True(t, exists, "the tenancy context should carry the workspace")
		assert.Equal(t, testWorkspaceID, workspaceID)

		userID, exists := c.Get("user_id")
		assert.True(t, exists, "user_id should be set")
		assert.Equal(t, "test-user-456", userID)

		email, exists := c.Get("email_id")
		assert.True(t, exists, "email_id should be set")
		assert.Equal(t, "test@example.com", email)

		roles, exists := c.Get("roles")
		assert.True(t, exists, "roles should be set")
		roleSlice, ok := roles.([]string)
		assert.True(t, ok, "roles should be []string")
		assert.Contains(t, roleSlice, "admin")
		assert.Contains(t, roleSlice, "user")

		c.JSON(http.StatusOK, gin.H{"message": "success"})
	})

	// Generate a valid JWT token for testing
	tokenString, err := generateTestJWT()
	assert.NoError(t, err)

	// Test the protected route
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+tokenString)
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	var response map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &response)
	assert.Equal(t, "success", response["message"])
}

func TestAuthMiddleware_WithInvalidToken(t *testing.T) {
	gin.SetMode(gin.TestMode)

	r := gin.New()
	r.Use(middlewares.AuthMiddleware())
	r.GET("/protected", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"message": "should not reach here"})
	})

	// Test with invalid token
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/protected", nil)
	req.Header.Set("Authorization", "Bearer invalid-token")
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusUnauthorized, w.Code)
}

func TestAuthMiddleware_NoAuthHeader(t *testing.T) {
	gin.SetMode(gin.TestMode)

	r := gin.New()
	r.Use(middlewares.AuthMiddleware())
	r.GET("/protected", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"message": "should not reach here"})
	})

	// Test without authorization header
	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/protected", nil)
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusUnauthorized, w.Code)
}

// generateTestJWT generates a test JWT token with known claims
// testWorkspaceID is the workspace of the test session tokens (a real UUID:
// a session never carries anything else, AS-095).
const testWorkspaceID = "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b"

func generateTestJWT() (string, error) {
	claims := jwt.MapClaims{
		"iss":          "authsec-ai/auth-manager",
		"aud":          "authsec-api",
		"exp":          time.Now().Add(time.Hour).Unix(),
		"iat":          time.Now().Unix(),
		"nbf":          time.Now().Unix(),
		"workspace_id": testWorkspaceID,
		"project_id":   "test-project-456",
		"client_id":    "test-client-789",
		"user_id":      "test-user-456",
		"email_id":     "test@example.com",
		"roles":        []string{"admin", "user"},
		"groups":       []string{"developers"},
		"scopes":       []string{"read", "write"},
		"resources":    []string{"users", "projects"},
		"token_type":   "sdk-agent",
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	secret := []byte("7f9b2a3c8e6d4f1b9a0c3e7d2f5b8a1c9e3d6f2a4b7c8e0d1f9a2b3c")
	return token.SignedString(secret)
}
