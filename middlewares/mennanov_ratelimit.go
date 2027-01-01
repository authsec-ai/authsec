package middlewares

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/sirupsen/logrus"
)

// Simple in-memory store for rate limiting
type inMemoryStore struct {
	mu    sync.RWMutex
	items map[string]*rateLimitEntry
}

type rateLimitEntry struct {
	timestamps []time.Time
	mu         sync.Mutex
}

var (
	// In-memory store for rate limiting
	memStore = &inMemoryStore{
		items: make(map[string]*rateLimitEntry),
	}
)

// cleanup removes expired entries periodically
func (s *inMemoryStore) cleanup() {
	ticker := time.NewTicker(1 * time.Minute)
	go func() {
		for range ticker.C {
			s.mu.Lock()
			now := time.Now()
			for key, entry := range s.items {
				entry.mu.Lock()
				// Remove timestamps older than 2 minutes
				validTimestamps := []time.Time{}
				for _, ts := range entry.timestamps {
					if now.Sub(ts) < 2*time.Minute {
						validTimestamps = append(validTimestamps, ts)
					}
				}
				entry.timestamps = validTimestamps

				// Remove entry if no timestamps left
				if len(entry.timestamps) == 0 {
					delete(s.items, key)
				}
				entry.mu.Unlock()
			}
			s.mu.Unlock()
		}
	}()
}

func init() {
	memStore.cleanup()
}

// checkLimit checks if the request exceeds the rate limit using sliding window
func (s *inMemoryStore) checkLimit(key string, limit int, window time.Duration) bool {
	s.mu.Lock()
	entry, exists := s.items[key]
	if !exists {
		entry = &rateLimitEntry{
			timestamps: []time.Time{},
		}
		s.items[key] = entry
	}
	s.mu.Unlock()

	entry.mu.Lock()
	defer entry.mu.Unlock()

	now := time.Now()

	// Remove timestamps outside the window
	validTimestamps := []time.Time{}
	for _, ts := range entry.timestamps {
		if now.Sub(ts) < window {
			validTimestamps = append(validTimestamps, ts)
		}
	}
	entry.timestamps = validTimestamps

	// Check if limit exceeded
	if len(entry.timestamps) >= limit {
		return false // Rate limit exceeded
	}

	// Add current timestamp
	entry.timestamps = append(entry.timestamps, now)
	return true // Request allowed
}

// RateLimitConfig defines rate limiting configuration for different endpoint types
type RateLimitConfig struct {
	Limit    int           // Number of requests allowed
	Window   time.Duration // Time window for the limit
	Endpoint string        // Endpoint type for logging
}

// Common rate limit configurations
var (
	// Authentication endpoints: 10 requests per minute
	AuthRateLimit = RateLimitConfig{
		Limit:    10,
		Window:   time.Minute,
		Endpoint: "auth",
	}

	// General API endpoints: 100 requests per minute
	GeneralRateLimit = RateLimitConfig{
		Limit:    100,
		Window:   time.Minute,
		Endpoint: "general",
	}

	// Admin endpoints: 50 requests per minute
	AdminRateLimit = RateLimitConfig{
		Limit:    50,
		Window:   time.Minute,
		Endpoint: "admin",
	}

	// Event ingest (EventBridge API destinations): EventBridge delivers from
	// shared AWS addresses, one event per request, so the general per-IP
	// budget would throttle a busy account. The ingest has its own
	// per-connector limit after the secret check; this per-IP ceiling only
	// bounds unauthenticated traffic.
	IngestRateLimit = RateLimitConfig{
		Limit:    6000,
		Window:   time.Minute,
		Endpoint: "ingest",
	}
)

// ConsoleReadRateLimit is for the IGA console's reads (AS-505). One page asks
// for up to ten things at once and a team shares an office address, so the
// general budget is spent in about a minute of ordinary work by one person.
// Every one of these reads checks the session; writes keep the general budget.
var ConsoleReadRateLimit = RateLimitConfig{
	Limit:    1200,
	Window:   time.Minute,
	Endpoint: "console_read",
}

// consoleReadPrefixes are the IGA console's reads, relative to /authsec.
var consoleReadPrefixes = []string{"/api/iga/v1/", "/discovery/"}

func isConsoleReadPath(path string) bool {
	rel := strings.TrimPrefix(path, "/authsec")
	for _, p := range consoleReadPrefixes {
		if strings.HasPrefix(rel, p) {
			return true
		}
	}
	return false
}

// ingestRateLimitPaths are the event-ingest endpoints, relative to /authsec.
var ingestRateLimitPaths = []string{"/ingest/aws/events", "/ingest/otlp/v1/traces"}

// ingestRateLimitPrefix is the Google Cloud ingest, one path per connector:
// Pub/Sub sends one audit entry per request, from addresses customers share.
const ingestRateLimitPrefix = "/ingest/gcp/events/"

// pdpRateLimitPrefix is the agent gateway PDP (SPEC-agent-runtime-gateway.md
// §10): gateways behind one NAT would share the general per-IP budget, and
// a busy gateway asks once per uncached tool or model call, so it has its
// own per-IP ceiling (PDPRateLimit); each gateway also has its own limit
// after its credential is checked (AGENT_GATEWAY_PDP_RPS).
const pdpRateLimitPrefix = "/pdp/"

// PDPRateLimit bounds unauthenticated traffic to the PDP per client IP.
var PDPRateLimit = RateLimitConfig{
	Limit:    60000,
	Window:   time.Minute,
	Endpoint: "pdp",
}

// MennovRateLimitMiddleware creates rate limiting middleware using in-memory sliding window
func MennovRateLimitMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		requestID := c.GetString("request_id")
		clientIP := c.ClientIP()
		path := c.Request.URL.Path

		// Determine rate limit config based on path
		config := selectRateLimitConfig(path)
		if c.Request.Method == http.MethodGet && isConsoleReadPath(path) {
			config = ConsoleReadRateLimit
		}

		// Create rate limiter key: IP + endpoint type
		key := fmt.Sprintf("%s:%s", clientIP, config.Endpoint)

		// Check if request is allowed
		allowed := memStore.checkLimit(key, config.Limit, config.Window)

		if !allowed {
			// Rate limit exceeded
			logrus.WithFields(logrus.Fields{
				"request_id": requestID,
				"client_ip":  clientIP,
				"path":       path,
				"method":     c.Request.Method,
				"limit_type": config.Endpoint,
				"limit":      config.Limit,
				"window":     config.Window,
				"user_agent": c.GetHeader("User-Agent"),
			}).Warn("Rate limit exceeded")

			c.JSON(http.StatusTooManyRequests, gin.H{
				"error":   "Rate limit exceeded",
				"message": fmt.Sprintf("Too many requests. Maximum %d requests per %v allowed. Please try again later.", config.Limit, config.Window),
				"limit":   config.Limit,
				"window":  config.Window.String(),
			})
			c.Abort()
			return
		}

		// Log successful request
		logrus.WithFields(logrus.Fields{
			"request_id": requestID,
			"client_ip":  clientIP,
			"path":       path,
			"method":     c.Request.Method,
			"limit_type": config.Endpoint,
		}).Debug("Rate limit check passed")

		c.Next()
	}
}

// authRateLimitPrefixes are the credential-checking endpoints (sign-in,
// registration, password reset, OTP, TOTP/CIBA/device sign-in), relative to
// the /authsec mount point. They share the strict "auth" budget per client IP.
var authRateLimitPrefixes = []string{
	"/uflow/auth/admin/",
	"/uflow/auth/enduser/",
	"/uflow/auth/totp/login",
	"/uflow/auth/totp/device-approve",
	"/uflow/auth/workspace/totp/login",
	"/uflow/auth/workspace/ciba/initiate",
	"/uflow/auth/workspace/ciba/token",
	"/uflow/auth/ciba/initiate",
	"/uflow/auth/ciba/token",
	"/uflow/auth/device/",
	"/uflow/auth/voice/initiate",
	"/uflow/auth/voice/verify",
	"/uflow/auth/voice/token",
	"/uflow/auth/oidc/",
	"/uflow/auth/saml/",
	"/uflow/login",
	"/uflow/register",
	"/uflow/verify-otp",
	"/uflow/resend-otp",
	"/uflow/user/login",
	"/uflow/user/register",
	"/uflow/user/forgot-password",
	"/uflow/user/reset-password",
	"/uflow/user/verify-otp",
	"/uflow/user/resend-otp",
	"/api/v1/auth/",
}

// selectRateLimitConfig determines which rate limit to apply based on path.
// Every route is mounted under /authsec, so the prefix is stripped before
// matching (AS-034: the table used to list /uflow/... paths, which no real
// request path starts with, so the strict limits never applied).
func selectRateLimitConfig(path string) RateLimitConfig {
	rel := strings.TrimPrefix(path, "/authsec")
	for _, p := range ingestRateLimitPaths {
		if rel == p {
			return IngestRateLimit
		}
	}
	if strings.HasPrefix(rel, ingestRateLimitPrefix) {
		return IngestRateLimit
	}
	if strings.HasPrefix(rel, pdpRateLimitPrefix) {
		return PDPRateLimit
	}
	for _, authPath := range authRateLimitPrefixes {
		if strings.HasPrefix(rel, authPath) {
			return AuthRateLimit
		}
	}

	// Admin endpoints
	if strings.HasPrefix(rel, "/api/v1/admin/") || strings.HasPrefix(rel, "/uflow/admin/") {
		return AdminRateLimit
	}

	// Default to general rate limit
	return GeneralRateLimit
}

// StrictAuthRateLimitMiddleware provides stricter rate limiting for sensitive auth operations
// Use this for endpoints like password reset, OTP verification where even 10/min might be too high
func StrictAuthRateLimitMiddleware(limit int, window time.Duration) gin.HandlerFunc {
	return func(c *gin.Context) {
		requestID := c.GetString("request_id")
		clientIP := c.ClientIP()
		path := c.Request.URL.Path

		// Create rate limiter key: IP + path (more granular)
		key := fmt.Sprintf("%s:%s", clientIP, path)

		// Check if request is allowed
		allowed := memStore.checkLimit(key, limit, window)

		if !allowed {
			// Rate limit exceeded
			logrus.WithFields(logrus.Fields{
				"request_id": requestID,
				"client_ip":  clientIP,
				"path":       path,
				"method":     c.Request.Method,
				"limit":      limit,
				"window":     window,
			}).Warn("Strict rate limit exceeded")

			c.JSON(http.StatusTooManyRequests, gin.H{
				"error":   "Rate limit exceeded",
				"message": fmt.Sprintf("Too many attempts. Maximum %d requests per %v allowed. Please try again later.", limit, window),
			})
			c.Abort()
			return
		}

		c.Next()
	}
}

// PerUserRateLimitMiddleware provides per-user rate limiting (requires authentication)
// Use this to limit authenticated users separately from IP-based limits
func PerUserRateLimitMiddleware(limit int, window time.Duration) gin.HandlerFunc {
	return func(c *gin.Context) {
		// Extract user ID from token claims
		userID, exists := c.Get("user_id")
		if !exists {
			// Fall back to IP-based limiting if no user ID
			clientIP := c.ClientIP()
			userID = clientIP
		}

		requestID := c.GetString("request_id")
		path := c.Request.URL.Path

		// Create rate limiter key: user ID
		key := fmt.Sprintf("user:%v", userID)

		// Check if request is allowed
		allowed := memStore.checkLimit(key, limit, window)

		if !allowed {
			// Rate limit exceeded
			logrus.WithFields(logrus.Fields{
				"request_id": requestID,
				"user_id":    userID,
				"path":       path,
				"method":     c.Request.Method,
				"limit":      limit,
				"window":     window,
			}).Warn("Per-user rate limit exceeded")

			c.JSON(http.StatusTooManyRequests, gin.H{
				"error":   "Rate limit exceeded",
				"message": fmt.Sprintf("Too many requests. Maximum %d requests per %v allowed.", limit, window),
			})
			c.Abort()
			return
		}

		c.Next()
	}
}

// ResetRateLimitsForTest clears the in-memory rate-limit counters. Tests share
// one process and one client address, so without this a suite's later tests
// inherit earlier tests' request counts. Never call it outside tests.
func ResetRateLimitsForTest() {
	memStore.mu.Lock()
	memStore.items = make(map[string]*rateLimitEntry)
	memStore.mu.Unlock()
}
