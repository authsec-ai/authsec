package shared

import (
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// The older password reset takes the emailed code in one request and the new
// password in the next. Verifying the code returns a one-time proof that the
// second request must carry, so that only the caller who entered the code can
// set the password. It is the verified otp_entries row's id, which is replaced
// by a new random one at that moment.
//
// Browsers carry it in an HttpOnly cookie. Clients without cookies, and pages
// on another site than the API, send the verify response's reset_token back.

// ResetProofFlow names the reset a proof belongs to.
type ResetProofFlow string

const (
	AdminResetProof   ResetProofFlow = "admin"
	EndUserResetProof ResetProofFlow = "user"
)

const resetProofPath = "/authsec/uflow"

func (f ResetProofFlow) cookie() string { return "authsec_reset_" + string(f) }

func setResetProof(c *gin.Context, f ResetProofFlow, value string, maxAge int) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     f.cookie(),
		Value:    value,
		Path:     resetProofPath,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   c.Request.TLS != nil || strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https"),
		SameSite: http.SameSiteLaxMode,
	})
}

// SetResetProof gives the proof to the browser that entered the code. The code
// itself expires on the server; the cookie only has to outlive it.
func SetResetProof(c *gin.Context, f ResetProofFlow, proof uuid.UUID) {
	setResetProof(c, f, proof.String(), int((30 * time.Minute).Seconds()))
}

// ClearResetProof removes the cookie of a finished reset.
func ClearResetProof(c *gin.Context, f ResetProofFlow) { setResetProof(c, f, "", -1) }

// ResetProof reads the proof from the request's reset_token (token), else from
// the cookie. It is false when there is none.
func ResetProof(c *gin.Context, f ResetProofFlow, token string) (uuid.UUID, bool) {
	if token == "" {
		token, _ = c.Cookie(f.cookie())
	}
	id, err := uuid.Parse(token)
	return id, err == nil && id != uuid.Nil
}
