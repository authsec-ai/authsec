package shared

import (
	"errors"
	"net/http"

	"github.com/authsec-ai/authsec/config"
	"github.com/gin-gonic/gin"
)

// Reserved workspace names (SecOps review fix F4; config/reserved_names.go).

// RespondReservedWorkspaceName answers 409 workspace_name_reserved when err is
// a *config.ReservedWorkspaceNameError and reports whether it answered.
func RespondReservedWorkspaceName(c *gin.Context, err error) bool {
	var re *config.ReservedWorkspaceNameError
	if !errors.As(err, &re) {
		return false
	}
	c.JSON(http.StatusConflict, gin.H{
		"error": "This workspace name is reserved for AuthSec's own addresses. Choose another name.",
		"code":  config.WorkspaceNameReservedCode,
		"name":  re.Name,
	})
	return true
}

// RefuseReservedWorkspaceDomain answers 409 workspace_name_reserved and
// returns true when domain (a workspace domain, bare label or custom domain
// a workspace is created or renamed with) is a system address.
func RefuseReservedWorkspaceDomain(c *gin.Context, domain string) bool {
	return RespondReservedWorkspaceName(c, config.CheckWorkspaceDomain(domain))
}

// RefuseReservedCustomDomain is RefuseReservedWorkspaceDomain for a custom
// domain a workspace registers (also refuses the platform's own hosts).
func RefuseReservedCustomDomain(c *gin.Context, domain string) bool {
	return RespondReservedWorkspaceName(c, config.CheckCustomDomain(domain))
}
