package routes

import (
	"net/http"

	"github.com/authsec-ai/authsec/config"
	"github.com/gin-gonic/gin"
)

// WebAuthnRelatedOrigins serves GET /.well-known/webauthn: {"origins":
// [<IGA console origin>]} when a console is configured and passkeys can work
// there, 404 otherwise (config.RelatedOriginsDocument). Public and
// credential-free, as the browser fetches it.
func WebAuthnRelatedOrigins(c *gin.Context) {
	doc, ok := config.RelatedOriginsDocument()
	if !ok {
		c.Status(http.StatusNotFound)
		return
	}
	c.Header("Cache-Control", "public, max-age=300")
	c.JSON(http.StatusOK, doc)
}
