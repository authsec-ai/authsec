package platform

import (
	"regexp"
	"strings"

	"github.com/gin-gonic/gin"
)

// X-AuthSec-Client names the console that sent a request
// (SPEC-authsec-iga-backend.md §5.0): the new IGA console sends
// "iga-console/<version>"; today's console sends nothing.
//
// MERGE NOTE (N4): SecOps L1 (branch secops/l1-console-compat) adds the
// shared helper middlewares.GetAuthSecClient and puts X-AuthSec-Client in
// the CORS allowed headers. This branch does not have it, so this file reads
// the header with the same rules (DECISION L1-2: one value, product
// "iga-console" case-insensitive, a version of 1-32 [0-9A-Za-z._+-] starting
// with a letter or digit; anything else is no client). When both land,
// isNewIGAConsole becomes
//
//	middlewares.GetAuthSecClient(c).Product == middlewares.ClientIGAConsole
//
// and this file is deleted. The header is a compatibility signal, never an
// authorization input.

const authSecClientHeader = "X-AuthSec-Client"

var n4ClientVersion = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+-]{0,31}$`)

// isNewIGAConsole reports whether the request names the new IGA console.
func isNewIGAConsole(c *gin.Context) bool {
	if c == nil || c.Request == nil {
		return false
	}
	vals := c.Request.Header.Values(authSecClientHeader)
	if len(vals) != 1 {
		return false
	}
	v := strings.TrimSpace(vals[0])
	i := strings.IndexByte(v, '/')
	if i <= 0 || len(v) > 64 {
		return false
	}
	return strings.EqualFold(v[:i], "iga-console") && n4ClientVersion.MatchString(v[i+1:])
}
