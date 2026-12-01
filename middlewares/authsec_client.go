package middlewares

import (
	"regexp"
	"strings"

	"github.com/gin-gonic/gin"
)

// X-AuthSec-Client names the console that sent a request (SecOps L1, PR #114
// review item 1; SPEC-authsec-iga-backend.md §5.0 and §5.4 item 3).
//
// The new IGA console sends it on every call; today's console sends nothing.
// The backend uses it for one thing: a client that does not name itself is
// never told that a change waiting for a second person was saved (see
// controllers/platform answerPending, DECISION L1-1).
//
// DECISION L1-2: accepted values are "<product>/<version>" with product
// "iga-console" (case-insensitive) and a version of 1-32 characters from
// [0-9A-Za-z._+-] starting with a letter or digit, e.g. "iga-console/1.4.0".
// Anything else -- no header, an unknown product, a malformed value, several
// values -- is read as no header: a client gets the newer answers only by
// naming a product that reads them. The header is a compatibility signal,
// never an authorization input: it changes the shape of an answer, not what
// the caller may do.
const AuthSecClientHeader = "X-AuthSec-Client"

// ClientIGAConsole is the new IGA console's product name.
const ClientIGAConsole = "iga-console"

// authSecClientKey is the gin context key the parsed client is kept under.
const authSecClientKey = "authsec_client"

var clientVersion = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+-]{0,31}$`)

// knownClients are the products whose answers differ from today's console's.
var knownClients = map[string]bool{ClientIGAConsole: true}

// AuthSecClient is the parsed X-AuthSec-Client of a request. The zero value
// is "no (recognised) header": today's console.
type AuthSecClient struct {
	Product string `json:"product"`
	Version string `json:"version"`
}

// Named reports whether the request named a recognised client.
func (a AuthSecClient) Named() bool { return a.Product != "" }

// ReadsPendingAnswers reports whether the client reads a 2xx answer that
// carries pending_change_id / pending_kind as "waiting for a second person"
// (DECISION A4-9). Today's console does not: it treats any 2xx as saved.
func (a AuthSecClient) ReadsPendingAnswers() bool { return a.Product == ClientIGAConsole }

// String is the header form ("" for no client).
func (a AuthSecClient) String() string {
	if !a.Named() {
		return ""
	}
	return a.Product + "/" + a.Version
}

// ParseAuthSecClient parses one X-AuthSec-Client value (DECISION L1-2); ok
// is false for a value that names no recognised client.
func ParseAuthSecClient(v string) (AuthSecClient, bool) {
	v = strings.TrimSpace(v)
	i := strings.IndexByte(v, '/')
	if i <= 0 || len(v) > 64 {
		return AuthSecClient{}, false
	}
	product, version := strings.ToLower(v[:i]), v[i+1:]
	if !knownClients[product] || !clientVersion.MatchString(version) {
		return AuthSecClient{}, false
	}
	return AuthSecClient{Product: product, Version: version}, true
}

// GetAuthSecClient is the request's client: parsed from X-AuthSec-Client
// once and kept on the gin context. A request carrying the header more than
// once names no client.
func GetAuthSecClient(c *gin.Context) AuthSecClient {
	if v, ok := c.Get(authSecClientKey); ok {
		if a, ok := v.(AuthSecClient); ok {
			return a
		}
	}
	var a AuthSecClient
	if c.Request != nil {
		if vals := c.Request.Header.Values(AuthSecClientHeader); len(vals) == 1 {
			a, _ = ParseAuthSecClient(vals[0])
		}
	}
	c.Set(authSecClientKey, a)
	return a
}
