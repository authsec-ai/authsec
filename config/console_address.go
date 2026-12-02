package config

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"strings"

	"golang.org/x/net/idna"
)

/* console_address.go: the IGA console's own address (SPEC-authsec-iga-backend.md
   §5.4, "the IGA console moves to its own address"; SecOps review fix F4).

   ONE setting names it: IGA_UI_ORIGIN, e.g. https://iga.authsec.ai. Everything
   that must know the console's origin reads it from here:

     - console links (services.ConsoleLink: Slack, e-mail, webhooks, fix_href);
     - CORS: the origin is ADDED to CORS_ALLOW_ORIGIN's list (middlewares/cors.go);
     - WebAuthn: passkey ceremonies from the console origin use the app's RP ID
       (see ConsolePasskeyPlan), and /.well-known/webauthn lists the origin;
     - redirect allowlists: the request-host check (middlewares.HostAllowed),
       connector OAuth redirect_after (services.SafeConnectRedirect) and the
       Azure onboarding return origin (services.azureReturnOrigin);
     - reserved workspace names: the console host and its first label.

   Unset (or empty), none of the above changes: links use BASE_URL as before,
   CORS, WebAuthn and the allowlists are exactly today's.

   DECISION F4-1 (one setting, reused): IGA_UI_ORIGIN, which A4 already used for
   links, is the console address. No second variable is introduced.
   DECISION F4-2 (an origin, nothing more): the value is scheme://host[:port],
   a trailing "/" tolerated. A path, query, fragment, credentials or wildcard
   is refused (A4 kept a path for links; a console "at its own address" has
   none, and an origin with a path cannot be a CORS/WebAuthn origin). In
   production the scheme must be https and the host may not be an IP address.
   The host is lowercased and converted to its ASCII (punycode) form; a
   default port (:443 / :80) is dropped, so the value compares equal to the
   Origin header a browser sends.
   DECISION F4-3 (startup): an invalid value stops the process when
   ENVIRONMENT=production; elsewhere it is logged and ignored (treated as
   unset, A4's behaviour). The effective configuration is logged at boot. */

// IGAUIOriginEnv names the IGA console's origin: the single console-address
// setting.
const IGAUIOriginEnv = "IGA_UI_ORIGIN"

// ConsoleAddress is the parsed, normalised IGA console address.
type ConsoleAddress struct {
	// Origin is scheme://host[:port] (ASCII host, no default port, no "/").
	Origin string
	Scheme string
	// Host is the ASCII host name, lowercased, without the port.
	Host string
	// Port is the explicit non-default port, or "".
	Port string
	// Label is the first DNS label of Host ("iga" for iga.authsec.ai).
	Label string
}

var errConsoleUnset = errors.New(IGAUIOriginEnv + " is not set")

// ParseConsoleOrigin validates and normalises an IGA_UI_ORIGIN value.
// production applies the production rules (https only, no IP host).
func ParseConsoleOrigin(raw string, production bool) (ConsoleAddress, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ConsoleAddress{}, errConsoleUnset
	}
	s = strings.TrimSuffix(s, "/")
	u, err := url.Parse(s)
	if err != nil {
		return ConsoleAddress{}, fmt.Errorf("%s is not a URL: %v", IGAUIOriginEnv, err)
	}
	scheme := strings.ToLower(u.Scheme)
	switch {
	case scheme != "https" && scheme != "http":
		return ConsoleAddress{}, fmt.Errorf("%s must be an absolute http(s) URL", IGAUIOriginEnv)
	case u.Opaque != "" || u.Host == "":
		return ConsoleAddress{}, fmt.Errorf("%s must be an absolute URL with a host", IGAUIOriginEnv)
	case u.User != nil:
		return ConsoleAddress{}, fmt.Errorf("%s must not carry credentials", IGAUIOriginEnv)
	case u.Path != "" || u.RawPath != "":
		return ConsoleAddress{}, fmt.Errorf("%s must be an origin without a path", IGAUIOriginEnv)
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(s, "#"):
		return ConsoleAddress{}, fmt.Errorf("%s must not carry a query or fragment", IGAUIOriginEnv)
	case production && scheme != "https":
		return ConsoleAddress{}, fmt.Errorf("%s must use https in production", IGAUIOriginEnv)
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" || strings.ContainsAny(host, "*%_ ") {
		return ConsoleAddress{}, fmt.Errorf("%s has an invalid host", IGAUIOriginEnv)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		ascii, err := idna.Lookup.ToASCII(host)
		if err != nil || ascii == "" {
			return ConsoleAddress{}, fmt.Errorf("%s has an invalid host name", IGAUIOriginEnv)
		}
		host = ascii
	} else if production {
		return ConsoleAddress{}, fmt.Errorf("%s must name a host, not an IP address, in production", IGAUIOriginEnv)
	}
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	hostPort := host
	if ip != nil && strings.Contains(host, ":") {
		hostPort = "[" + host + "]"
	}
	if port != "" {
		hostPort += ":" + port
	}
	label := host
	if ip == nil {
		if i := strings.IndexByte(host, '.'); i >= 0 {
			label = host[:i]
		}
	} else {
		label = ""
	}
	return ConsoleAddress{Origin: scheme + "://" + hostPort, Scheme: scheme, Host: host, Port: port, Label: label}, nil
}

// productionEnvironment reports ENVIRONMENT=production (the loaded config's,
// else the process environment's).
func productionEnvironment() bool {
	env := os.Getenv("ENVIRONMENT")
	if AppConfig != nil && strings.TrimSpace(AppConfig.Environment) != "" {
		env = AppConfig.Environment
	}
	return strings.EqualFold(strings.TrimSpace(env), "production")
}

// Console returns the configured IGA console address; ok is false when
// IGA_UI_ORIGIN is unset or invalid (then nothing console-specific applies).
// It reads the environment on every call (cheap), so tests may change it.
func Console() (ConsoleAddress, bool) {
	raw := os.Getenv(IGAUIOriginEnv)
	if strings.TrimSpace(raw) == "" {
		return ConsoleAddress{}, false
	}
	ca, err := ParseConsoleOrigin(raw, productionEnvironment())
	return ca, err == nil
}

// NormalizeOrigin returns raw as an origin comparable with ConsoleAddress.Origin
// (lowercased scheme and ASCII host, default port dropped), or "" when raw is
// not an http(s) origin. Used to compare a request's Origin header.
func NormalizeOrigin(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" {
		return ""
	}
	ca, err := ParseConsoleOrigin(raw, false)
	if err != nil {
		return ""
	}
	return ca.Origin
}

// IsConsoleOrigin reports whether origin (a request's Origin header) is the
// configured IGA console origin. False when no console is configured.
func IsConsoleOrigin(origin string) bool {
	ca, ok := Console()
	if !ok {
		return false
	}
	n := NormalizeOrigin(origin)
	return n != "" && n == ca.Origin
}

// IsConsoleHost reports whether host (a host name, host:port or URL) is the
// configured console's host. False when no console is configured.
func IsConsoleHost(host string) bool {
	ca, ok := Console()
	if !ok {
		return false
	}
	h := strings.ToLower(strings.TrimSpace(host))
	if strings.Contains(h, "://") {
		if u, err := url.Parse(h); err == nil {
			h = u.Host
		}
	}
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	h = strings.TrimSuffix(strings.Trim(h, "[]"), ".")
	if ascii, err := idna.Lookup.ToASCII(h); err == nil && ascii != "" {
		h = ascii
	}
	return h != "" && h == ca.Host
}

// CheckConsoleAddressAtStartup validates IGA_UI_ORIGIN and logs the effective
// console configuration (no secrets: an origin is configuration). It returns
// an error only for an invalid value in production; the caller stops.
func CheckConsoleAddressAtStartup() error {
	raw := os.Getenv(IGAUIOriginEnv)
	if strings.TrimSpace(raw) == "" {
		log.Printf("[console] %s not set: console links use BASE_URL; no console origin is added to CORS, WebAuthn or the redirect allowlists", IGAUIOriginEnv)
		return nil
	}
	ca, err := ParseConsoleOrigin(raw, productionEnvironment())
	if err != nil {
		if productionEnvironment() {
			return err
		}
		log.Printf("[console] ERROR %v; ignored outside production (treated as unset)", err)
		return nil
	}
	log.Printf("[console] IGA console address %s (from %s): console links, CORS (added to CORS_ALLOW_ORIGIN), redirect allowlists; reserved workspace label %q",
		ca.Origin, IGAUIOriginEnv, ca.Label)
	plan := ConsolePasskeyPlan(ca, AppWebAuthnRPID())
	switch plan.Mode {
	case PasskeysNative:
		log.Printf("[console] passkeys: native; the console origin is within RP ID %q, existing passkeys work there", plan.RPID)
	case PasskeysRelatedOrigins:
		log.Printf("[console] WARNING passkeys: the console host %s is outside RP ID %q, so passkeys are shared through WebAuthn Related Origin Requests: "+
			"%s must answer with this backend's GET /.well-known/webauthn (route it at the ingress), and only browsers that support Related Origins "+
			"(Chrome/Edge 128+, Safari 18+) can use an existing passkey on the console; others fall back to the remaining MFA methods",
			ca.Host, plan.RPID, plan.RelatedOriginsURL)
	default:
		log.Printf("[console] WARNING passkeys: unavailable on the console origin (%s); the app's passkeys keep working on the app origins", plan.Reason)
	}
	return nil
}
