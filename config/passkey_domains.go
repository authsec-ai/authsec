package config

import (
	"net"
	"net/url"
	"os"
	"strings"

	"github.com/go-webauthn/webauthn/webauthn"
)

/* passkey_domains.go: which RP ID a passkey ceremony uses, in one place
   (SecOps review fix F4, "passkey domains").

   Before F4 the hosted domains were typed three times (ValidateSubdomainOrigin,
   SetupWebAuthn and the SMS handler's extractRPIDFromOrigin). They are now the
   two tables below. Their CONTENT is unchanged on purpose: a passkey is bound
   to the RP ID it was registered under, and these tables decide that RP ID for
   every existing passkey. Changing them would lock people out.

   The IGA console adds one origin (IGA_UI_ORIGIN, console_address.go). A
   console ceremony always uses the APP's RP ID -- the one WEBAUTHN_ORIGIN
   derives -- so existing passkeys work there and a passkey made on the
   console works in the app:

     DECISION F4-4 (passkeys on the console):
       - console host == RP ID or a subdomain of it: "native"; the browser
         allows the RP ID for the console origin as it is;
       - otherwise (another registrable domain, or a sibling host such as
         iga.authsec.ai beside app.authsec.ai): "related_origins"; the backend
         serves GET /.well-known/webauthn {"origins":[<console origin>]} and the
         ingress must answer https://<RP ID>/.well-known/webauthn with it
         (WebAuthn Level 3 Related Origin Requests). Startup logs a WARNING
         naming that URL and the browser support. The process is NOT refused:
         every other MFA method keeps working and the app is unaffected;
       - "unavailable" when no usable RP ID can be had (an IP address or
         localhost RP ID outside localhost, an IP console host): console
         ceremonies are refused as any unknown origin is today.
     The RP ID itself is never changed (WEBAUTHN_RP_ID / WEBAUTHN_ORIGIN keep
     deciding it), so existing passkeys keep working. */

// HostedPasskeyDomains are the hosted base domains whose host and subdomains
// are accepted as WebAuthn origins (with TENANT_DOMAIN_SUFFIX).
var HostedPasskeyDomains = []string{"app.authsec.dev", "stage.authsec.dev", "dev.authsec.dev", "app.authsec.ai", "stage.authsec.ai", "dev.authsec.ai"}

// rpIDBaseDomains are the hosted base domains a ceremony's RP ID collapses
// to (in this order, by substring, as before F4). Any other origin uses its
// own host as the RP ID.
var rpIDBaseDomains = []string{"app.authsec.dev", "stage.authsec.dev", "dev.authsec.dev", "app.authsec.ai"}

// DeriveRPID is the RP ID a ceremony from origin uses: a hosted base domain
// when the origin's host names one, else the origin's host. rpID is returned
// unchanged when origin is not a URL.
func DeriveRPID(rpID, origin string) string {
	originURL, err := url.Parse(origin)
	if err != nil {
		return rpID
	}
	originHost := strings.ToLower(originURL.Host)
	if idx := strings.Index(originHost, ":"); idx != -1 {
		originHost = originHost[:idx]
	}
	for _, d := range rpIDBaseDomains {
		if strings.Contains(originHost, d) {
			return d
		}
	}
	return originHost
}

// AppWebAuthnOrigin is the app's configured WebAuthn origin (WEBAUTHN_ORIGIN).
func AppWebAuthnOrigin() string {
	if o := strings.TrimSpace(os.Getenv("WEBAUTHN_ORIGIN")); o != "" {
		return o
	}
	return "http://localhost:3000"
}

// AppWebAuthnRPID is the app's RP ID: what SetupWebAuthn derives from
// WEBAUTHN_RP_ID and WEBAUTHN_ORIGIN at startup.
func AppWebAuthnRPID() string {
	rp := os.Getenv("WEBAUTHN_RP_ID")
	if strings.TrimSpace(rp) == "" {
		rp = "localhost"
	}
	return DeriveRPID(NormalizeRPID(rp), AppWebAuthnOrigin())
}

// Passkey modes of the console origin (DECISION F4-4).
const (
	PasskeysNative         = "native"
	PasskeysRelatedOrigins = "related_origins"
	PasskeysUnavailable    = "unavailable"
)

// ConsolePasskeys is how passkeys work on the console origin.
type ConsolePasskeys struct {
	Mode string `json:"mode"`
	// RPID is the RP ID console ceremonies use (the app's).
	RPID string `json:"rp_id"`
	// RelatedOriginsURL is where the browser looks for the console origin
	// (related_origins only).
	RelatedOriginsURL string `json:"related_origins_url,omitempty"`
	Reason            string `json:"reason,omitempty"`
}

func isLocalName(h string) bool {
	return h == "localhost" || strings.HasSuffix(h, ".localhost")
}

// ConsolePasskeyPlan decides the console origin's passkey mode against the
// app's RP ID.
func ConsolePasskeyPlan(ca ConsoleAddress, appRPID string) ConsolePasskeys {
	rp := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(appRPID)), ".")
	out := ConsolePasskeys{RPID: rp}
	switch {
	case rp == "":
		out.Mode, out.Reason = PasskeysUnavailable, "no RP ID is configured (WEBAUTHN_RP_ID / WEBAUTHN_ORIGIN)"
		return out
	case net.ParseIP(ca.Host) != nil:
		out.Mode, out.Reason = PasskeysUnavailable, "the console host is an IP address; WebAuthn needs a domain"
		return out
	case net.ParseIP(rp) != nil:
		out.Mode, out.Reason = PasskeysUnavailable, "the app's RP ID is an IP address"
		return out
	}
	if ca.Host == rp || strings.HasSuffix(ca.Host, "."+rp) {
		out.Mode = PasskeysNative
		return out
	}
	if isLocalName(rp) {
		out.Mode, out.Reason = PasskeysUnavailable, "the app's RP ID is localhost and the console is not under it"
		return out
	}
	out.Mode, out.RelatedOriginsURL = PasskeysRelatedOrigins, "https://"+rp+"/.well-known/webauthn"
	return out
}

// ConsolePasskeyState is the console's passkey plan, or ok=false when no
// console is configured.
func ConsolePasskeyState() (ConsolePasskeys, bool) {
	ca, ok := Console()
	if !ok {
		return ConsolePasskeys{}, false
	}
	return ConsolePasskeyPlan(ca, AppWebAuthnRPID()), true
}

// ConsoleWebAuthnFor returns the WebAuthn instance for a ceremony whose
// Origin header is the console origin: the app's RP ID, the console origin as
// the one accepted origin. ok is false for any other origin, when no console
// is configured, or when passkeys are unavailable on it (the caller then
// validates the origin as before).
func ConsoleWebAuthnFor(requestOrigin, rpName string) (*webauthn.WebAuthn, bool) {
	ca, ok := Console()
	if !ok || NormalizeOrigin(requestOrigin) != ca.Origin {
		return nil, false
	}
	plan := ConsolePasskeyPlan(ca, AppWebAuthnRPID())
	if plan.Mode == PasskeysUnavailable {
		return nil, false
	}
	return buildWebAuthn(rpName, plan.RPID, []string{ca.Origin}), true
}

// ConsoleRPIDFor is the RP ID a ceremony from origin uses when origin is the
// console origin with passkeys available ("" otherwise).
func ConsoleRPIDFor(origin string) string {
	ca, ok := Console()
	if !ok || NormalizeOrigin(origin) != ca.Origin {
		return ""
	}
	plan := ConsolePasskeyPlan(ca, AppWebAuthnRPID())
	if plan.Mode == PasskeysUnavailable {
		return ""
	}
	return plan.RPID
}

// RelatedOriginsDocument is the body of GET /.well-known/webauthn: the
// origins that may use the app's RP ID besides its own (the console). ok is
// false when there is nothing to serve (no console, or passkeys unavailable).
func RelatedOriginsDocument() (map[string][]string, bool) {
	ca, ok := Console()
	if !ok {
		return nil, false
	}
	if ConsolePasskeyPlan(ca, AppWebAuthnRPID()).Mode == PasskeysUnavailable {
		return nil, false
	}
	return map[string][]string{"origins": {ca.Origin}}, true
}
