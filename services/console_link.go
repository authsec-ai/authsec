package services

import (
	"os"
	"strings"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/config"
)

// Links carry their workspace (SPEC-authsec-iga-backend.md §5.4 item 4,
// SecOps batch 3 track a4-console). Every absolute console link the backend
// builds -- Slack messages and buttons, e-mail and webhook notices, ticket and
// paging payloads, the SIEM alert payload, an exposure's fix_href, the Slack
// install redirect -- is built here:
//
//	<origin><path>?ws=<workspace_id>
//
// so the console can tell a link to another workspace (it asks the person to
// switch) from a record that is gone (404).
//
// DECISION A4-8 (origin), as amended by F4 (SecOps review fix F4,
// config/console_address.go): the origin is the IGA console's address,
// IGA_UI_ORIGIN -- the ONE console-address setting, validated and normalised
// by config.Console (an origin: no path, query or fragment; https in
// production). Unset or invalid, the origin is BASE_URL as before, so a
// deployment that has not set it keeps today's links (now with ws=).
// DECISION F4-9: BASE_URL's compiled default (config.DefaultBaseURL,
// app.authsec.dev) is never a link origin: with neither variable set there is
// no link ("" -- a dead link reads as a broken product).
// DECISION F4-10 (console-relative paths): builders name today's app routes
// ("/iga/policy"). On the console's own address the "/iga" prefix is
// dropped ("/policy"): the console serves the IGA pages at its root. On the
// BASE_URL fallback (today's app console) the path is kept as it is. One
// rule here, so the origin can switch without dead links.
// A link whose workspace is not known (uuid.Nil: the Slack install callback
// after a failed install) carries no ws.

// IGAUIOriginEnv names the IGA console's origin.
const IGAUIOriginEnv = config.IGAUIOriginEnv

// LegacyConsolePrefix is the IGA pages' prefix in today's app console.
const LegacyConsolePrefix = "/iga"

// ConsoleWorkspaceParam is the query parameter naming the workspace.
const ConsoleWorkspaceParam = "ws"

// ConsoleOrigin returns the origin console links use and where it came from
// ("IGA_UI_ORIGIN", "BASE_URL" or "" when none is configured).
func ConsoleOrigin() (string, string) {
	if ca, ok := config.Console(); ok {
		return ca.Origin, IGAUIOriginEnv
	}
	if config.AppConfig == nil {
		return "", ""
	}
	base := strings.TrimRight(strings.TrimSpace(config.AppConfig.BaseURL), "/")
	if base == "" || (base == config.DefaultBaseURL && strings.TrimSpace(os.Getenv("BASE_URL")) == "") {
		return "", ""
	}
	if !strings.HasPrefix(strings.ToLower(base), "http") {
		base = "https://" + base
	}
	return base, "BASE_URL"
}

// ConsolePath maps an app route to the route on the console the links point
// at (DECISION F4-10): the legacy prefix is dropped on IGA_UI_ORIGIN
// (/iga/policy becomes /policy), the path is unchanged on BASE_URL.
func ConsolePath(source, path string) string {
	if source != IGAUIOriginEnv {
		return path
	}
	if path == LegacyConsolePrefix {
		return "/"
	}
	for _, sep := range []string{"/", "?", "#"} {
		if strings.HasPrefix(path, LegacyConsolePrefix+sep) {
			rest := strings.TrimPrefix(path, LegacyConsolePrefix)
			if sep != "/" {
				rest = "/" + rest
			}
			return rest
		}
	}
	return path
}

// ConsoleLink is the absolute console URL of path (an app route, which may
// carry a query) in workspace ws: origin + console path + ws=<ws>. "" when no
// origin is configured.
func ConsoleLink(ws uuid.UUID, path string) string {
	origin, src := ConsoleOrigin()
	if origin == "" {
		return ""
	}
	return origin + withWorkspaceParam(ws, ConsolePath(src, path))
}

// withWorkspaceParam adds ws=<ws> to path's query (before any fragment);
// uuid.Nil adds nothing.
func withWorkspaceParam(ws uuid.UUID, path string) string {
	if ws == uuid.Nil {
		return path
	}
	frag := ""
	if i := strings.IndexByte(path, '#'); i >= 0 {
		path, frag = path[:i], path[i:]
	}
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
		if strings.HasSuffix(path, "?") || strings.HasSuffix(path, "&") {
			sep = ""
		}
	}
	return path + sep + ConsoleWorkspaceParam + "=" + ws.String() + frag
}

// govConsoleLink is ConsoleLink (the notices' name for it).
func govConsoleLink(ws uuid.UUID, path string) string { return ConsoleLink(ws, path) }

// ConsoleLinksCapabilities is /capabilities' console.links block: where the
// links' origin comes from (never the origin itself: it is configuration).
func ConsoleLinksCapabilities() map[string]any {
	_, src := ConsoleOrigin()
	return map[string]any{"available": src != "", "origin_source": nullable(src),
		"workspace_param": ConsoleWorkspaceParam, "origin_env": IGAUIOriginEnv}
}
