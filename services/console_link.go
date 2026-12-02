package services

import (
	"net/url"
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
// DECISION A4-8 (origin): the origin is IGA_UI_ORIGIN, the IGA console's own
// address, when it is set to an absolute http(s) URL (a path on it is kept,
// a trailing slash dropped). Unset (or not a URL), the origin is BASE_URL as
// before (config.AppConfig.BaseURL, default https://app.authsec.dev), so a
// deployment that has not set the new variable keeps today's links, now with
// ws=. Neither set: no link ("" -- a dead link reads as a broken product).
// A link whose workspace is not known (uuid.Nil: the Slack install callback
// after a failed install) carries no ws.

// IGAUIOriginEnv names the IGA console's origin.
const IGAUIOriginEnv = "IGA_UI_ORIGIN"

// ConsoleWorkspaceParam is the query parameter naming the workspace.
const ConsoleWorkspaceParam = "ws"

// ConsoleOrigin returns the origin console links use and where it came from
// ("IGA_UI_ORIGIN", "BASE_URL" or "" when none is configured).
func ConsoleOrigin() (string, string) {
	if o := strings.TrimRight(strings.TrimSpace(os.Getenv(IGAUIOriginEnv)), "/"); o != "" {
		if u, err := url.Parse(o); err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" &&
			u.RawQuery == "" && u.Fragment == "" {
			return o, IGAUIOriginEnv
		}
	}
	if config.AppConfig == nil {
		return "", ""
	}
	base := strings.TrimRight(strings.TrimSpace(config.AppConfig.BaseURL), "/")
	if base == "" {
		return "", ""
	}
	if !strings.HasPrefix(strings.ToLower(base), "http") {
		base = "https://" + base
	}
	return base, "BASE_URL"
}

// ConsoleLink is the absolute console URL of path (which may carry a query)
// in workspace ws: origin + path + ws=<ws>. "" when no origin is configured.
func ConsoleLink(ws uuid.UUID, path string) string {
	origin, _ := ConsoleOrigin()
	if origin == "" {
		return ""
	}
	return origin + withWorkspaceParam(ws, path)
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
