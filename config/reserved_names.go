package config

import (
	_ "embed"
	"fmt"
	"net"
	"net/url"
	"os"
	"sort"
	"strings"

	"golang.org/x/net/idna"
)

/* reserved_names.go: workspace names that collide with the platform's own
   addresses (SecOps review fix F4, "reserved workspace names").

   A workspace's name in an address is the label it takes under
   TENANT_DOMAIN_SUFFIX (acme -> acme.app.authsec.ai, workspaces.slug is that
   label). A workspace called "api", "login" or the console's own label would
   be served at an address people read as AuthSec's, so creation and rename
   refuse it with 409 workspace_name_reserved.

   DECISION F4-5 (the list): reserved_workspace_names.txt (embedded data) +
   RESERVED_WORKSPACE_NAMES (comma separated, additive) + the IGA console
   host's first label. The list can only grow by configuration, never shrink:
   a deployment cannot un-reserve "api".
   DECISION F4-6 (what is checked): the workspace's address -- every label in
   front of TENANT_DOMAIN_SUFFIX, or a bare label. A full custom domain
   (login.acme.com) is the customer's own name space and only its host is
   checked: the console host and the platform's own hosts are refused there.
   The display name (workspaces.name, "First Last") is not an address and is
   not checked. The bare suffix itself stays allowed (single-node bootstrap
   names the workspace after it).
   DECISION F4-7 (matching): case-insensitive, after UTS #46 mapping
   (full-width, punycode "xn--" decoded) and a look-alike fold: Cyrillic and
   Greek letters that look Latin map to Latin, 0 -> o, 1/i/l/| -> l,
   "rn" -> m, "vv" -> w. Two names match when their folded forms are equal.
   This over-blocks a few near-identical names on purpose ("mall" folds like
   "mail"); a look-alike of a system address is exactly what must not exist.
   DECISION F4-8 (status): 409 Conflict, code workspace_name_reserved: the
   name is well formed, it conflicts with an address already in use. */

//go:embed reserved_workspace_names.txt
var reservedWorkspaceNamesData string

// ReservedWorkspaceNamesEnv adds reserved names (comma separated).
const ReservedWorkspaceNamesEnv = "RESERVED_WORKSPACE_NAMES"

// WorkspaceNameReservedCode is the error code of a refused reserved name.
const WorkspaceNameReservedCode = "workspace_name_reserved"

// ReservedWorkspaceNameError is a workspace name or domain refused because
// it is a system address.
type ReservedWorkspaceNameError struct {
	// Name is the label (or host) that was refused, as given.
	Name string
	// Reserved is the reserved entry it matched.
	Reserved string
	// Reason says which kind of address it collides with.
	Reason string
}

func (e *ReservedWorkspaceNameError) Error() string {
	return fmt.Sprintf("%s: %q is reserved (%s); choose another workspace name", WorkspaceNameReservedCode, e.Name, e.Reason)
}

// ReservedWorkspaceLabels is the running reserved list: the built-in file,
// RESERVED_WORKSPACE_NAMES and the console's first label, lowercased, sorted,
// without duplicates.
func ReservedWorkspaceLabels() []string {
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" && !seen[s] {
			seen[s] = true
		}
	}
	for _, line := range strings.Split(reservedWorkspaceNamesData, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		add(line)
	}
	for _, s := range strings.Split(os.Getenv(ReservedWorkspaceNamesEnv), ",") {
		add(s)
	}
	if ca, ok := Console(); ok && ca.Label != "" {
		add(ca.Label)
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// confusables folds letters that look like Latin ones onto them (Cyrillic,
// Greek and a few others commonly used in look-alike domains).
var confusables = map[rune]rune{
	// Cyrillic
	'а': 'a', 'в': 'b', 'с': 'c', 'ԁ': 'd', 'е': 'e', 'ё': 'e', 'һ': 'h', 'і': 'i', 'ї': 'i', 'ј': 'j',
	'к': 'k', 'ӏ': 'l', 'м': 'm', 'н': 'h', 'о': 'o', 'р': 'p', 'ԛ': 'q', 'г': 'r', 'ѕ': 's', 'т': 't',
	'у': 'y', 'ү': 'y', 'х': 'x', 'ԝ': 'w', 'ь': 'b', 'п': 'n', 'л': 'n',
	// Greek
	'α': 'a', 'β': 'b', 'ϲ': 'c', 'δ': 'd', 'ε': 'e', 'η': 'n', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o',
	'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x', 'γ': 'y', 'ω': 'w', 'μ': 'u',
	// Latin look-alikes
	'ı': 'i', 'ɩ': 'i', 'ɑ': 'a', 'ɡ': 'g', 'ℓ': 'l', 'ǀ': 'l', 'ո': 'n', 'ս': 'u', 'օ': 'o', 'ց': 'g',
	'à': 'a', 'á': 'a', 'â': 'a', 'ã': 'a', 'ä': 'a', 'å': 'a', 'è': 'e', 'é': 'e', 'ê': 'e', 'ë': 'e',
	'ì': 'i', 'í': 'i', 'î': 'i', 'ï': 'i', 'ò': 'o', 'ó': 'o', 'ô': 'o', 'õ': 'o', 'ö': 'o', 'ø': 'o',
	'ù': 'u', 'ú': 'u', 'û': 'u', 'ü': 'u', 'ç': 'c', 'ñ': 'n', 'ý': 'y', 'ÿ': 'y',
}

// ReservedSkeleton is a label's look-alike fold (DECISION F4-7).
func ReservedSkeleton(label string) string {
	l := strings.ToLower(strings.TrimSpace(label))
	if a, err := idna.Lookup.ToASCII(l); err == nil && a != "" {
		if u, err := idna.Lookup.ToUnicode(a); err == nil && u != "" {
			l = u
		}
	}
	var b strings.Builder
	for _, r := range strings.ToLower(l) {
		if m, ok := confusables[r]; ok {
			r = m
		}
		switch r {
		case '0':
			r = 'o'
		case '1', 'i', '|', '!':
			r = 'l'
		}
		b.WriteRune(r)
	}
	s := b.String()
	s = strings.ReplaceAll(s, "rn", "m")
	s = strings.ReplaceAll(s, "vv", "w")
	return s
}

// ReservedWorkspaceLabel reports the reserved entry label matches, if any.
func ReservedWorkspaceLabel(label string) (string, bool) {
	sk := ReservedSkeleton(label)
	if sk == "" {
		return "", false
	}
	for _, r := range ReservedWorkspaceLabels() {
		if ReservedSkeleton(r) == sk {
			return r, true
		}
	}
	return "", false
}

// reservedHost is raw as a lowercased host: scheme, path and port dropped,
// trailing dots trimmed.
func reservedHost(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	return strings.Trim(h, ".")
}

func workspaceSuffix() string {
	if AppConfig == nil {
		return strings.Trim(strings.ToLower(strings.TrimSpace(os.Getenv("TENANT_DOMAIN_SUFFIX"))), ".")
	}
	return strings.Trim(strings.ToLower(strings.TrimSpace(AppConfig.WorkspaceDomainSuffix)), ".")
}

// CheckWorkspaceDomain refuses a workspace address that is a system address
// (DECISION F4-6): raw is the workspace domain as stored
// ("acme.app.authsec.ai"), a bare label ("acme") or a custom domain. nil when
// it may be used; a *ReservedWorkspaceNameError otherwise.
func CheckWorkspaceDomain(raw string) error {
	host := reservedHost(raw)
	if host == "" {
		return nil
	}
	if IsConsoleHost(host) {
		return &ReservedWorkspaceNameError{Name: host, Reserved: host, Reason: "the IGA console's address"}
	}
	suffix := workspaceSuffix()
	var labels []string
	switch {
	case suffix != "" && host == suffix:
		return nil
	case suffix != "" && strings.HasSuffix(host, "."+suffix):
		labels = strings.Split(strings.TrimSuffix(host, "."+suffix), ".")
	case !strings.Contains(host, "."):
		labels = []string{host}
	default:
		return nil // a custom domain: the customer's own name space
	}
	for _, l := range labels {
		if r, ok := ReservedWorkspaceLabel(l); ok {
			return &ReservedWorkspaceNameError{Name: l, Reserved: r, Reason: "a system address"}
		}
	}
	return nil
}

// CheckCustomDomain refuses a custom domain a workspace may not claim: the
// console host, the workspace suffix itself and the platform's own hosts
// (BASE_URL, the UI origin, the OAuth issuer), and a reserved label under the
// workspace suffix.
func CheckCustomDomain(raw string) error {
	host := reservedHost(raw)
	if host == "" {
		return nil
	}
	if a, err := idna.Lookup.ToASCII(host); err == nil && a != "" {
		host = a
	}
	if suffix := workspaceSuffix(); suffix != "" && host == suffix {
		return &ReservedWorkspaceNameError{Name: host, Reserved: host, Reason: "the workspace domain suffix"}
	}
	if AppConfig != nil {
		for _, u := range []string{AppConfig.BaseURL, AppConfig.UIOrigin, AppConfig.OAuthBaseURL()} {
			if p, err := url.Parse(strings.TrimSpace(u)); err == nil && p.Hostname() != "" && strings.EqualFold(p.Hostname(), host) {
				return &ReservedWorkspaceNameError{Name: host, Reserved: host, Reason: "a platform address"}
			}
		}
	}
	return CheckWorkspaceDomain(host)
}
