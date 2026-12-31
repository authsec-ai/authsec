package config

import (
	"errors"
	"strings"
	"testing"
)

// SecOps review fix F4: the console address, its passkeys and reserved
// workspace names.

func f4Env(t *testing.T, console, env string) {
	t.Helper()
	prev := AppConfig
	AppConfig = &Config{Environment: env, WorkspaceDomainSuffix: "app.authsec.test",
		BaseURL: "https://app.authsec.test", UIOrigin: "https://app.authsec.test"}
	t.Cleanup(func() { AppConfig = prev })
	t.Setenv("ENVIRONMENT", env)
	t.Setenv(IGAUIOriginEnv, console)
	t.Setenv(ReservedWorkspaceNamesEnv, "")
	t.Setenv("WEBAUTHN_RP_ID", "app.authsec.ai")
	t.Setenv("WEBAUTHN_ORIGIN", "https://app.authsec.ai")
}

func TestF4ParseConsoleOrigin(t *testing.T) {
	good := map[string]ConsoleAddress{
		"https://iga.authsec.ai":      {Origin: "https://iga.authsec.ai", Scheme: "https", Host: "iga.authsec.ai", Label: "iga"},
		"https://IGA.AuthSec.ai/":     {Origin: "https://iga.authsec.ai", Scheme: "https", Host: "iga.authsec.ai", Label: "iga"},
		"https://iga.authsec.ai:443":  {Origin: "https://iga.authsec.ai", Scheme: "https", Host: "iga.authsec.ai", Label: "iga"},
		"https://iga.authsec.ai:8443": {Origin: "https://iga.authsec.ai:8443", Scheme: "https", Host: "iga.authsec.ai", Port: "8443", Label: "iga"},
		"https://bücher.example":      {Origin: "https://xn--bcher-kva.example", Scheme: "https", Host: "xn--bcher-kva.example", Label: "xn--bcher-kva"},
	}
	for in, want := range good {
		got, err := ParseConsoleOrigin(in, true)
		if err != nil || got != want {
			t.Errorf("%q: %+v %v, want %+v", in, got, err, want)
		}
	}
	for _, bad := range []string{"iga.authsec.ai", "ftp://iga.test", "https://iga.test/console", "https://iga.test/?x=1",
		"https://iga.test#f", "https://u:p@iga.test", "https://*.iga.test", "http://iga.test", "https://10.0.0.1", "https://"} {
		if _, err := ParseConsoleOrigin(bad, true); err == nil {
			t.Errorf("%q accepted in production", bad)
		}
	}
	// Outside production http and an IP are allowed (local development).
	if got, err := ParseConsoleOrigin("http://localhost:5173", false); err != nil || got.Origin != "http://localhost:5173" {
		t.Errorf("dev: %+v %v", got, err)
	}
	if _, err := ParseConsoleOrigin("", true); err == nil {
		t.Error("empty must not parse")
	}
}

// Unset: nothing console-specific; invalid: refused at startup in
// production only, ignored elsewhere.
func TestF4ConsoleStartupAndUnset(t *testing.T) {
	f4Env(t, "", "production")
	if _, ok := Console(); ok {
		t.Fatal("unset console reported")
	}
	if IsConsoleOrigin("https://iga.authsec.ai") || IsConsoleHost("iga.authsec.ai") {
		t.Fatal("unset console matched")
	}
	if err := CheckConsoleAddressAtStartup(); err != nil {
		t.Fatal(err)
	}
	if _, ok := RelatedOriginsDocument(); ok {
		t.Fatal("no well-known document without a console")
	}
	t.Setenv(IGAUIOriginEnv, "http://iga.authsec.ai")
	if err := CheckConsoleAddressAtStartup(); err == nil {
		t.Fatal("http console accepted in production")
	}
	t.Setenv("ENVIRONMENT", "development")
	AppConfig.Environment = "development"
	if err := CheckConsoleAddressAtStartup(); err != nil {
		t.Fatalf("outside production an invalid value is ignored: %v", err)
	}
	t.Setenv(IGAUIOriginEnv, "https://iga.authsec.ai/console")
	if _, ok := Console(); ok {
		t.Fatal("a console with a path is not a console")
	}
}

func TestF4ConsoleOriginAndHostMatch(t *testing.T) {
	f4Env(t, "https://iga.authsec.ai", "production")
	for _, o := range []string{"https://iga.authsec.ai", "https://IGA.authsec.ai", "https://iga.authsec.ai:443"} {
		if !IsConsoleOrigin(o) {
			t.Errorf("%q not the console origin", o)
		}
	}
	for _, o := range []string{"http://iga.authsec.ai", "https://iga.authsec.ai.evil.test", "https://x.iga.authsec.ai", "null", ""} {
		if IsConsoleOrigin(o) {
			t.Errorf("%q matched the console origin", o)
		}
	}
	if !IsConsoleHost("iga.authsec.ai:443") || !IsConsoleHost("https://IGA.authsec.ai/x") || IsConsoleHost("app.authsec.ai") {
		t.Error("host match")
	}
}

// DECISION F4-4: the console uses the app's RP ID; native under it,
// related origins beside it, unavailable for IP or localhost RP IDs.
func TestF4ConsolePasskeyPlan(t *testing.T) {
	ca := func(o string) ConsoleAddress {
		c, err := ParseConsoleOrigin(o, false)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	cases := []struct {
		console, rp, mode string
	}{
		{"https://iga.app.authsec.ai", "app.authsec.ai", PasskeysNative},
		{"https://app.authsec.ai", "app.authsec.ai", PasskeysNative},
		{"https://iga.authsec.ai", "app.authsec.ai", PasskeysRelatedOrigins},
		{"https://console.example.com", "app.authsec.ai", PasskeysRelatedOrigins},
		{"https://iga.authsec.ai", "", PasskeysUnavailable},
		{"https://iga.authsec.ai", "10.0.0.1", PasskeysUnavailable},
		{"http://127.0.0.1:5173", "localhost", PasskeysUnavailable},
		{"http://iga.localhost:5173", "localhost", PasskeysNative},
		{"https://iga.authsec.ai", "localhost", PasskeysUnavailable},
	}
	for _, c := range cases {
		p := ConsolePasskeyPlan(ca(c.console), c.rp)
		if p.Mode != c.mode {
			t.Errorf("%s / %q: %s, want %s (%s)", c.console, c.rp, p.Mode, c.mode, p.Reason)
		}
		if c.mode == PasskeysRelatedOrigins && p.RelatedOriginsURL != "https://"+c.rp+"/.well-known/webauthn" {
			t.Errorf("%s: related origins URL %q", c.console, p.RelatedOriginsURL)
		}
	}
}

// Origin acceptance: the console origin gets the app's RP ID (unchanged:
// existing passkeys keep working) and only its own origin; any other origin
// is left to the existing validation.
func TestF4ConsoleWebAuthnOrigins(t *testing.T) {
	f4Env(t, "https://iga.authsec.ai", "production")
	if got := AppWebAuthnRPID(); got != "app.authsec.ai" {
		t.Fatalf("app RP ID %q", got)
	}
	wa, ok := ConsoleWebAuthnFor("https://iga.authsec.ai", "AuthSec")
	if !ok {
		t.Fatal("console origin refused")
	}
	if wa.Config.RPID != "app.authsec.ai" || len(wa.Config.RPOrigins) != 1 || wa.Config.RPOrigins[0] != "https://iga.authsec.ai" {
		t.Fatalf("config %q %v", wa.Config.RPID, wa.Config.RPOrigins)
	}
	for _, o := range []string{"https://evil.test", "https://iga.authsec.ai.evil.test", "http://iga.authsec.ai", ""} {
		if _, ok := ConsoleWebAuthnFor(o, "AuthSec"); ok {
			t.Errorf("%q accepted as the console", o)
		}
		if ConsoleRPIDFor(o) != "" {
			t.Errorf("%q has a console RP ID", o)
		}
	}
	if ConsoleRPIDFor("https://iga.authsec.ai") != "app.authsec.ai" {
		t.Error("console RP ID")
	}
	doc, ok := RelatedOriginsDocument()
	if !ok || len(doc["origins"]) != 1 || doc["origins"][0] != "https://iga.authsec.ai" {
		t.Fatalf("well-known %v %v", doc, ok)
	}
	// The app's own RP IDs are unchanged by F4.
	for origin, want := range map[string]string{
		"https://acme.app.authsec.ai": "app.authsec.ai", "https://app.authsec.dev": "app.authsec.dev",
		"https://x.dev.authsec.dev": "dev.authsec.dev", "https://acme.stage.authsec.ai": "acme.stage.authsec.ai",
		"https://login.acme.com:8443": "login.acme.com",
	} {
		if got := DeriveRPID("ignored", origin); got != want {
			t.Errorf("DeriveRPID(%q) = %q, want %q", origin, got, want)
		}
	}
	// Unavailable: the console origin is not given passkeys.
	t.Setenv("WEBAUTHN_RP_ID", "10.0.0.5")
	t.Setenv("WEBAUTHN_ORIGIN", "https://10.0.0.5")
	if _, ok := ConsoleWebAuthnFor("https://iga.authsec.ai", "AuthSec"); ok {
		t.Fatal("console passkeys with an IP RP ID")
	}
}

func TestF4ReservedWorkspaceNames(t *testing.T) {
	f4Env(t, "https://console-x.authsec.ai", "production")
	t.Setenv(ReservedWorkspaceNamesEnv, " Acme-Internal ,")
	refused := []string{
		"api", "API", "api.app.authsec.test", "https://Login.app.authsec.test:443/", "console-x", // the console's label
		"acme-internal",                                                               // RESERVED_WORKSPACE_NAMES
		"аpi",                                                                         // Cyrillic a
		"xn--pi-6kc",                                                                  // punycode of the same
		"ａｐｉ",                                                                         // full-width
		"adm1n", "l0gin", "rnail", "www.foo.app.authsec.test", "console-x.authsec.ai", // console host itself
		"ApI.app.authsec.test",
	}
	for _, n := range refused {
		err := CheckWorkspaceDomain(n)
		var re *ReservedWorkspaceNameError
		if !errors.As(err, &re) {
			t.Errorf("%q not refused (%v)", n, err)
			continue
		}
		if !strings.Contains(err.Error(), WorkspaceNameReservedCode) {
			t.Errorf("%q: %v", n, err)
		}
	}
	allowed := []string{"acme", "acme.app.authsec.test", "apix", "my-api", "app.authsec.test", // the bare suffix (single-node bootstrap)
		"login.acme.com", "api.customer.example", ""}
	for _, n := range allowed {
		if err := CheckWorkspaceDomain(n); err != nil {
			t.Errorf("%q refused: %v", n, err)
		}
	}
	// Custom domains: the platform's own hosts and the suffix are refused too.
	for _, d := range []string{"app.authsec.test", "console-x.authsec.ai", "api.app.authsec.test"} {
		if CheckCustomDomain(d) == nil {
			t.Errorf("custom domain %q accepted", d)
		}
	}
	if err := CheckCustomDomain("login.acme.com"); err != nil {
		t.Errorf("customer domain refused: %v", err)
	}
	// The list: data + env + console label, no duplicates.
	labels := ReservedWorkspaceLabels()
	has := map[string]bool{}
	for _, l := range labels {
		if has[l] {
			t.Errorf("duplicate %q", l)
		}
		has[l] = true
	}
	for _, want := range []string{"app", "api", "www", "admin", "iga", "auth", "login", "console", "static", "cdn", "mail",
		"status", "docs", "platform", "support", "security", "console-x", "acme-internal"} {
		if !has[want] {
			t.Errorf("%q not reserved", want)
		}
	}
	// Without a console its label is not added.
	t.Setenv(IGAUIOriginEnv, "")
	if CheckWorkspaceDomain("console-x") != nil {
		t.Error("console label reserved without a console")
	}
}
