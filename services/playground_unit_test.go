package services

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestPlaygroundPassword(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		pw := playgroundPassword()
		if len(pw) != 16 {
			t.Fatalf("password %q: want 16 chars", pw)
		}
		for _, r := range pw {
			if !strings.ContainsRune(playgroundPasswordAlphabet, r) {
				t.Fatalf("password %q has %q outside the alphabet", pw, r)
			}
		}
		if seen[pw] {
			t.Fatalf("password %q repeated", pw)
		}
		seen[pw] = true
	}
}

func TestPlaygroundRoleScopesGrowWithRole(t *testing.T) {
	prev := 0
	for _, r := range PlaygroundRoles {
		n := len(PlaygroundRoleScopes(r))
		if n <= prev {
			t.Fatalf("role %s grants %d scopes, want more than the role before it (%d)", r, n, prev)
		}
		prev = n
	}
	if got := PlaygroundRoleScopes("admin"); len(got) != len(PlaygroundScopes) {
		t.Fatalf("admin grants %v, want every scope", got)
	}
}

func TestPlaygroundToolsUseKnownScopes(t *testing.T) {
	known := map[string]bool{}
	for _, s := range PlaygroundScopes {
		known[s.Scope] = true
	}
	for _, tool := range PlaygroundTools {
		if !known[tool.Scope] {
			t.Fatalf("tool %s needs unknown scope %s", tool.Name, tool.Scope)
		}
	}
}

func TestPlaygroundNames(t *testing.T) {
	if got := playgroundEmail(PlaygroundSam); got != "sam@playground.invalid" {
		t.Fatalf("email = %s", got)
	}
	id := uuid.MustParse("11111111-2222-3333-4444-555555555555")
	if got := playgroundRoleName(id, "viewer"); got != "rs-11111111-2222-3333-4444-555555555555:viewer" {
		t.Fatalf("role name = %s", got)
	}
}

func TestMaskAndDecodeToken(t *testing.T) {
	if maskToken("short") != "…" {
		t.Fatal("short tokens must be fully masked")
	}
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	tok := enc(`{"alg":"ES256","typ":"oauth-id-jag+jwt"}`) + "." + enc(`{"sub":"u1","scope":"notes:read"}`) + ".sig"
	if m := maskToken(tok); strings.Contains(m, enc(`{"sub":"u1","scope":"notes:read"}`)) {
		t.Fatalf("mask leaks the payload: %s", m)
	}
	h, c := decodeJWT(tok)
	if h["typ"] != "oauth-id-jag+jwt" || c["scope"] != "notes:read" {
		t.Fatalf("decode: header=%v claims=%v", h, c)
	}
	if h, c := decodeJWT("not-a-jwt"); h != nil || c != nil {
		t.Fatal("garbage must decode to nil")
	}
}
