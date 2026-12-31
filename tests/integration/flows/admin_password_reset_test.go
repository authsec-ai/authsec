//go:build integration

package flows

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/testsupport"
	"github.com/authsec-ai/authsec/services"
	"github.com/google/uuid"
)

const (
	resetBase = "/authsec/uflow/auth/admin/forgot-password"
	resetPass = "Brand-new-pass-1"
)

// requestResetCode asks for a code over HTTP and reads it where the email
// would have carried it.
func requestResetCode(t *testing.T, ws *WorkspaceScenario) string {
	t.Helper()
	assertStatus(t, testsupport.Get(t).Do("POST", resetBase, map[string]string{
		"email": ws.AdminEmail, "workspace_domain": ws.WorkspaceDomain}, ""), http.StatusOK)
	return latestOTP(t, strings.ToLower(ws.AdminEmail))
}

func adminHash(t *testing.T, id uuid.UUID) string {
	t.Helper()
	return columnValue(t, "users", "password_hash", "id = ?", id)
}

func wrongCode(code string) string {
	if code == "000000" {
		return "000001"
	}
	return "000000"
}

// The code and the new password arrive together. The code works once and ends
// the account's sessions.
func Test_AdminPasswordReset_OneStep(t *testing.T) {
	env := testsupport.Get(t)
	ws := seedWorkspace(t, emailSafeNonce())
	code := requestResetCode(t, ws)
	before := adminHash(t, ws.AdminUserID)
	mfa := columnValue(t, "users", "mfa_enabled::text", "id = ?", ws.AdminUserID)
	body := func(code, password string) map[string]string {
		return map[string]string{"email": ws.AdminEmail, "otp": code, "new_password": password}
	}

	// A weak password is refused before the code is touched.
	assertStatus(t, env.Do("POST", resetBase+"/complete", body(code, "short"), ""), http.StatusUnprocessableEntity)
	assertStatus(t, env.Do("POST", resetBase+"/complete", body(code, resetPass+strings.Repeat("x", 60)), ""), http.StatusUnprocessableEntity)
	wrong := env.Do("POST", resetBase+"/complete", body(wrongCode(code), resetPass), "")
	assertStatus(t, wrong, http.StatusUnauthorized)
	// Without the code nothing resets.
	assertStatus(t, env.Do("POST", resetBase+"/reset", map[string]string{
		"email": ws.AdminEmail, "new_password": resetPass}, ""), http.StatusUnauthorized)
	if adminHash(t, ws.AdminUserID) != before {
		t.Fatal("a refused reset changed the password")
	}

	assertStatus(t, env.Do("POST", resetBase+"/complete", body(code, resetPass), ""), http.StatusOK)
	after := adminHash(t, ws.AdminUserID)
	if after == before {
		t.Fatal("the password was not reset")
	}
	if got := columnValue(t, "users", "mfa_enabled::text", "id = ?", ws.AdminUserID); got != mfa {
		t.Errorf("mfa_enabled changed from %s to %s", mfa, got)
	}
	if n := scalar(t, `SELECT count(*)::text FROM workspace_memberships WHERE user_id = ? AND sessions_revoked_before IS NULL`, ws.AdminUserID); n != "0" {
		t.Error("the account's sessions were not ended")
	}
	if n := scalar(t, `SELECT count(*)::text FROM otp_entries WHERE email = ? AND purpose = 'admin_password_reset'`, strings.ToLower(ws.AdminEmail)); n != "0" {
		t.Errorf("%s codes left after the reset", n)
	}

	// Used once: the same answer as a wrong code, word for word.
	again := env.Do("POST", resetBase+"/complete", body(code, "Another-new-pass-2"), "")
	assertStatus(t, again, http.StatusUnauthorized)
	if again.Body.String() != wrong.Body.String() {
		t.Errorf("a used code answers %s, a wrong one %s", again.Body, wrong.Body)
	}
	if adminHash(t, ws.AdminUserID) != after {
		t.Error("a used code reset the password again")
	}
}

// An unknown email, an email with several workspaces and none named, and an
// expired code are indistinguishable; a named workspace resets only its own.
func Test_AdminPasswordReset_ScopedToTheAccount(t *testing.T) {
	testsupport.Get(t)
	a, b := TwoTenants(t)
	ctx := context.Background()
	svc := services.NewAdminPasswordReset(config.GetDatabase())
	email := strings.ToLower(a.WS.AdminEmail)
	twin := uuid.New()
	mustExec(t, `INSERT INTO users (id, workspace_id, email, password_hash, workspace_domain, provider, active, created_at, updated_at)
		VALUES ($1, $2, $3, 'twin-hash', $4, 'local', true, NOW(), NOW())`, twin, b.WS.WorkspaceID, email, b.WS.WorkspaceDomain)
	mustExec(t, `INSERT INTO workspace_memberships (id, workspace_id, user_id, role_id, status, source, created_at, updated_at)
		VALUES ($1, $2, $3, $4, 'active', 'signup', NOW(), NOW())`, uuid.New(), b.WS.WorkspaceID, twin, b.WS.AdminRoleID)
	code := requestResetCode(t, a.WS)

	refused := func(what, email, domain string) {
		t.Helper()
		if _, err := svc.Complete(ctx, email, domain, code, resetPass); !errors.Is(err, services.ErrResetCodeInvalid) {
			t.Errorf("%s: got %v", what, err)
		}
	}
	refused("unknown email", "nobody-"+email, "")
	refused("no workspace named", email, "")
	refused("another workspace's code", email, b.WS.WorkspaceDomain)
	if adminHash(t, twin) != "twin-hash" {
		t.Fatal("B's admin was reset with A's code")
	}

	mustExec(t, `UPDATE otp_entries SET expires_at = NOW() - INTERVAL '1 minute' WHERE email = $1`, email)
	refused("expired code", email, a.WS.WorkspaceDomain)
	mustExec(t, `UPDATE otp_entries SET expires_at = NOW() + INTERVAL '10 minutes' WHERE email = $1`, email)
	done, err := svc.Complete(ctx, email, a.WS.WorkspaceDomain, code, resetPass)
	if err != nil || done.UserID != a.WS.AdminUserID {
		t.Fatalf("A's own code: %v", err)
	}
	if adminHash(t, twin) != "twin-hash" {
		t.Error("the same email's admin in B was reset too")
	}
}

// Sign-in answers a workspace's verified custom domain; the reset takes it too,
// and never one that is not verified.
func Test_AdminPasswordReset_TakesAVerifiedCustomDomain(t *testing.T) {
	testsupport.Get(t)
	n := emailSafeNonce()
	ws := seedWorkspace(t, n)
	domain := "login-" + n + ".example.test"
	mustExec(t, `INSERT INTO workspace_domains (workspace_id, domain, kind, is_primary, is_verified, verification_token)
		VALUES ($1, $2, 'custom', false, false, 'tok')`, ws.WorkspaceID, domain)
	code := requestResetCode(t, ws)
	svc := services.NewAdminPasswordReset(config.GetDatabase())
	ctx, email := context.Background(), strings.ToLower(ws.AdminEmail)
	if _, err := svc.Complete(ctx, email, domain, code, resetPass); !errors.Is(err, services.ErrResetCodeInvalid) {
		t.Fatalf("an unverified domain: %v", err)
	}
	mustExec(t, `UPDATE workspace_domains SET is_verified = true WHERE domain = $1`, domain)
	if _, err := svc.Complete(ctx, email, strings.ToUpper(domain), code, resetPass); err != nil {
		t.Fatalf("a verified domain: %v", err)
	}
}

// Of parallel uses of one code exactly one succeeds.
func Test_AdminPasswordReset_ParallelUseWinsOnce(t *testing.T) {
	testsupport.Get(t)
	ws := seedWorkspace(t, emailSafeNonce())
	code := requestResetCode(t, ws)
	svc := services.NewAdminPasswordReset(config.GetDatabase())
	errs := make([]error, 3)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = svc.Complete(context.Background(), strings.ToLower(ws.AdminEmail), "", code, resetPass)
		}()
	}
	wg.Wait()
	won := 0
	for _, err := range errs {
		if err == nil {
			won++
		} else if !errors.Is(err, services.ErrResetCodeInvalid) {
			t.Errorf("a lost race: %v", err)
		}
	}
	if won != 1 {
		t.Errorf("%d of %d parallel uses succeeded, want 1", won, len(errs))
	}
}

// Wrong codes run out for the account, whichever endpoint takes them, and the
// lock answers like a wrong code.
func Test_AdminPasswordReset_LimitsGuesses(t *testing.T) {
	testsupport.Get(t)
	ws := seedWorkspace(t, emailSafeNonce())
	code := requestResetCode(t, ws)
	svc := services.NewAdminPasswordReset(config.GetDatabase())
	ctx, email := context.Background(), strings.ToLower(ws.AdminEmail)
	before := adminHash(t, ws.AdminUserID)
	for i := range 6 {
		var err error
		if i%2 == 0 {
			_, err = svc.VerifyCode(ctx, email, wrongCode(code))
		} else {
			_, err = svc.Complete(ctx, email, "", wrongCode(code), resetPass)
		}
		if !errors.Is(err, services.ErrResetCodeInvalid) {
			t.Fatalf("guess %d: %v", i, err)
		}
	}
	if _, err := svc.Complete(ctx, email, "", code, resetPass); !errors.Is(err, services.ErrResetCodeInvalid) {
		t.Errorf("the right code after the limit: %v", err)
	}
	if _, err := svc.VerifyCode(ctx, email, code); !errors.Is(err, services.ErrResetCodeInvalid) {
		t.Errorf("the older step after the limit: %v", err)
	}
	if adminHash(t, ws.AdminUserID) != before {
		t.Error("the password changed while locked")
	}
}

// The last try of the limit may be the right one; the count starts again then.
func Test_AdminPasswordReset_LastTryCounts(t *testing.T) {
	testsupport.Get(t)
	ws := seedWorkspace(t, emailSafeNonce())
	code := requestResetCode(t, ws)
	svc := services.NewAdminPasswordReset(config.GetDatabase())
	ctx, email := context.Background(), strings.ToLower(ws.AdminEmail)
	for i := range 4 {
		if _, err := svc.Complete(ctx, email, "", wrongCode(code), resetPass); !errors.Is(err, services.ErrResetCodeInvalid) {
			t.Fatalf("guess %d: %v", i, err)
		}
	}
	if _, err := svc.Complete(ctx, email, "", code, resetPass); err != nil {
		t.Fatalf("the right code on the fifth try: %v", err)
	}
	code = requestResetCode(t, ws)
	if _, err := svc.Complete(ctx, email, "", wrongCode(code), resetPass); !errors.Is(err, services.ErrResetCodeInvalid) {
		t.Fatal(err)
	}
	if _, err := svc.Complete(ctx, email, "", code, resetPass); err != nil {
		t.Errorf("after a reset the count did not start again: %v", err)
	}
}

// The older three-step reset still works for the console that uses it.
func Test_AdminPasswordReset_OlderStepsStillWork(t *testing.T) {
	env := testsupport.Get(t)
	ws := seedWorkspace(t, emailSafeNonce())
	code := requestResetCode(t, ws)
	before := adminHash(t, ws.AdminUserID)
	w := env.Do("POST", resetBase+"/verify-otp", map[string]string{"email": ws.AdminEmail, "otp": code}, "")
	assertStatus(t, w, http.StatusOK)
	reset := map[string]string{"email": ws.AdminEmail, "new_password": resetPass}

	// Knowing the email of someone who just verified a code is not enough.
	for _, token := range []string{"", uuid.NewString()} {
		reset["reset_token"] = token
		assertStatus(t, env.Do("POST", resetBase+"/reset", reset, ""), http.StatusUnauthorized)
	}
	if adminHash(t, ws.AdminUserID) != before {
		t.Fatal("the password was reset without the proof")
	}

	reset["reset_token"] = resetToken(t, w)
	assertStatus(t, env.Do("POST", resetBase+"/reset", reset, ""), http.StatusOK)
	if adminHash(t, ws.AdminUserID) == before {
		t.Error("the password was not reset")
	}
	assertStatus(t, env.Do("POST", resetBase+"/reset", reset, ""), http.StatusUnauthorized)
}
