//go:build integration

package flows

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/testsupport"
	"github.com/authsec-ai/authsec/middlewares"
	"github.com/authsec-ai/authsec/services"
	"github.com/authsec-ai/authsec/utils"
	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
)

// Multi-user workspace access (AS-250..AS-254, wt/CONTRACT-members.md): an
// administrator invites another; the invitee accepts a single-use link, sets
// their own password, enrols their own TOTP and signs in to the SAME
// workspace as a distinct person. Every step goes through the real
// endpoints; the database is touched only to read results, to move an
// expiry into the past, or to set a precondition a test names.

const teammatePassword = "Teammate#Pass123"

// inviteMailbox captures invitation emails instead of sending them.
type inviteMailbox struct {
	mu    sync.Mutex
	links map[string]string // email -> latest link
	fail  bool
}

func newInviteMailbox(t *testing.T) *inviteMailbox {
	t.Helper()
	t.Setenv("IGA_UI_ORIGIN", "https://console.mu.test.local")
	mb := &inviteMailbox{links: map[string]string{}}
	prev := utils.SendInvitationEmailFunc
	utils.SendInvitationEmailFunc = func(to string, inv utils.InvitationEmail) error {
		mb.mu.Lock()
		defer mb.mu.Unlock()
		if mb.fail {
			return errors.New("smtp down")
		}
		mb.links[strings.ToLower(to)] = inv.Link
		return nil
	}
	t.Cleanup(func() { utils.SendInvitationEmailFunc = prev })
	return mb
}

func (mb *inviteMailbox) token(t *testing.T, email string) string {
	t.Helper()
	mb.mu.Lock()
	defer mb.mu.Unlock()
	link := mb.links[strings.ToLower(email)]
	i := strings.Index(link, "#token=")
	if i < 0 {
		t.Fatalf("no invitation link for %s (got %q)", email, link)
	}
	if !strings.HasPrefix(link, "https://console.mu.test.local/accept-invitation?ws=") {
		t.Fatalf("link is not the console's accept page: %q", link)
	}
	return link[i+len("#token="):]
}

func body(t *testing.T, w *httptest.ResponseRecorder) map[string]interface{} {
	t.Helper()
	m := map[string]interface{}{}
	_ = json.Unmarshal(w.Body.Bytes(), &m)
	return m
}

func wantCode(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("got %d, want %d (%s); body %s", w.Code, status, code, w.Body.String())
	}
	if got, _ := body(t, w)["code"].(string); code != "" && got != code {
		t.Fatalf("got code %q, want %q; body %s", got, code, w.Body.String())
	}
}

// invite creates an invitation as tok and returns its id and token.
func invite(t *testing.T, env *testsupport.Env, mb *inviteMailbox, tok, email string) (string, string) {
	t.Helper()
	w := env.Do("POST", "/authsec/uflow/admin/invitations", map[string]string{"email": email, "name": "Team Mate", "role": "admin"}, tok)
	assertStatus(t, w, http.StatusCreated)
	inv := body(t, w)["invitation"].(map[string]interface{})
	if d := inv["delivery"].(map[string]interface{}); d["status"] != "sent" {
		t.Fatalf("delivery: %v", d)
	}
	return inv["id"].(string), mb.token(t, email)
}

// person is a console administrator the test signs in as.
type person struct {
	email, password, secret string
	userID, workspaceID     string
	used                    map[int64]bool // TOTP steps already used to verify
}

// totpCode returns a code for an unused time step within the server's window.
func (p *person) totpCode(t *testing.T) string {
	t.Helper()
	now := time.Now().Unix() / 30
	for _, step := range []int64{now, now + 1, now - 1} {
		if !p.used[step] {
			p.used[step] = true
			code, err := totp.GenerateCode(p.secret, time.Unix(step*30+1, 0))
			if err != nil {
				t.Fatalf("totp: %v", err)
			}
			return code
		}
	}
	t.Fatalf("no unused TOTP step")
	return ""
}

func ticketStep(t *testing.T, env *testsupport.Env, path, ticket string, b map[string]interface{}) *httptest.ResponseRecorder {
	t.Helper()
	return doWithTicket(env, "POST", path, b, ticket)
}

// session finishes a sign-in: TOTP verification with the ticket, then the
// session callback. Returns the access token.
func (p *person) session(t *testing.T, env *testsupport.Env, ticket string) string {
	t.Helper()
	w := ticketStep(t, env, "/authsec/webauthn/totp/verifyLogin", ticket,
		map[string]interface{}{"email": p.email, "workspace_id": p.workspaceID, "code": p.totpCode(t)})
	assertStatus(t, w, http.StatusOK)
	w = doWithTicket(env, "POST", adminCallbackPath, map[string]interface{}{}, ticket)
	assertStatus(t, w, http.StatusOK)
	resp := body(t, w)
	if resp["email"] != p.email || resp["user_id"] != p.userID || resp["workspace_id"] != p.workspaceID {
		t.Fatalf("session is not this person's: %v", resp)
	}
	return resp["access_token"].(string)
}

// acceptAndEnrol accepts an invitation, enrols TOTP with the ticket it
// returns, and opens the first session.
func acceptAndEnrol(t *testing.T, env *testsupport.Env, token, email string) (*person, string) {
	t.Helper()
	middlewares.ResetRateLimitsForTest()
	w := env.Do("POST", "/authsec/uflow/auth/admin/invitations/accept",
		map[string]string{"token": token, "password": teammatePassword, "name": "Team Mate"}, "")
	assertStatus(t, w, http.StatusOK)
	acc := body(t, w)
	if acc["first_login"] != true || acc["login_ticket"] == "" || acc["email"] != email {
		t.Fatalf("accept must start a first sign-in for the invitee: %v", acc)
	}
	p := &person{email: email, password: teammatePassword, userID: acc["user_id"].(string),
		workspaceID: acc["workspace_id"].(string), used: map[int64]bool{}}
	ticket := acc["login_ticket"].(string)

	w = ticketStep(t, env, "/authsec/webauthn/totp/beginLoginSetup", ticket,
		map[string]interface{}{"email": email, "workspace_id": p.workspaceID})
	assertStatus(t, w, http.StatusOK)
	p.secret = body(t, w)["secret"].(string)
	code, _ := totp.GenerateCode(p.secret, time.Now())
	w = ticketStep(t, env, "/authsec/webauthn/totp/confirmLoginSetup", ticket,
		map[string]interface{}{"email": email, "workspace_id": p.workspaceID, "secret": p.secret, "code": code})
	assertStatus(t, w, http.StatusOK)
	return p, p.session(t, env, ticket)
}

// signIn is a later sign-in: password, then the TOTP the person enrolled.
func (p *person) signIn(t *testing.T, env *testsupport.Env, domain string) string {
	t.Helper()
	w := env.Do("POST", "/authsec/uflow/login", map[string]string{"email": p.email, "password": p.password, "workspace_domain": domain}, "")
	assertStatus(t, w, http.StatusOK)
	resp := body(t, w)
	if resp["email"] != p.email || resp["user_id"] != p.userID || resp["mfa_required"] != true || resp["mfa_method"] != "totp" {
		t.Fatalf("password step must answer for the teammate with their TOTP: %v", resp)
	}
	return p.session(t, env, resp["login_ticket"].(string))
}

func passwordStep(env *testsupport.Env, email, password, domain string) *httptest.ResponseRecorder {
	return env.Do("POST", "/authsec/uflow/login", map[string]string{"email": email, "password": password, "workspace_domain": domain}, "")
}

func memberIDs(t *testing.T, env *testsupport.Env, tok string) map[string]map[string]interface{} {
	t.Helper()
	w := env.Do("GET", "/authsec/uflow/admin/members?status=all", nil, tok)
	assertStatus(t, w, http.StatusOK)
	out := map[string]map[string]interface{}{}
	for _, it := range body(t, w)["items"].([]interface{}) {
		m := it.(map[string]interface{})
		out[m["user_id"].(string)] = m
	}
	return out
}

// The whole journey: invite -> accept -> enrol own MFA -> session; a second
// sign-in; owner and teammate side by side as distinct people of one
// workspace; the teammate's action audited as the teammate; accept twice.
func Test_MultiUser_InviteAcceptEnrolSignIn(t *testing.T) {
	env := testsupport.Get(t)
	mb := newInviteMailbox(t)
	a, _ := TwoTenants(t)
	email := "mate-" + emailSafeNonce() + "@" + a.WS.WorkspaceDomain

	_, token := invite(t, env, mb, a.AdminToken, email)

	w := env.Do("POST", "/authsec/uflow/auth/admin/invitations/validate", map[string]string{"token": token}, "")
	assertStatus(t, w, http.StatusOK)
	pv := body(t, w)["invitation"].(map[string]interface{})
	wsv := pv["workspace"].(map[string]interface{})
	if wsv["id"] != a.WS.WorkspaceID.String() || wsv["name"] == "" || pv["invited_by"].(map[string]interface{})["email"] != a.WS.AdminEmail {
		t.Fatalf("validate must show the workspace and the inviter: %v", pv)
	}

	mate, mateTok := acceptAndEnrol(t, env, token, email)
	if mate.workspaceID != a.WS.WorkspaceID.String() || mate.userID == a.WS.AdminUserID.String() {
		t.Fatalf("teammate must be a distinct person of the same workspace: %+v", mate)
	}

	// Accepting twice makes nothing new.
	middlewares.ResetRateLimitsForTest()
	w = env.Do("POST", "/authsec/uflow/auth/admin/invitations/accept", map[string]string{"token": token, "password": teammatePassword}, "")
	wantCode(t, w, http.StatusConflict, "invitation_accepted")
	var n int64
	config.DB.Raw(`SELECT count(*) FROM workspace_memberships WHERE workspace_id = ? AND user_id = ?`, a.WS.WorkspaceID, mate.userID).Scan(&n)
	if n != 1 {
		t.Fatalf("memberships for the teammate: %d, want 1", n)
	}
	config.DB.Raw(`SELECT count(*) FROM users WHERE workspace_id = ? AND LOWER(email) = ?`, a.WS.WorkspaceID, email).Scan(&n)
	if n != 1 {
		t.Fatalf("accounts for the teammate: %d, want 1", n)
	}

	// Second sign-in with the person's own password and authenticator.
	mateTok2 := mate.signIn(t, env, a.WS.WorkspaceDomain)

	// The owner still signs in through the same password step, as themself.
	w = passwordStep(env, a.WS.AdminEmail, a.WS.AdminPassword, a.WS.WorkspaceDomain)
	assertStatus(t, w, http.StatusOK)
	if r := body(t, w); r["email"] != a.WS.AdminEmail || r["user_id"] != a.WS.AdminUserID.String() {
		t.Fatalf("owner sign-in answered for someone else: %v", r)
	}

	// Independent sessions, one workspace, two people, two memberships.
	ownerView := memberIDs(t, env, a.AdminToken)
	for _, tok := range []string{mateTok, mateTok2} {
		mateView := memberIDs(t, env, tok)
		if mateView[mate.userID]["is_you"] != true || mateView[a.WS.AdminUserID.String()]["is_you"] != false {
			t.Fatalf("teammate's view: %v", mateView)
		}
	}
	om, tm := ownerView[a.WS.AdminUserID.String()], ownerView[mate.userID]
	if om == nil || tm == nil || om["membership_id"] == tm["membership_id"] || tm["status"] != "active" || tm["role"] != "admin" {
		t.Fatalf("members: owner %v teammate %v", om, tm)
	}
	if tm["mfa_enrolled"] != true || tm["last_active_at"] == nil {
		t.Fatalf("teammate row: %v", tm)
	}

	// The teammate's action is audited as the teammate.
	group := "mu-" + emailSafeNonce()
	w = env.Do("POST", "/authsec/uflow/admin/groups", map[string]interface{}{"workspace_id": a.WS.WorkspaceID.String(), "groups": []string{group}}, mateTok)
	if w.Code >= 300 {
		t.Fatalf("teammate creates a group: %d %s", w.Code, w.Body.String())
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		config.DB.Raw(`SELECT count(*) FROM audit_events WHERE workspace_id = ? AND resource = 'group' AND action = 'create' AND user_id = ?`,
			a.WS.WorkspaceID.String(), mate.userID).Scan(&n)
		if n > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if n == 0 {
		t.Fatalf("the teammate's group creation is not audited under the teammate's id")
	}
}

// Suspension ends the session and refuses sign-in (also mid sign-in);
// reactivation allows a new sign-in but not the old session; removal does
// the same; the last administrator cannot leave.
func Test_MultiUser_SuspendReactivateRemove(t *testing.T) {
	env := testsupport.Get(t)
	mb := newInviteMailbox(t)
	a, _ := TwoTenants(t)
	email := "mate-" + emailSafeNonce() + "@" + a.WS.WorkspaceDomain
	_, token := invite(t, env, mb, a.AdminToken, email)
	mate, mateTok := acceptAndEnrol(t, env, token, email)
	base := "/authsec/uflow/admin/members/" + mate.userID

	// A sign-in in progress when the suspension lands is stopped at MFA.
	w := passwordStep(env, mate.email, mate.password, a.WS.WorkspaceDomain)
	assertStatus(t, w, http.StatusOK)
	pending := body(t, w)["login_ticket"].(string)

	w = env.Do("POST", base+"/suspend", nil, a.AdminToken)
	assertStatus(t, w, http.StatusOK)
	if body(t, w)["member"].(map[string]interface{})["status"] != "suspended" {
		t.Fatalf("suspend: %s", w.Body.String())
	}
	assertStatus(t, env.Do("GET", "/authsec/uflow/admin/members", nil, mateTok), http.StatusUnauthorized)
	w = ticketStep(t, env, "/authsec/webauthn/totp/verifyLogin", pending,
		map[string]interface{}{"email": mate.email, "workspace_id": mate.workspaceID, "code": mate.totpCode(t)})
	if w.Code != http.StatusForbidden && w.Code != http.StatusUnauthorized {
		t.Fatalf("MFA step of a suspended member: %d %s", w.Code, w.Body.String())
	}
	wantCode(t, passwordStep(env, mate.email, mate.password, a.WS.WorkspaceDomain), http.StatusForbidden, "membership_suspended")
	// The teammate cannot suspend themself; the owner cannot be suspended.
	wantCode(t, env.Do("POST", "/authsec/uflow/admin/members/"+a.WS.AdminUserID.String()+"/suspend", nil, a.AdminToken), http.StatusConflict, "cannot_target_self")

	time.Sleep(1100 * time.Millisecond) // a new session must be issued after the cut-off second
	assertStatus(t, env.Do("POST", base+"/reactivate", nil, a.AdminToken), http.StatusOK)
	assertStatus(t, env.Do("GET", "/authsec/uflow/admin/members", nil, mateTok), http.StatusUnauthorized) // old session stays dead
	newTok := mate.signIn(t, env, a.WS.WorkspaceDomain)
	assertStatus(t, env.Do("GET", "/authsec/uflow/admin/members", nil, newTok), http.StatusOK)
	wantCode(t, env.Do("POST", "/authsec/uflow/admin/members/"+a.WS.AdminUserID.String()+"/suspend", nil, newTok), http.StatusConflict, "workspace_owner")

	assertStatus(t, env.Do("DELETE", base, nil, a.AdminToken), http.StatusOK)
	assertStatus(t, env.Do("GET", "/authsec/uflow/admin/members", nil, newTok), http.StatusUnauthorized)
	wantCode(t, passwordStep(env, mate.email, mate.password, a.WS.WorkspaceDomain), http.StatusForbidden, "membership_removed")
	wantCode(t, env.Do("POST", base+"/reactivate", nil, a.AdminToken), http.StatusConflict, "member_removed")
	var bindings int64
	config.DB.Raw(`SELECT count(*) FROM role_bindings WHERE workspace_id = ? AND user_id = ? AND scope_type IS NULL`, a.WS.WorkspaceID, mate.userID).Scan(&bindings)
	if bindings != 0 {
		t.Fatalf("removal left %d workspace-wide role bindings", bindings)
	}

	// Precondition: the seeded admin is not the recorded creator, so nothing
	// but the last-admin rule protects them. Leaving would leave no admin.
	mustExec(t, `UPDATE workspaces SET email = 'someone-else@example.invalid' WHERE id = ?`, a.WS.WorkspaceID)
	wantCode(t, env.Do("DELETE", "/authsec/uflow/admin/members/"+a.WS.AdminUserID.String(), nil, a.AdminToken), http.StatusConflict, "last_admin")
}

// Invitation lifecycle refusals, delivery failure and recovery, resend
// invalidating the old link, role validation, and cross-workspace 404s.
func Test_MultiUser_InvitationLifecycle(t *testing.T) {
	env := testsupport.Get(t)
	mb := newInviteMailbox(t)
	a, b := TwoTenants(t)
	nonce := emailSafeNonce()
	email := "inv-" + nonce + "@" + a.WS.WorkspaceDomain

	wantCode(t, env.Do("POST", "/authsec/uflow/admin/invitations", map[string]string{"email": email, "role": "member"}, a.AdminToken),
		http.StatusUnprocessableEntity, "role_not_supported")
	wantCode(t, env.Do("POST", "/authsec/uflow/admin/invite", map[string]interface{}{"email": email, "roles": []string{uuid.NewString()}}, a.AdminToken),
		http.StatusUnprocessableEntity, "role_not_supported")
	wantCode(t, env.Do("POST", "/authsec/uflow/admin/invitations", map[string]string{"email": a.WS.AdminEmail}, a.AdminToken),
		http.StatusConflict, "already_member")

	// Email down: the invitation exists, pending, with a failed delivery.
	mb.fail = true
	w := env.Do("POST", "/authsec/uflow/admin/invitations", map[string]string{"email": email}, a.AdminToken)
	assertStatus(t, w, http.StatusCreated)
	inv := body(t, w)["invitation"].(map[string]interface{})
	id := inv["id"].(string)
	if inv["status"] != "pending" || inv["delivery"].(map[string]interface{})["status"] != "failed" {
		t.Fatalf("failed delivery: %v", inv)
	}
	wantCode(t, env.Do("POST", "/authsec/uflow/admin/invitations", map[string]string{"email": email}, a.AdminToken), http.StatusConflict, "invitation_pending")

	// Recovery: resend once email works.
	mb.fail = false
	w = env.Do("POST", "/authsec/uflow/admin/invitations/"+id+"/resend", nil, a.AdminToken)
	assertStatus(t, w, http.StatusOK)
	first := mb.token(t, email)
	assertStatus(t, env.Do("POST", "/authsec/uflow/admin/invitations/"+id+"/resend", nil, a.AdminToken), http.StatusOK)
	second := mb.token(t, email)
	middlewares.ResetRateLimitsForTest()
	wantCode(t, env.Do("POST", "/authsec/uflow/auth/admin/invitations/validate", map[string]string{"token": first}, ""), http.StatusNotFound, "invitation_not_found")
	assertStatus(t, env.Do("POST", "/authsec/uflow/auth/admin/invitations/validate", map[string]string{"token": second}, ""), http.StatusOK)

	// Another workspace cannot see, resend or cancel it.
	AssertCrossTenantNotFound(t, "POST", "/authsec/uflow/admin/invitations/"+id+"/cancel", nil, b.AdminToken)
	AssertCrossTenantNotFound(t, "POST", "/authsec/uflow/admin/invitations/"+id+"/resend", nil, b.AdminToken)
	w = env.Do("GET", "/authsec/uflow/admin/invitations?status=all", nil, b.AdminToken)
	assertStatus(t, w, http.StatusOK)
	if strings.Contains(w.Body.String(), id) {
		t.Fatalf("workspace B lists A's invitation")
	}
	AssertCrossTenantNotFound(t, "POST", "/authsec/uflow/admin/members/"+a.WS.AdminUserID.String()+"/suspend", nil, b.AdminToken)

	// Expired: refused, then a resend renews it.
	mustExec(t, `UPDATE workspace_invitations SET expires_at = now() - interval '1 minute' WHERE id = ?`, id)
	wantCode(t, env.Do("POST", "/authsec/uflow/auth/admin/invitations/accept", map[string]string{"token": second, "password": teammatePassword}, ""),
		http.StatusGone, "invitation_expired")
	assertStatus(t, env.Do("POST", "/authsec/uflow/admin/invitations/"+id+"/resend", nil, a.AdminToken), http.StatusOK)
	third := mb.token(t, email)

	// Cancelled: refused.
	assertStatus(t, env.Do("POST", "/authsec/uflow/admin/invitations/"+id+"/cancel", nil, a.AdminToken), http.StatusOK)
	middlewares.ResetRateLimitsForTest()
	wantCode(t, env.Do("POST", "/authsec/uflow/auth/admin/invitations/accept", map[string]string{"token": third, "password": teammatePassword}, ""),
		http.StatusGone, "invitation_cancelled")
	wantCode(t, env.Do("POST", "/authsec/uflow/admin/invitations/"+id+"/resend", nil, a.AdminToken), http.StatusConflict, "invitation_not_pending")
	var users int64
	config.DB.Raw(`SELECT count(*) FROM users WHERE workspace_id = ? AND LOWER(email) = ?`, a.WS.WorkspaceID, email).Scan(&users)
	if users != 0 {
		t.Fatalf("refused acceptances made an account")
	}
}

// A failure while writing the membership leaves no partial account; the
// invitation stays pending and accepting again succeeds.
func Test_MultiUser_AcceptIsAtomic(t *testing.T) {
	env := testsupport.Get(t)
	mb := newInviteMailbox(t)
	a, _ := TwoTenants(t)
	email := "atomic-" + emailSafeNonce() + "@" + a.WS.WorkspaceDomain
	id, token := invite(t, env, mb, a.AdminToken, email)

	services.InvitationAcceptStepHook = func(step string) error {
		if step == "membership" {
			return errors.New("failpoint: membership write")
		}
		return nil
	}
	w := env.Do("POST", "/authsec/uflow/auth/admin/invitations/accept", map[string]string{"token": token, "password": teammatePassword}, "")
	services.InvitationAcceptStepHook = nil
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("failpoint accept: %d %s", w.Code, w.Body.String())
	}
	var n int64
	config.DB.Raw(`SELECT count(*) FROM users WHERE workspace_id = ? AND LOWER(email) = ?`, a.WS.WorkspaceID, email).Scan(&n)
	if n != 0 {
		t.Fatalf("a failed acceptance left an account")
	}
	config.DB.Raw(`SELECT count(*) FROM role_bindings rb WHERE rb.workspace_id = ? AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = rb.user_id)`, a.WS.WorkspaceID).Scan(&n)
	if n != 0 {
		t.Fatalf("a failed acceptance left a role binding")
	}
	var status string
	config.DB.Raw(`SELECT status FROM workspace_invitations WHERE id = ?`, id).Scan(&status)
	if status != "pending" {
		t.Fatalf("invitation after a failed acceptance: %q", status)
	}
	acceptAndEnrol(t, env, token, email)
}

// An end user of the workspace cannot sign in to the console; another
// workspace's admin credentials do not open this workspace.
func Test_MultiUser_NonOperatorsRefused(t *testing.T) {
	env := testsupport.Get(t)
	a, b := TwoTenants(t)
	wantCode(t, passwordStep(env, a.EndUser.Email, a.EndUser.Password, a.WS.WorkspaceDomain), http.StatusForbidden, "not_a_console_member")
	wantCode(t, passwordStep(env, b.WS.AdminEmail, b.WS.AdminPassword, a.WS.WorkspaceDomain), http.StatusUnauthorized, "invalid_credentials")
	wantCode(t, passwordStep(env, a.WS.AdminEmail, "wrong-"+a.WS.AdminPassword, a.WS.WorkspaceDomain), http.StatusUnauthorized, "invalid_credentials")
	// The alternate login endpoint applies the same rule.
	middlewares.ResetRateLimitsForTest()
	w := env.Do("POST", "/authsec/uflow/auth/admin/login", map[string]string{
		"email": a.EndUser.Email, "password": a.EndUser.Password, "workspace_domain": a.WS.WorkspaceDomain}, "")
	wantCode(t, w, http.StatusForbidden, "not_a_console_member")
}

// An email that already has an account in the workspace (here an end user)
// accepts with that account's CURRENT password, which is not changed; a
// wrong one is refused and leaves the invitation pending. An older
// workspace's creator without a membership row is listed with a null
// membership_id, still signs in, and cannot be removed.
func Test_MultiUser_ExistingAccountAndLegacyCreator(t *testing.T) {
	env := testsupport.Get(t)
	mb := newInviteMailbox(t)
	a, _ := TwoTenants(t)
	eu := a.EndUser

	id, token := invite(t, env, mb, a.AdminToken, eu.Email)
	middlewares.ResetRateLimitsForTest()
	w := env.Do("POST", "/authsec/uflow/auth/admin/invitations/validate", map[string]string{"token": token}, "")
	assertStatus(t, w, http.StatusOK)
	if body(t, w)["invitation"].(map[string]interface{})["account_exists"] != true {
		t.Fatalf("validate must say the account exists: %s", w.Body.String())
	}
	wantCode(t, env.Do("POST", "/authsec/uflow/auth/admin/invitations/accept",
		map[string]string{"token": token, "password": teammatePassword}, ""), http.StatusUnauthorized, "invalid_credentials")
	var status string
	config.DB.Raw(`SELECT status FROM workspace_invitations WHERE id = ?`, id).Scan(&status)
	if status != "pending" {
		t.Fatalf("a refused acceptance changed the invitation: %q", status)
	}
	hashBefore := columnValue(t, "users", "password_hash", "id = ?", eu.UserID)
	w = env.Do("POST", "/authsec/uflow/auth/admin/invitations/accept", map[string]string{"token": token, "password": eu.Password}, "")
	assertStatus(t, w, http.StatusOK)
	if r := body(t, w); r["user_id"] != eu.UserID.String() || r["login_ticket"] == "" || r["membership_id"] == "" {
		t.Fatalf("existing account accept: %v", r)
	}
	if columnValue(t, "users", "password_hash", "id = ?", eu.UserID) != hashBefore {
		t.Fatalf("accepting changed the existing account's password")
	}
	// The former end user now passes the password step as an administrator.
	w = passwordStep(env, eu.Email, eu.Password, a.WS.WorkspaceDomain)
	assertStatus(t, w, http.StatusOK)

	// Precondition: an older workspace -- the creator is recorded as owner
	// and has no membership row.
	mustExec(t, `UPDATE workspaces SET owner_user_id = ? WHERE id = ?`, a.WS.AdminUserID, a.WS.WorkspaceID)
	mustExec(t, `DELETE FROM workspace_memberships WHERE workspace_id = ? AND user_id = ?`, a.WS.WorkspaceID, a.WS.AdminUserID)
	euTok := env.MustAsAdmin(eu.UserID, a.WS.WorkspaceID, eu.Email)
	owner := memberIDs(t, env, euTok)[a.WS.AdminUserID.String()]
	if owner == nil || owner["membership_id"] != nil || owner["is_owner"] != true || owner["role"] != "owner" || owner["status"] != "active" {
		t.Fatalf("legacy creator row: %v", owner)
	}
	w = passwordStep(env, a.WS.AdminEmail, a.WS.AdminPassword, a.WS.WorkspaceDomain)
	assertStatus(t, w, http.StatusOK)
	wantCode(t, env.Do("DELETE", "/authsec/uflow/admin/members/"+a.WS.AdminUserID.String(), nil, euTok), http.StatusConflict, "workspace_owner")
	// The older v2 route follows the same rules.
	wantCode(t, env.Do("PATCH", "/authsec/uflow/v2/tenants/"+a.WS.WorkspaceID.String()+"/memberships/"+eu.UserID.String(),
		map[string]string{"status": "suspended"}, euTok), http.StatusConflict, "cannot_target_self")
}
