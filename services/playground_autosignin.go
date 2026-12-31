package services

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/utils"
	"github.com/google/uuid"
)

// SignInAutomatically plays the test person's part of a run's sign-in, so a
// first-time admin can watch the whole flow without typing anything. It walks
// the same pages a browser would: the agent's authorize request, Hydra, the
// login page (it signs in with the person's Playground password), the consent
// page (it allows the requested scopes just this once) and the callback. The
// ID token at the end is as real as one from a manual sign-in.
//
// Only Playground people can be signed in this way: their passwords are the
// Playground's own, shown to the workspace's admins on the Playground page.
func (s *PlaygroundRunService) SignInAutomatically(ctx context.Context, ws, runID uuid.UUID, authURL string) (*RunView, error) {
	run, err := s.load(ctx, ws, runID)
	if err != nil {
		return nil, err
	}
	if _, done := runSteps(run)[RunStepSignIn]; done {
		return nil, ErrRunOutOfOrder
	}
	fail := func(msg string) (*RunView, error) {
		step := RunStep{Status: "failed", At: time.Now().UTC(), How: "automatic", Error: "auto_sign_in_failed", ErrorMsg: msg}
		return s.finish(ctx, run, RunStepSignIn, step, map[string]interface{}{"pkce_verifier": ""})
	}

	pg, err := s.pg.Get(ctx, ws)
	if err != nil {
		return nil, err
	}
	encPassword := pg.SamPassword
	if run.Person == PlaygroundAlex {
		encPassword = pg.AlexPassword
	}
	password, err := utils.Decrypt(encPassword)
	if err != nil {
		return nil, fmt.Errorf("playground password: %w", err)
	}
	email := playgroundEmail(run.Person)

	jar, _ := cookiejar.New(nil) // Hydra's CSRF cookies, as a browser keeps them
	browser := &http.Client{
		Timeout:       20 * time.Second,
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	callback, _ := url.Parse(PlaygroundCallbackURL())

	next := authURL
	for hop := 0; hop < 16; hop++ {
		u, err := url.Parse(next)
		if next == "" || err != nil {
			return fail("A sign-in redirect wasn't a valid URL.")
		}
		// The end: Hydra sends the browser back to the Playground callback.
		if u.Host == callback.Host && u.Path == callback.Path {
			q := u.Query()
			cbRun, cbErr := s.callback(ctx, q.Get("state"), q.Get("code"), q.Get("error"), q.Get("error_description"), map[string]string{
				"signed_in_as": email + " (AuthSec typed the Playground password)",
				"consent":      "allowed openid profile " + PlaygroundAssistantScope + ", just this once",
			})
			if cbErr != nil && cbRun == nil {
				return nil, cbErr
			}
			if cbRun == nil || cbRun.ID != run.ID {
				return fail("The sign-in came back for a different run.")
			}
			v := s.View(cbRun)
			return &v, nil
		}
		// The login page: sign in as the person, as the login page would.
		if challenge := u.Query().Get("login_challenge"); challenge != "" && strings.HasSuffix(u.Path, "/oidc/login") {
			to, msg := s.autoLogin(ctx, ws, email, password, challenge)
			if msg != "" {
				return fail(msg)
			}
			next = to
			continue
		}

		res, err := s.browse(ctx, browser, http.MethodGet, u, nil, "")
		if err != nil {
			return fail("AuthSec couldn't reach a sign-in page: " + err.Error())
		}
		body, _ := io.ReadAll(io.LimitReader(res.Body, 256*1024))
		res.Body.Close()

		// The consent page: allow what the agent asked for, just this once.
		if res.StatusCode == http.StatusOK && strings.HasSuffix(u.Path, "/authsec/hmgr/consent") {
			form := url.Values{}
			form.Set("consent_challenge", u.Query().Get("consent_challenge"))
			for _, sc := range []string{"openid", "profile", PlaygroundAssistantScope} {
				form.Add("grant_scope", sc)
			}
			form.Set("consent_duration", "once")
			post, err := s.browse(ctx, browser, http.MethodPost, &url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}, strings.NewReader(form.Encode()), "application/x-www-form-urlencoded")
			if err != nil {
				return fail("AuthSec couldn't send the consent page: " + err.Error())
			}
			post.Body.Close()
			if post.StatusCode < 300 || post.StatusCode > 399 {
				return fail(fmt.Sprintf("The consent page answered %d.", post.StatusCode))
			}
			next = resolveLocation(u, post.Header.Get("Location"))
			continue
		}
		if res.StatusCode >= 300 && res.StatusCode <= 399 {
			next = resolveLocation(u, res.Header.Get("Location"))
			continue
		}
		return fail(fmt.Sprintf("A sign-in page answered %d: %s", res.StatusCode, pageSnippet(body)))
	}
	return fail("The sign-in took too many redirects.")
}

// autoLogin signs the person in on a login challenge the way the login page
// does: the end-user login, then complete-local with that user's token. It
// returns where Hydra wants the browser next, or a message for the run.
func (s *PlaygroundRunService) autoLogin(ctx context.Context, ws uuid.UUID, email, password, challenge string) (string, string) {
	// The login page first loads its page data, which ties the login
	// challenge to the agent's sign-in request.
	pageData, err := url.Parse(config.AppConfig.OAuthBaseURL() + "/authsec/hmgr/login/page-data?login_challenge=" + url.QueryEscape(challenge))
	if err != nil {
		return "", "The login page address wasn't valid."
	}
	res, err := s.browse(ctx, s.http, http.MethodGet, pageData, nil, "")
	if err != nil {
		return "", "AuthSec couldn't open the login page: " + err.Error()
	}
	pdBody, _ := io.ReadAll(io.LimitReader(res.Body, 256*1024))
	res.Body.Close()
	var pd struct {
		Success bool   `json:"success"`
		Error   string `json:"error"`
	}
	_ = json.Unmarshal(pdBody, &pd)
	if res.StatusCode != http.StatusOK || !pd.Success {
		return "", fmt.Sprintf("The login page didn't load (%d %s).", res.StatusCode, pd.Error)
	}

	loginBody, _ := json.Marshal(map[string]string{"workspace_id": ws.String(), "email": email, "password": password})
	status, body, err := s.selfJSON(ctx, "/authsec/uflow/user/login", loginBody, "")
	if err != nil {
		return "", "AuthSec couldn't reach the login service: " + err.Error()
	}
	var login struct {
		Token       string `json:"token"`
		OTPRequired bool   `json:"otp_required"`
		MFARequired bool   `json:"mfa_required"`
		Error       string `json:"error"`
		Message     string `json:"message"`
	}
	_ = json.Unmarshal(body, &login)
	switch {
	case status != http.StatusOK:
		return "", fmt.Sprintf("The login for %s was refused (%d %s). Try Reset.", email, status, strings.TrimSpace(login.Error+" "+login.Message))
	case login.OTPRequired || login.MFARequired:
		return "", "The login for " + email + " asks for a second factor, which the automatic sign-in can't answer. Sign in yourself."
	case login.Token == "":
		return "", "The login for " + email + " didn't return a token."
	}

	completeBody, _ := json.Marshal(map[string]string{"login_challenge": challenge})
	status, body, err = s.selfJSON(ctx, "/authsec/hmgr/login/complete-local", completeBody, login.Token)
	if err != nil {
		return "", "AuthSec couldn't finish the login: " + err.Error()
	}
	var done struct {
		RedirectTo string `json:"redirect_to"`
		Error      string `json:"error"`
	}
	_ = json.Unmarshal(body, &done)
	if status != http.StatusOK || done.RedirectTo == "" {
		return "", fmt.Sprintf("Finishing the login was refused (%d %s).", status, done.Error)
	}
	return done.RedirectTo, ""
}

// browse sends one browser request. AuthSec's own pages are reached on the
// local listener under the canonical host; anything else (Hydra) is fetched
// as is.
func (s *PlaygroundRunService) browse(ctx context.Context, client *http.Client, method string, u *url.URL, body io.Reader, contentType string) (*http.Response, error) {
	target := u.String()
	host := ""
	if base, err := url.Parse(config.AppConfig.OAuthBaseURL()); err == nil && strings.EqualFold(u.Host, base.Host) {
		target, host = selfURL(u.RequestURI()), base.Host
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, err
	}
	if host != "" {
		req.Host = host
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", "text/html,application/json")
	req.Header.Set("User-Agent", "playground-auto-sign-in/1.0")
	return client.Do(req)
}

func (s *PlaygroundRunService) selfJSON(ctx context.Context, path string, body []byte, bearer string) (int, []byte, error) {
	req, err := newSelfRequest(ctx, path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "playground-auto-sign-in/1.0")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := s.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(res.Body, 256*1024))
	return res.StatusCode, out, nil
}

func resolveLocation(base *url.URL, loc string) string {
	if loc == "" {
		return ""
	}
	ref, err := url.Parse(loc)
	if err != nil {
		return loc
	}
	return base.ResolveReference(ref).String()
}

func pageSnippet(b []byte) string {
	t := strings.TrimSpace(string(b))
	if len(t) > 160 {
		t = t[:160] + "…"
	}
	return t
}

