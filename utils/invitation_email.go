package utils

import (
	"fmt"
	"html/template"
	"log"
	"net/smtp"
	"strings"
	"time"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/notify"
)

// InvitationEmail is what an invitation email says: who invited the person,
// to which workspace, and the single-use link (which carries the token).
type InvitationEmail struct {
	WorkspaceName string
	InviterName   string
	InviterEmail  string
	Link          string
	ExpiresAt     time.Time
}

// ErrSMTPNotConfigured means no email can be sent from this deployment.
var ErrSMTPNotConfigured = fmt.Errorf("SMTP configuration is incomplete")

// SendInvitationEmailFunc sends a workspace invitation (AS-253). It replaces
// the emailed temporary password: the email carries a single-use link and no
// credential. A variable so tests can capture the link instead of sending.
var SendInvitationEmailFunc = func(to string, inv InvitationEmail) error {
	if config.AppConfig == nil {
		return ErrSMTPNotConfigured
	}
	smtpHost := config.AppConfig.SMTPHost
	smtpPort := config.AppConfig.SMTPPort
	smtpUser := config.AppConfig.SMTPUser
	smtpPass := config.AppConfig.SMTPPassword
	if smtpHost == "" || smtpPort == "" || smtpUser == "" || smtpPass == "" {
		return ErrSMTPNotConfigured
	}
	from := notify.SMTPConfig{User: smtpUser, FromName: config.AppConfig.SMTPFromName}.FromHeader()
	message, err := invitationMessage(from, to, inv)
	if err != nil {
		return err
	}
	err = smtp.SendMail(fmt.Sprintf("%s:%s", smtpHost, smtpPort), smtp.PlainAuth("", smtpUser, smtpPass, smtpHost),
		smtpUser, []string{to}, message)
	if err != nil {
		log.Printf("SendInvitationEmail: failed to send to %s: %v", to, err)
	}
	return err
}

// SendInvitationEmail sends a workspace invitation through SendInvitationEmailFunc.
func SendInvitationEmail(to string, inv InvitationEmail) error {
	return SendInvitationEmailFunc(to, inv)
}

var invitationHTML = template.Must(template.New("invite").Parse(`
<!doctype html><html lang="en"><body style="margin:0;background:#f6f7f2;color:#20221c;font:16px/1.5 Arial,sans-serif">
<div style="max-width:520px;margin:24px auto;padding:28px;background:white;border:1px solid #dedfd8;border-radius:16px">
<strong style="font-size:20px">AuthSec</strong>
<h1 style="font-size:24px;margin:20px 0 8px">Join your workspace</h1>
<p>{{.Inviter}} invited you to join <strong>{{.Workspace}}</strong> as an administrator.</p>
<p>Sign in or create your account to accept. You may need to set up a passkey or an authenticator app.</p>
<table role="presentation" cellspacing="0" cellpadding="0"><tr><td bgcolor="#d4e800" style="border-radius:24px;padding:12px 22px"><a style="color:#161810;text-decoration:none;font-weight:bold" href="{{.Link}}">Accept invitation</a></td></tr></table>
<p style="font-size:14px;color:#51544b">This link works once and expires on {{.Expiry}}. If it expires, ask a workspace administrator for a new invitation.</p>
<p style="font-size:14px;color:#51544b">If you didn’t expect this invitation, ignore this email.</p>
</div></body></html>`))

func invitationMessage(from, to string, inv InvitationEmail) ([]byte, error) {
	inviter := strings.TrimSpace(inv.InviterName)
	if inviter == "" {
		inviter = strings.TrimSpace(inv.InviterEmail)
	}
	if inviter == "" {
		inviter = "A workspace administrator"
	}
	workspace := strings.TrimSpace(inv.WorkspaceName)
	if workspace == "" {
		workspace = "an AuthSec workspace"
	}
	expiry := inv.ExpiresAt.UTC().Format("2 January 2006 at 15:04 UTC")
	var html strings.Builder
	if err := invitationHTML.Execute(&html, struct{ Inviter, Workspace, Link, Expiry string }{inviter, workspace, inv.Link, expiry}); err != nil {
		return nil, err
	}
	plain := fmt.Sprintf(`%s invited you to join %q as an administrator.

Sign in or create your account to accept. You may need to set up a passkey or an authenticator app.

Accept invitation:
%s

This link works once and expires on %s. If it expires, ask a workspace administrator for a new invitation.

If you didn't expect this invitation, ignore this email.
`, inviter, workspace, inv.Link, expiry)
	return notify.BuildAlternative(from, to, "You're invited to join an AuthSec workspace", plain, html.String())
}
