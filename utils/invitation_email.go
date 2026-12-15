package utils

import (
	"fmt"
	"log"
	"net/smtp"
	"time"

	"github.com/authsec-ai/authsec/config"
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
	inviter := inv.InviterName
	if inviter == "" {
		inviter = inv.InviterEmail
	}
	subject := fmt.Sprintf("You are invited to administer %s on AuthSec", inv.WorkspaceName)
	body := fmt.Sprintf(`Hello,

%s invited you to administer the workspace %q on AuthSec.

Open this link to accept: you will choose your own password and set up your own
second factor (a passkey or an authenticator app).

%s

The link works once and expires on %s (UTC). If it has expired, ask %s to send
a new invitation.

If you did not expect this invitation, ignore this email.

Regards,
AuthSec Team
`, inviter, inv.WorkspaceName, inv.Link, inv.ExpiresAt.UTC().Format("2 January 2006 15:04"), inviter)
	err := smtp.SendMail(fmt.Sprintf("%s:%s", smtpHost, smtpPort), smtp.PlainAuth("", smtpUser, smtpPass, smtpHost),
		smtpUser, []string{to}, buildEmailMessage(to, subject, body))
	if err != nil {
		log.Printf("SendInvitationEmail: failed to send to %s: %v", to, err)
	}
	return err
}

// SendInvitationEmail sends a workspace invitation through SendInvitationEmailFunc.
func SendInvitationEmail(to string, inv InvitationEmail) error {
	return SendInvitationEmailFunc(to, inv)
}
