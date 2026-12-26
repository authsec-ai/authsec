package utils

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"strings"
	"testing"
	"time"
)

func TestInvitationAlternatives(t *testing.T) {
	for _, tc := range []struct{ name, email, want string }{
		{" ", "", "A workspace administrator"},
		{" ", "admin@example.org", "admin@example.org"},
		{"Ada", "admin@example.org", "Ada"},
	} {
		inv := InvitationEmail{WorkspaceName: "<script>example</script>", InviterName: tc.name, InviterEmail: tc.email, Link: "https://example.org/accept#token=test-token", ExpiresAt: time.Date(2026, 12, 22, 23, 41, 0, 0, time.UTC)}
		raw, err := invitationMessage("sender@example.org", "recipient@example.org", inv)
		if err != nil {
			t.Fatal(err)
		}
		msg, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		kind, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
		if err != nil || kind != "multipart/alternative" || msg.Header.Get("Message-ID") == "" || msg.Header.Get("Date") == "" {
			t.Fatal("bad headers")
		}
		r := multipart.NewReader(msg.Body, params["boundary"])
		for _, typ := range []string{"text/plain", "text/html"} {
			part, err := r.NextPart()
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(part)
			if err != nil {
				t.Fatal(err)
			}
			body := string(data)
			if !strings.HasPrefix(part.Header.Get("Content-Type"), typ) || !strings.Contains(body, tc.want+" invited you") || !strings.Contains(body, inv.Link) || !strings.Contains(body, "22 December 2026 at 23:41 UTC") {
				t.Errorf("invalid %s invitation", typ)
			}
			if typ == "text/html" && (strings.Contains(body, "<script>") || !strings.Contains(body, `href="`+inv.Link+`"`) || !strings.Contains(body, ">Accept invitation</a>")) {
				t.Error("unsafe HTML or invalid button")
			}
		}
	}
}
