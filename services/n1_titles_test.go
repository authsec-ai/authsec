package services

import (
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

// N1-6 (PR #114 review §2, SPEC §3 claim boundaries): a refused call's title
// says "attempted and refused"; an identity without an AI label is never
// called "not an agent".
func TestN1TitlesClaimOnlyWhatTheEvidenceShows(t *testing.T) {
	refused := agentruntime.Event{PrincipalType: "AWSAccount", ErrorCode: "AccessDenied", AuthorizationDenied: true}
	failed := agentruntime.Event{PrincipalType: "AWSAccount", ErrorCode: "NoSuchKey"}
	ok := agentruntime.Event{PrincipalType: "AWSAccount"}
	anon := agentruntime.Subject{Name: "anonymous caller (account 1)", Label: AgentAlertLabelUnresolved}
	for _, c := range []struct {
		d    detect.ID
		e    agentruntime.Event
		want string
	}{
		{detect.RAnonS3, refused, "Anonymous S3 read attempted and refused: "},
		{detect.RAnonS3, failed, "Anonymous S3 read attempted: "},
		{detect.RAnonS3, ok, "Anonymous S3 read: "},
		{detect.RLogSecretSearch, refused, "Log search for secrets attempted and refused: "},
		{detect.RLogSecretSearch, ok, "Searched logs for secrets: "},
		{detect.D5, refused, "Attempted outside its grant and refused: "},
	} {
		if got := agentAlertClaimTitle(anon, c.d, c.e); !strings.HasPrefix(got, c.want) {
			t.Errorf("%s on %+v: title %q, want prefix %q", c.d, c.e.ErrorCode, got, c.want)
		}
	}
	for _, subj := range []agentruntime.Subject{{IdentityID: uuid.New(), Name: "ci"}, anon} {
		title := agentAlertClaimTitle(subj, detect.D1, agentruntime.Event{PrincipalType: "AssumedRole"})
		if strings.Contains(title, "not an agent") || !strings.Contains(title, "no agent label") {
			t.Errorf("unlabelled subject %q: title %q", subj.Label, title)
		}
	}
	if title := agentAlertClaimTitle(agentruntime.Subject{Name: "bot", Label: agentruntime.LabelAgent}, detect.D1, ok); title != "Read a secret: bot (agent)" {
		t.Errorf("agent title %q", title)
	}
}
