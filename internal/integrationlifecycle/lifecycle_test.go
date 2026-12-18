package integrationlifecycle

import (
	"testing"
	"time"
)

// The §13 matrix and the state derivation, row by row.
func TestOfMatrix(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name string
		in   Input
		want string
		caps Capabilities
	}{
		{"connected", Input{Status: "active"}, Connected,
			Capabilities{true, Yes, Yes, Yes, Yes, ReconnectUpdate, No, ArchiveNone, true}},
		{"error is access lost", Input{Status: "error"}, AccessLost,
			Capabilities{true, InventoryStale, ScanRecovery, Yes, Yes, Yes, No, ArchiveNone, true}},
		{"access-lost rule", Input{Status: "active", AccessLost: true}, AccessLost,
			Capabilities{true, InventoryStale, ScanRecovery, Yes, Yes, Yes, No, ArchiveNone, true}},
		{"removing", Input{Status: "revoked", RevokedAt: &now}, Removing,
			Capabilities{true, No, No, No, RemoveRetry, No, PurgeWait, ArchiveTransitioning, true}},
		{"removed", Input{Status: "revoked", RevokedAt: &now, ArchivedAt: &now}, Removed,
			Capabilities{true, No, No, No, No, Yes, Yes, Yes, true}},
		{"purging", Input{Status: "revoked", ArchivedAt: &now, PurgeStartedAt: &now}, Purging,
			Capabilities{true, No, No, No, No, No, PurgeRetry, ArchiveRestricted, true}},
		{"historical purged row", Input{Status: "revoked", ArchivedAt: &now, PurgedAt: &now}, Purging,
			Capabilities{true, No, No, No, No, No, PurgeRetry, ArchiveRestricted, true}},
		{"purged_at on an active row is never connected", Input{Status: "active", PurgedAt: &now}, Purging,
			Capabilities{true, No, No, No, No, No, PurgeRetry, ArchiveRestricted, true}},
	}
	for _, c := range cases {
		l := Of(c.in)
		if l.State != c.want || l.Capabilities != c.caps {
			t.Errorf("%s: got %s %+v, want %s %+v", c.name, l.State, l.Capabilities, c.want, c.caps)
		}
	}
	if l := Of(Input{Status: "revoked", PurgedAt: &now}); l.Purge == nil || !l.Purge.Historical {
		t.Errorf("historical purge not marked: %+v", l.Purge)
	}
}

func TestAllowed(t *testing.T) {
	now := time.Now()
	removing := Of(Input{Status: "revoked"})
	removed := Of(Input{Status: "revoked", ArchivedAt: &now})
	purging := Of(Input{Status: "revoked", PurgeStartedAt: &now})
	live := Of(Input{Status: "active"})
	for _, c := range []struct {
		l    Lifecycle
		a    Action
		code string
	}{
		{live, ActionScan, ""}, {live, ActionSetup, ""}, {live, ActionReconnect, ""}, {live, ActionPurge, CodeNotRemoved},
		{removing, ActionPurge, CodeRemoving}, {removing, ActionReconnect, CodeRemoving}, {removing, ActionScan, CodeRemoving},
		{removed, ActionPurge, ""}, {removed, ActionReconnect, ""}, {removed, ActionSetup, CodeRemoved},
		{purging, ActionPurge, ""}, {purging, ActionReconnect, CodePurgeIncomplete}, {purging, ActionScan, CodePurging},
	} {
		if got := c.l.Allowed(c.a).Code; got != c.code {
			t.Errorf("%s/%s: %q, want %q", c.l.State, c.a, got, c.code)
		}
	}
}
