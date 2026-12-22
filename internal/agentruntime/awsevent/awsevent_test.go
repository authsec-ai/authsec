package awsevent

import "testing"

// TestNamesPinned pins the aws_event/1 manifest: 65 names in contract order
// and the SHA-256 of the names joined with "\n". A change here is
// aws_event/2, never an edit.
func TestNamesPinned(t *testing.T) {
	const want = "53a4e7d3525f3823af0402a4932f48e9624c58a884029c5c8e0c5374a6ae1c0f"
	if Dim() != 65 {
		t.Fatalf("Dim() = %d, want 65", Dim())
	}
	if got := Checksum(); got != want {
		t.Fatalf("Checksum() = %s, want %s", got, want)
	}
	for i, n := range map[int]string{0: "who.role", 21: "act.read", 35: "out.denied", 37: "new.action", 43: "base.actions_known",
		45: "rate.denied_15m", 48: "res.crown_jewel", 50: "rule.count", 64: "ctx.historical"} {
		if Names[i] != n {
			t.Errorf("Names[%d] = %s, want %s", i, Names[i], n)
		}
	}
}
