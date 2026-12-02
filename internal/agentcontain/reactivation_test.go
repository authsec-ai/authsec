package agentcontain

import (
	"context"
	"errors"
	"testing"
)

// keyOnlyAWS records SetAccessKeyStatus calls; every other method panics.
type keyOnlyAWS struct {
	AWS
	calls []bool
}

func (k *keyOnlyAWS) SetAccessKeyStatus(_ context.Context, _, _ string, active bool) error {
	k.calls = append(k.calls, active)
	return nil
}

// SecOps F1 (§7.1): no request reactivates a key; the refusal is explicit
// and made before AWS is called.
func TestRefuseReactivation(t *testing.T) {
	inner := &keyOnlyAWS{}
	a := RefuseReactivation(inner)
	if err := a.SetAccessKeyStatus(context.Background(), "bot", "AKIAEXAMPLEKEY000001", true); !errors.Is(err, ErrKeyReactivation) {
		t.Fatalf("reactivation: %v", err)
	}
	if len(inner.calls) != 0 {
		t.Fatalf("AWS was called: %v", inner.calls)
	}
	if err := a.SetAccessKeyStatus(context.Background(), "bot", "AKIAEXAMPLEKEY000001", false); err != nil || len(inner.calls) != 1 || inner.calls[0] {
		t.Fatalf("deactivation: %v %v", err, inner.calls)
	}
	if RefuseReactivation(a) != a {
		t.Fatal("wrapped twice")
	}
}
