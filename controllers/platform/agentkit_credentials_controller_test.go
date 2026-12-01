package platform

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/models"
	"github.com/google/uuid"
)

// With native tokens off, no token is minted and the reason is the setting,
// so the machine and the console can say so instead of a generic failure.
func TestMintAgentKitTokenNativeTokensOff(t *testing.T) {
	prev := config.AppConfig
	t.Cleanup(func() { config.AppConfig = prev })
	for _, cfg := range []*config.Config{nil, {XAANativeSealer: false}} {
		config.AppConfig = cfg
		_, err := (&OAuthASController{}).MintAgentKitToken(context.Background(),
			&models.AgentKitCredentialGrant{WorkspaceID: uuid.New(), MaxTTLSeconds: 600}, 0)
		if !errors.Is(err, ErrAgentKitTokensOff) {
			t.Errorf("config %+v: %v, want ErrAgentKitTokensOff", cfg, err)
		}
	}
}

// A token carries only the scopes both the grant names and the user's
// access gives.
func TestIntersectScopes(t *testing.T) {
	got := intersectScopes([]string{"flights:read", "flights:book", "admin"}, []string{"flights:book", "flights:read", "other"})
	if want := []string{"flights:read", "flights:book"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := intersectScopes([]string{"a"}, nil); len(got) != 0 {
		t.Errorf("nothing granted: %v", got)
	}
}
