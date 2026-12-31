package services

import (
	"errors"
	"testing"
	"time"
)

// The following tests verify the ConsentService constructor and that methods
// are correctly defined. Since ConsentService requires a real GORM DB with
// the oauth_consent_grants table, these are compile-time validation tests.

func TestParseConsentDuration(t *testing.T) {
	tests := []struct {
		name                 string
		choice, amount, unit string
		want                 time.Duration
		wantErr              bool
	}{
		{"just this once stores nothing", "once", "", "", 0, false},
		{"one hour preset", "1h", "", "", time.Hour, false},
		{"one day preset", "1d", "", "", 24 * time.Hour, false},
		{"seven days preset", "7d", "", "", 7 * 24 * time.Hour, false},
		{"thirty days preset", "30d", "", "", 30 * 24 * time.Hour, false},
		{"custom minutes", "custom", "45", "minutes", 45 * time.Minute, false},
		{"custom hours", "custom", "2", "hours", 2 * time.Hour, false},
		{"custom days at the maximum", "custom", "365", "days", 365 * 24 * time.Hour, false},
		{"custom below the minimum", "custom", "4", "minutes", 0, true},
		{"custom above the maximum", "custom", "366", "days", 0, true},
		{"custom huge number does not overflow", "custom", "9223372036854775807", "minutes", 0, true},
		{"custom zero", "custom", "0", "hours", 0, true},
		{"custom negative", "custom", "-3", "hours", 0, true},
		{"custom not a number", "custom", "two", "hours", 0, true},
		{"custom decimal", "custom", "1.5", "hours", 0, true},
		{"custom trailing junk", "custom", "3h", "hours", 0, true},
		{"custom unknown unit", "custom", "3", "weeks", 0, true},
		{"unknown preset", "90d", "", "", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseConsentDuration(tt.choice, tt.amount, tt.unit)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected an error, got %v", got)
				}
				if !errors.Is(err, ErrInvalidConsentDuration) {
					t.Fatalf("error %v is not ErrInvalidConsentDuration", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}
