package unit

import (
	"strings"
	"testing"

	"github.com/authsec-ai/authsec/utils"
)

// ── ValidateEmail ─────────────────────────────────────────────────────────────

func TestValidateEmail_Valid(t *testing.T) {
	valid := []string{
		"user@example.com",
		"user.name+tag@sub.domain.org",
		"user@domain.co.uk",
	}
	for _, email := range valid {
		if err := utils.ValidateEmail(email); err != nil {
			t.Errorf("ValidateEmail(%q) unexpected error: %v", email, err)
		}
	}
}

func TestValidateEmail_Invalid(t *testing.T) {
	invalid := []string{
		"",
		"notanemail",
		"missing@",
		"@nodomain.com",
		strings.Repeat("a", 255) + "@example.com",
	}
	for _, email := range invalid {
		if err := utils.ValidateEmail(email); err == nil {
			t.Errorf("ValidateEmail(%q) should have failed", email)
		}
	}
}

// ── ValidatePassword ──────────────────────────────────────────────────────────

func TestValidatePassword_Valid(t *testing.T) {
	valid := []string{
		"Abcdefgh1!",
		"SuperSecure123@",
		"P@ssw0rd!!Longer",
	}
	for _, pw := range valid {
		if err := utils.ValidatePassword(pw); err != nil {
			t.Errorf("ValidatePassword(%q) unexpected error: %v", pw, err)
		}
	}
}

func TestValidatePassword_TooShort(t *testing.T) {
	if err := utils.ValidatePassword("Ab1!"); err == nil {
		t.Error("ValidatePassword: should reject < 10 chars")
	}
}

func TestValidatePassword_TooLong(t *testing.T) {
	if err := utils.ValidatePassword(strings.Repeat("Aa1!", 33)); err == nil {
		t.Error("ValidatePassword: should reject > 128 chars")
	}
}

func TestValidatePassword_MissingUppercase(t *testing.T) {
	if err := utils.ValidatePassword("alllower1!"); err == nil {
		t.Error("ValidatePassword: should require uppercase")
	}
}

func TestValidatePassword_MissingLowercase(t *testing.T) {
	if err := utils.ValidatePassword("ALLUPPER1!"); err == nil {
		t.Error("ValidatePassword: should require lowercase")
	}
}

func TestValidatePassword_MissingDigit(t *testing.T) {
	if err := utils.ValidatePassword("NoDigitHere!"); err == nil {
		t.Error("ValidatePassword: should require a digit")
	}
}

func TestValidatePassword_MissingSpecial(t *testing.T) {
	if err := utils.ValidatePassword("NoSpecial123"); err == nil {
		t.Error("ValidatePassword: should require a special character")
	}
}

// ── ValidateUUID ──────────────────────────────────────────────────────────────

func TestValidateUUID_Valid(t *testing.T) {
	valid := []string{
		"550e8400-e29b-41d4-a716-446655440000",
		"00000000-0000-0000-0000-000000000001",
	}
	for _, id := range valid {
		if err := utils.ValidateUUID(id, "id"); err != nil {
			t.Errorf("ValidateUUID(%q) unexpected error: %v", id, err)
		}
	}
}

func TestValidateUUID_Invalid(t *testing.T) {
	invalid := []string{"", "not-a-uuid", "550e8400e29b41d4a716446655440000"}
	for _, id := range invalid {
		if err := utils.ValidateUUID(id, "id"); err == nil {
			t.Errorf("ValidateUUID(%q) should have failed", id)
		}
	}
}

// ── ValidateName ─────────────────────────────────────────────────────────────

func TestValidateName_Valid(t *testing.T) {
	if err := utils.ValidateName("Alice Smith", "name", true); err != nil {
		t.Errorf("ValidateName: valid name should pass, got %v", err)
	}
}

func TestValidateName_XSSPayload(t *testing.T) {
	if err := utils.ValidateName("<script>alert(1)</script>", "name", true); err == nil {
		t.Error("ValidateName: XSS payload should fail")
	}
}
