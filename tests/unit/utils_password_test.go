package unit

import (
	"testing"

	"github.com/authsec-ai/authsec/utils"
)

func TestCheckPassword_CorrectPassword(t *testing.T) {
	hash, err := utils.HashPassword("Correct1!")
	if err != nil {
		t.Fatalf("HashPassword error: %v", err)
	}
	if !utils.CheckPassword(hash, "Correct1!") {
		t.Error("CheckPassword: correct password should return true")
	}
}

func TestCheckPassword_WrongPassword(t *testing.T) {
	hash, _ := utils.HashPassword("Correct1!")
	if utils.CheckPassword(hash, "Wrong1!") {
		t.Error("CheckPassword: wrong password should return false")
	}
}
