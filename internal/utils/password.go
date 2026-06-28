package utils

import (
	"unicode"

	"golang.org/x/crypto/bcrypt"
)

const SALT_ROUNDS = 12

func HashPassword(password string) (string, error) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), SALT_ROUNDS)
	if err != nil {
		return "", err
	}
	return string(bytes), nil
}

func ComparePassword(plaintext, hash string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(plaintext))
	return err == nil
}

type PasswordStrengthResult struct {
	Valid  bool
	Errors []string
}

func ValidatePasswordStrength(password string) PasswordStrengthResult {
	var errors []string

	if len(password) < 8 {
		errors = append(errors, "At least 8 characters required")
	}
	if len(password) > 128 {
		errors = append(errors, "Maximum 128 characters allowed")
	}

	var hasUpper, hasLower, hasDigit, hasSpecial bool
	for _, ch := range password {
		switch {
		case unicode.IsUpper(ch):
			hasUpper = true
		case unicode.IsLower(ch):
			hasLower = true
		case unicode.IsDigit(ch):
			hasDigit = true
		case unicode.IsPunct(ch) || unicode.IsSymbol(ch):
			hasSpecial = true
		}
	}

	if !hasUpper {
		errors = append(errors, "At least one uppercase letter required")
	}
	if !hasLower {
		errors = append(errors, "At least one lowercase letter required")
	}
	if !hasDigit {
		errors = append(errors, "At least one number required")
	}
	if !hasSpecial {
		errors = append(errors, "At least one special character required")
	}

	return PasswordStrengthResult{
		Valid:  len(errors) == 0,
		Errors: errors,
	}
}
