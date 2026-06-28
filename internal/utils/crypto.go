package utils

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
)

// GenerateSecureToken generates a cryptographically secure random token (URL-safe base64).
// Used for email verification and password reset.
func GenerateSecureToken(bytes int) string {
	if bytes <= 0 {
		bytes = 32
	}
	b := make([]byte, bytes)
	if _, err := rand.Read(b); err != nil {
		panic("failed to generate secure token: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// HashToken hashes a token for storage in DB (so raw tokens are never stored).
func HashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// SafeCompare does constant-time comparison to prevent timing attacks.
func SafeCompare(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
