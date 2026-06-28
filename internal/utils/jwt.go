package utils

import (
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// ── Helpers ───────────────────────────────────────────────────────────────────

func parseDurationToSeconds(duration string) int {
	if len(duration) < 2 {
		return 900
	}
	unit := duration[len(duration)-1]
	num := 0
	for _, c := range duration[:len(duration)-1] {
		if c < '0' || c > '9' {
			return 900
		}
		num = num*10 + int(c-'0')
	}

	switch unit {
	case 's':
		return num
	case 'm':
		return num * 60
	case 'h':
		return num * 3600
	case 'd':
		return num * 86400
	default:
		return 900
	}
}

// ── Access Token ──────────────────────────────────────────────────────────────

type AccessTokenClaims struct {
	Email string `json:"email"`
	Type  string `json:"type"`
	jwt.RegisteredClaims
}

func SignAccessToken(userID, email, secret string, expiresInStr string) (string, int, error) {
	expiresIn := parseDurationToSeconds(expiresInStr)
	now := time.Now()

	claims := AccessTokenClaims{
		Email: email,
		Type:  "access",
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   userID,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Duration(expiresIn) * time.Second)),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString([]byte(secret))
	if err != nil {
		return "", 0, err
	}

	return signed, expiresIn, nil
}

func VerifyAccessToken(tokenStr, secret string) (*AccessTokenClaims, error) {
	token, err := jwt.ParseWithClaims(tokenStr, &AccessTokenClaims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return []byte(secret), nil
	})

	if err != nil {
		return nil, err
	}

	claims, ok := token.Claims.(*AccessTokenClaims)
	if !ok || !token.Valid {
		return nil, InvalidToken()
	}

	if claims.Type != "access" {
		return nil, InvalidToken("Wrong token type")
	}

	return claims, nil
}

// ── Refresh Token ─────────────────────────────────────────────────────────────

type RefreshTokenClaims struct {
	JTI    string `json:"jti"`
	Family string `json:"family"`
	Type   string `json:"type"`
	jwt.RegisteredClaims
}

type RefreshTokenResult struct {
	Token     string
	JTI       string
	ExpiresAt time.Time
}

func SignRefreshToken(userID, family, secret string, expiresInStr string) (*RefreshTokenResult, error) {
	jti := uuid.New().String()
	expiresIn := parseDurationToSeconds(expiresInStr)
	expiresAt := time.Now().Add(time.Duration(expiresIn) * time.Second)

	claims := RefreshTokenClaims{
		JTI:    jti,
		Family: family,
		Type:   "refresh",
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   userID,
			ID:        jti,
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString([]byte(secret))
	if err != nil {
		return nil, err
	}

	return &RefreshTokenResult{
		Token:     signed,
		JTI:       jti,
		ExpiresAt: expiresAt,
	}, nil
}

func VerifyRefreshToken(tokenStr, secret string) (*RefreshTokenClaims, error) {
	token, err := jwt.ParseWithClaims(tokenStr, &RefreshTokenClaims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return []byte(secret), nil
	})

	if err != nil {
		return nil, err
	}

	claims, ok := token.Claims.(*RefreshTokenClaims)
	if !ok || !token.Valid {
		return nil, InvalidToken("Invalid refresh token")
	}

	if claims.Type != "refresh" {
		return nil, InvalidToken("Wrong token type")
	}

	return claims, nil
}

// ── Build Token Pair ──────────────────────────────────────────────────────────

type BuildTokenPairResult struct {
	TokenPair *TokenPairResult
	JTI       string
	ExpiresAt time.Time
	Family    string
}

type TokenPairResult struct {
	AccessToken  string `json:"accessToken"`
	RefreshToken string `json:"refreshToken"`
	ExpiresIn    int    `json:"expiresIn"`
}

func BuildTokenPair(userID, email, familyStr, accessSecret, refreshSecret, accessExpiresIn, refreshExpiresIn string) (*BuildTokenPairResult, error) {
	family := familyStr
	if family == "" {
		family = uuid.New().String()
	}

	accessToken, expiresIn, err := SignAccessToken(userID, email, accessSecret, accessExpiresIn)
	if err != nil {
		return nil, err
	}

	refreshResult, err := SignRefreshToken(userID, family, refreshSecret, refreshExpiresIn)
	if err != nil {
		return nil, err
	}

	return &BuildTokenPairResult{
		TokenPair: &TokenPairResult{
			AccessToken:  accessToken,
			RefreshToken: refreshResult.Token,
			ExpiresIn:    expiresIn,
		},
		JTI:       refreshResult.JTI,
		ExpiresAt: refreshResult.ExpiresAt,
		Family:    family,
	}, nil
}
