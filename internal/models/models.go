package models

import "time"

// ── Users ─────────────────────────────────────────────────────────────────────

type User struct {
	ID             string     `json:"id" db:"id"`
	Email          string     `json:"email" db:"email"`
	Name           string     `json:"name" db:"name"`
	AvatarURL      *string    `json:"avatarUrl,omitempty" db:"avatar_url"`
	PasswordHash   *string    `json:"-" db:"password_hash"`
	EmailVerified  bool       `json:"emailVerified" db:"email_verified"`
	IsActive       bool       `json:"isActive" db:"is_active"`
	CreatedAt      time.Time  `json:"createdAt" db:"created_at"`
	UpdatedAt      time.Time  `json:"updatedAt" db:"updated_at"`
	LastLoginAt    *time.Time `json:"lastLoginAt,omitempty" db:"last_login_at"`
}

// PublicUser is the safe-to-expose user representation
type PublicUser struct {
	ID            string     `json:"id"`
	Email         string     `json:"email"`
	Name          string     `json:"name"`
	AvatarURL     *string    `json:"avatarUrl,omitempty"`
	EmailVerified bool       `json:"emailVerified"`
	CreatedAt     time.Time  `json:"createdAt"`
}

func (u *User) ToPublic() PublicUser {
	return PublicUser{
		ID:            u.ID,
		Email:         u.Email,
		Name:          u.Name,
		AvatarURL:     u.AvatarURL,
		EmailVerified: u.EmailVerified,
		CreatedAt:     u.CreatedAt,
	}
}

// ── OAuth Accounts ────────────────────────────────────────────────────────────

type OAuthProvider string

const (
	OAuthGoogle OAuthProvider = "google"
	OAuthGitHub OAuthProvider = "github"
)

type OAuthAccount struct {
	ID                string         `json:"id" db:"id"`
	UserID            string         `json:"userId" db:"user_id"`
	Provider          OAuthProvider  `json:"provider" db:"provider"`
	ProviderAccountID string         `json:"providerAccountId" db:"provider_account_id"`
	AccessToken       *string        `json:"-" db:"access_token"`
	RefreshToken      *string        `json:"-" db:"refresh_token"`
	ExpiresAt         *time.Time     `json:"expiresAt,omitempty" db:"expires_at"`
	CreatedAt         time.Time      `json:"createdAt" db:"created_at"`
	UpdatedAt         time.Time      `json:"updatedAt" db:"updated_at"`
}

// ── Refresh Tokens ────────────────────────────────────────────────────────────

type RefreshToken struct {
	ID        string    `json:"id" db:"id"`
	UserID    string    `json:"userId" db:"user_id"`
	TokenHash string    `json:"-" db:"token_hash"`
	UserAgent *string   `json:"userAgent,omitempty" db:"user_agent"`
	IPAddress *string   `json:"ipAddress,omitempty" db:"ip_address"`
	Family    string    `json:"-" db:"family"`
	IsRevoked bool      `json:"-" db:"is_revoked"`
	ExpiresAt time.Time `json:"expiresAt" db:"expires_at"`
	CreatedAt time.Time `json:"createdAt" db:"created_at"`
}

// SessionInfo is the safe-to-expose session representation
type SessionInfo struct {
	ID        string    `json:"id"`
	UserAgent *string   `json:"userAgent,omitempty"`
	IPAddress *string   `json:"ipAddress,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// ── Verification Tokens ───────────────────────────────────────────────────────

type TokenType string

const (
	TokenEmailVerification TokenType = "email_verification"
	TokenPasswordReset     TokenType = "password_reset"
)

type VerificationToken struct {
	ID        string     `json:"id" db:"id"`
	UserID    string     `json:"userId" db:"user_id"`
	TokenHash string     `json:"-" db:"token_hash"`
	Type      TokenType  `json:"type" db:"type"`
	ExpiresAt time.Time  `json:"expiresAt" db:"expires_at"`
	UsedAt    *time.Time `json:"usedAt,omitempty" db:"used_at"`
	CreatedAt time.Time  `json:"createdAt" db:"created_at"`
}

// ── OAuth Profile ─────────────────────────────────────────────────────────────

type OAuthProfile struct {
	Provider          OAuthProvider `json:"provider"`
	ProviderAccountID string        `json:"providerAccountId"`
	Email             string        `json:"email"`
	Name              string        `json:"name"`
	AvatarURL         string        `json:"avatarUrl,omitempty"`
	AccessToken       string        `json:"accessToken,omitempty"`
	RefreshToken      string        `json:"refreshToken,omitempty"`
	ExpiresAt         *time.Time    `json:"expiresAt,omitempty"`
}

// ── Token Pair ────────────────────────────────────────────────────────────────

type TokenPair struct {
	AccessToken  string `json:"accessToken"`
	RefreshToken string `json:"refreshToken"`
	ExpiresIn    int    `json:"expiresIn"` // access token TTL in seconds
}

type AuthResponse struct {
	User   PublicUser `json:"user"`
	Tokens TokenPair  `json:"tokens"`
}

// ── Session Meta ──────────────────────────────────────────────────────────────

type SessionMeta struct {
	UserAgent string
	IPAddress string
}

// ── User Profile Update ───────────────────────────────────────────────────────

type UserProfileUpdate struct {
	Name      *string `json:"name" validate:"omitempty,min=2,max=100"`
	AvatarURL *string `json:"avatarUrl" validate:"omitempty,url"`
}

// ── OAuth Account Info (for profile) ──────────────────────────────────────────

type OAuthAccountInfo struct {
	Provider  OAuthProvider `json:"provider"`
	CreatedAt time.Time     `json:"createdAt"`
}
