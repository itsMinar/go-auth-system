package services

import (
	"context"
	"time"

	"auth-system/internal/database"
	"auth-system/internal/models"
	"auth-system/internal/utils"

	"github.com/jackc/pgx/v5"
)

type AuthService struct {
	DB          *database.DB
	Config      *AuthServiceConfig
	EmailSender *utils.EmailSender
}

type AuthServiceConfig struct {
	AccessSecret  string
	RefreshSecret string
	AccessExpiry  string
	RefreshExpiry string
	AppURL        string
	ClientURL     string
}

func NewAuthService(db *database.DB, cfg *AuthServiceConfig, emailSender *utils.EmailSender) *AuthService {
	return &AuthService{
		DB:          db,
		Config:      cfg,
		EmailSender: emailSender,
	}
}

// ── Session Management ────────────────────────────────────────────────────────

func (s *AuthService) createSession(ctx context.Context, userID, email string, meta models.SessionMeta, family ...string) (*models.TokenPair, error) {
	familyStr := ""
	if len(family) > 0 {
		familyStr = family[0]
	}

	result, err := utils.BuildTokenPair(userID, email, familyStr,
		s.Config.AccessSecret, s.Config.RefreshSecret,
		s.Config.AccessExpiry, s.Config.RefreshExpiry,
	)
	if err != nil {
		return nil, utils.InternalError("Failed to generate tokens")
	}

	ipAddr := meta.IPAddress
	userAgent := meta.UserAgent

	_, err = s.DB.Pool.Exec(ctx,
		`INSERT INTO refresh_tokens (id, user_id, token_hash, family, user_agent, ip_address, expires_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		result.JTI, userID, utils.HashToken(result.TokenPair.RefreshToken),
		result.Family, userAgent, ipAddr, result.ExpiresAt,
	)
	if err != nil {
		return nil, utils.InternalError("Failed to store refresh token")
	}

	// Update last login
	_, _ = s.DB.Pool.Exec(ctx, `UPDATE users SET last_login_at = NOW() WHERE id = $1`, userID)

	return &models.TokenPair{
		AccessToken:  result.TokenPair.AccessToken,
		RefreshToken: result.TokenPair.RefreshToken,
		ExpiresIn:    result.TokenPair.ExpiresIn,
	}, nil
}

func (s *AuthService) getUserByID(ctx context.Context, userID string) (*models.User, error) {
	var user models.User
	var avatarURL, passwordHash *string
	var lastLoginAt *time.Time

	err := s.DB.Pool.QueryRow(ctx,
		`SELECT id, email, name, avatar_url, password_hash, email_verified, is_active, created_at, updated_at, last_login_at
		 FROM users WHERE id = $1`, userID,
	).Scan(&user.ID, &user.Email, &user.Name, &avatarURL, &passwordHash,
		&user.EmailVerified, &user.IsActive, &user.CreatedAt, &user.UpdatedAt, &lastLoginAt,
	)

	if err != nil {
		if err == pgx.ErrNoRows {
			return nil, nil
		}
		return nil, utils.InternalError("Database error")
	}

	user.AvatarURL = avatarURL
	user.PasswordHash = passwordHash
	user.LastLoginAt = lastLoginAt
	return &user, nil
}

func (s *AuthService) getUserByEmail(ctx context.Context, email string) (*models.User, error) {
	var user models.User
	var avatarURL, passwordHash *string
	var lastLoginAt *time.Time

	err := s.DB.Pool.QueryRow(ctx,
		`SELECT id, email, name, avatar_url, password_hash, email_verified, is_active, created_at, updated_at, last_login_at
		 FROM users WHERE email = $1`, email,
	).Scan(&user.ID, &user.Email, &user.Name, &avatarURL, &passwordHash,
		&user.EmailVerified, &user.IsActive, &user.CreatedAt, &user.UpdatedAt, &lastLoginAt,
	)

	if err != nil {
		if err == pgx.ErrNoRows {
			return nil, nil
		}
		return nil, utils.InternalError("Database error")
	}

	user.AvatarURL = avatarURL
	user.PasswordHash = passwordHash
	user.LastLoginAt = lastLoginAt
	return &user, nil
}

// ── Register ──────────────────────────────────────────────────────────────────

func (s *AuthService) Register(ctx context.Context, email, password, name string, meta models.SessionMeta) (*models.AuthResponse, error) {
	strength := utils.ValidatePasswordStrength(password)
	if !strength.Valid {
		return nil, utils.BadRequest("Password does not meet requirements", strength.Errors)
	}

	existing, err := s.getUserByEmail(ctx, email)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		return nil, utils.Conflict("An account with this email already exists")
	}

	passwordHash, err := utils.HashPassword(password)
	if err != nil {
		return nil, utils.InternalError("Failed to hash password")
	}

	var user models.User
	err = s.DB.Pool.QueryRow(ctx,
		`INSERT INTO users (email, name, password_hash) VALUES ($1, $2, $3)
		 RETURNING id, email, name, avatar_url, email_verified, is_active, created_at, updated_at, last_login_at`,
		email, name, passwordHash,
	).Scan(&user.ID, &user.Email, &user.Name, &user.AvatarURL,
		&user.EmailVerified, &user.IsActive, &user.CreatedAt, &user.UpdatedAt, &user.LastLoginAt,
	)
	if err != nil {
		return nil, utils.InternalError("Failed to create user")
	}

	// Send email verification
	if err := s.issueEmailVerification(ctx, user.ID, user.Email, name); err != nil {
		// Log but don't fail registration
		_ = err
	}

	tokens, err := s.createSession(ctx, user.ID, user.Email, meta)
	if err != nil {
		return nil, err
	}

	return &models.AuthResponse{
		User:   user.ToPublic(),
		Tokens: *tokens,
	}, nil
}

// ── Login ─────────────────────────────────────────────────────────────────────

func (s *AuthService) Login(ctx context.Context, email, password string, meta models.SessionMeta) (*models.AuthResponse, error) {
	user, err := s.getUserByEmail(ctx, email)
	if err != nil {
		return nil, err
	}

	// Always compare to prevent timing attacks even if user not found
	dummyHash := "$2a$12$invalidhashinvalidhashinvalidhashinvalidhashinvalidhash"
	storedHash := dummyHash
	if user != nil && user.PasswordHash != nil {
		storedHash = *user.PasswordHash
	}

	isValid := utils.ComparePassword(password, storedHash)

	if user == nil || !isValid || user.PasswordHash == nil {
		return nil, utils.InvalidCredentials()
	}

	if !user.IsActive {
		return nil, utils.AccountDisabled()
	}

	tokens, err := s.createSession(ctx, user.ID, user.Email, meta)
	if err != nil {
		return nil, err
	}

	return &models.AuthResponse{
		User:   user.ToPublic(),
		Tokens: *tokens,
	}, nil
}

// ── Refresh Token ─────────────────────────────────────────────────────────────

func (s *AuthService) RefreshAccessToken(ctx context.Context, rawToken string, meta models.SessionMeta) (*models.TokenPair, error) {
	claims, err := utils.VerifyRefreshToken(rawToken, s.Config.RefreshSecret)
	if err != nil {
		return nil, utils.InvalidToken("Invalid refresh token")
	}

	tokenHash := utils.HashToken(rawToken)

	// Get stored token
	var storedToken struct {
		ID        string
		UserID    string
		Family    string
		IsRevoked bool
		ExpiresAt time.Time
	}
	var userEmail string
	var userIsActive bool

	err = s.DB.Pool.QueryRow(ctx,
		`SELECT rt.id, rt.user_id, rt.family, rt.is_revoked, rt.expires_at, u.email, u.is_active
		 FROM refresh_tokens rt JOIN users u ON u.id = rt.user_id
		 WHERE rt.token_hash = $1`, tokenHash,
	).Scan(&storedToken.ID, &storedToken.UserID, &storedToken.Family,
		&storedToken.IsRevoked, &storedToken.ExpiresAt, &userEmail, &userIsActive,
	)

	if err != nil {
		if err == pgx.ErrNoRows {
			// Check if family exists (reuse attack detection)
			var familyCount int
			s.DB.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM refresh_tokens WHERE family = $1`, claims.Family).Scan(&familyCount)
			if familyCount > 0 {
				// Revoke entire family
				s.DB.Pool.Exec(ctx, `UPDATE refresh_tokens SET is_revoked = TRUE WHERE family = $1`, claims.Family)
				return nil, utils.InvalidToken("Token reuse detected — all sessions revoked")
			}
			return nil, utils.InvalidToken("Refresh token not found")
		}
		return nil, utils.InternalError("Database error")
	}

	if storedToken.IsRevoked {
		// Revoke entire family (reuse detection)
		s.DB.Pool.Exec(ctx, `UPDATE refresh_tokens SET is_revoked = TRUE WHERE family = $1`, storedToken.Family)
		return nil, utils.InvalidToken("Token reuse detected — all sessions revoked")
	}

	if storedToken.ExpiresAt.Before(time.Now()) {
		return nil, utils.NewAppError(utils.ErrTokenExpired, "Refresh token has expired", 401)
	}

	if !userIsActive {
		return nil, utils.AccountDisabled()
	}

	// Revoke the used refresh token (rotation)
	_, _ = s.DB.Pool.Exec(ctx, `UPDATE refresh_tokens SET is_revoked = TRUE WHERE id = $1`, storedToken.ID)

	// Issue new token pair in same family
	tokens, err := s.createSession(ctx, storedToken.UserID, userEmail, meta, storedToken.Family)
	if err != nil {
		return nil, err
	}

	return tokens, nil
}

// ── Logout ────────────────────────────────────────────────────────────────────

func (s *AuthService) Logout(ctx context.Context, rawToken string) error {
	tokenHash := utils.HashToken(rawToken)
	_, err := s.DB.Pool.Exec(ctx, `UPDATE refresh_tokens SET is_revoked = TRUE WHERE token_hash = $1`, tokenHash)
	return err
}

func (s *AuthService) LogoutAllDevices(ctx context.Context, userID string) error {
	_, err := s.DB.Pool.Exec(ctx, `UPDATE refresh_tokens SET is_revoked = TRUE WHERE user_id = $1`, userID)
	return err
}

// ── Email Verification ────────────────────────────────────────────────────────

func (s *AuthService) issueEmailVerification(ctx context.Context, userID, email, name string) error {
	token := utils.GenerateSecureToken(32)
	tokenHash := utils.HashToken(token)
	expiresAt := time.Now().Add(24 * time.Hour)

	_, err := s.DB.Pool.Exec(ctx,
		`INSERT INTO verification_tokens (user_id, token_hash, type, expires_at) VALUES ($1, $2, 'email_verification', $3)`,
		userID, tokenHash, expiresAt,
	)
	if err != nil {
		return err
	}

	return s.EmailSender.SendVerificationEmail(email, name, token, s.Config.AppURL)
}

func (s *AuthService) VerifyEmail(ctx context.Context, rawToken string) error {
	tokenHash := utils.HashToken(rawToken)

	var record struct {
		ID        string
		UserID    string
		Type      string
		ExpiresAt time.Time
		UsedAt    *time.Time
	}

	err := s.DB.Pool.QueryRow(ctx,
		`SELECT id, user_id, type, expires_at, used_at
		 FROM verification_tokens WHERE token_hash = $1 AND type = 'email_verification'`,
		tokenHash,
	).Scan(&record.ID, &record.UserID, &record.Type, &record.ExpiresAt, &record.UsedAt)

	if err != nil {
		if err == pgx.ErrNoRows {
			return utils.InvalidToken("Invalid or already used verification link")
		}
		return utils.InternalError("Database error")
	}

	if record.UsedAt != nil {
		return utils.InvalidToken("Invalid or already used verification link")
	}

	if record.ExpiresAt.Before(time.Now()) {
		return utils.NewAppError(utils.ErrTokenExpired, "Verification link has expired", 401)
	}

	// Use a transaction
	tx, err := s.DB.Pool.Begin(ctx)
	if err != nil {
		return utils.InternalError("Database error")
	}
	defer tx.Rollback(ctx)

	_, err = tx.Exec(ctx, `UPDATE users SET email_verified = TRUE WHERE id = $1`, record.UserID)
	if err != nil {
		return utils.InternalError("Database error")
	}

	_, err = tx.Exec(ctx, `UPDATE verification_tokens SET used_at = NOW() WHERE id = $1`, record.ID)
	if err != nil {
		return utils.InternalError("Database error")
	}

	return tx.Commit(ctx)
}

func (s *AuthService) ResendVerificationEmail(ctx context.Context, userID string) error {
	user, err := s.getUserByID(ctx, userID)
	if err != nil {
		return err
	}
	if user == nil {
		return utils.NotFound("User not found")
	}
	if user.EmailVerified {
		return utils.BadRequest("Email is already verified")
	}

	return s.issueEmailVerification(ctx, user.ID, user.Email, user.Name)
}

// ── Password Reset ────────────────────────────────────────────────────────────

func (s *AuthService) ForgotPassword(ctx context.Context, email string) error {
	user, err := s.getUserByEmail(ctx, email)
	if err != nil {
		return err
	}

	// Always succeed (don't leak whether email exists)
	if user == nil || user.PasswordHash == nil {
		return nil
	}

	token := utils.GenerateSecureToken(32)
	tokenHash := utils.HashToken(token)
	expiresAt := time.Now().Add(1 * time.Hour)

	_, err = s.DB.Pool.Exec(ctx,
		`INSERT INTO verification_tokens (user_id, token_hash, type, expires_at) VALUES ($1, $2, 'password_reset', $3)`,
		user.ID, tokenHash, expiresAt,
	)
	if err != nil {
		return utils.InternalError("Failed to create reset token")
	}

	return s.EmailSender.SendPasswordResetEmail(user.Email, user.Name, token, s.Config.ClientURL)
}

func (s *AuthService) ResetPassword(ctx context.Context, rawToken, newPassword string) error {
	strength := utils.ValidatePasswordStrength(newPassword)
	if !strength.Valid {
		return utils.BadRequest("Password does not meet requirements", strength.Errors)
	}

	tokenHash := utils.HashToken(rawToken)

	var record struct {
		ID        string
		UserID    string
		Type      string
		ExpiresAt time.Time
		UsedAt    *time.Time
	}

	err := s.DB.Pool.QueryRow(ctx,
		`SELECT id, user_id, type, expires_at, used_at
		 FROM verification_tokens WHERE token_hash = $1 AND type = 'password_reset'`,
		tokenHash,
	).Scan(&record.ID, &record.UserID, &record.Type, &record.ExpiresAt, &record.UsedAt)

	if err != nil {
		if err == pgx.ErrNoRows {
			return utils.InvalidToken("Invalid or already used reset link")
		}
		return utils.InternalError("Database error")
	}

	if record.UsedAt != nil {
		return utils.InvalidToken("Invalid or already used reset link")
	}

	if record.ExpiresAt.Before(time.Now()) {
		return utils.NewAppError(utils.ErrTokenExpired, "Reset link has expired", 401)
	}

	passwordHash, err := utils.HashPassword(newPassword)
	if err != nil {
		return utils.InternalError("Failed to hash password")
	}

	tx, err := s.DB.Pool.Begin(ctx)
	if err != nil {
		return utils.InternalError("Database error")
	}
	defer tx.Rollback(ctx)

	_, err = tx.Exec(ctx, `UPDATE users SET password_hash = $1, updated_at = NOW() WHERE id = $2`,
		passwordHash, record.UserID)
	if err != nil {
		return utils.InternalError("Database error")
	}

	_, err = tx.Exec(ctx, `UPDATE verification_tokens SET used_at = NOW() WHERE id = $1`, record.ID)
	if err != nil {
		return utils.InternalError("Database error")
	}

	// Revoke all refresh tokens (force re-login everywhere)
	_, err = tx.Exec(ctx, `UPDATE refresh_tokens SET is_revoked = TRUE WHERE user_id = $1`, record.UserID)
	if err != nil {
		return utils.InternalError("Database error")
	}

	return tx.Commit(ctx)
}

// ── Change Password ───────────────────────────────────────────────────────────

func (s *AuthService) ChangePassword(ctx context.Context, userID, currentPassword, newPassword string) error {
	user, err := s.getUserByID(ctx, userID)
	if err != nil {
		return err
	}
	if user == nil || user.PasswordHash == nil {
		return utils.BadRequest("No password set on account")
	}

	isValid := utils.ComparePassword(currentPassword, *user.PasswordHash)
	if !isValid {
		return utils.InvalidCredentials()
	}

	strength := utils.ValidatePasswordStrength(newPassword)
	if !strength.Valid {
		return utils.BadRequest("Password does not meet requirements", strength.Errors)
	}

	passwordHash, err := utils.HashPassword(newPassword)
	if err != nil {
		return utils.InternalError("Failed to hash password")
	}

	tx, err := s.DB.Pool.Begin(ctx)
	if err != nil {
		return utils.InternalError("Database error")
	}
	defer tx.Rollback(ctx)

	_, err = tx.Exec(ctx, `UPDATE users SET password_hash = $1, updated_at = NOW() WHERE id = $2`,
		passwordHash, userID)
	if err != nil {
		return utils.InternalError("Database error")
	}

	// Revoke all other sessions
	_, err = tx.Exec(ctx, `UPDATE refresh_tokens SET is_revoked = TRUE WHERE user_id = $1`, userID)
	if err != nil {
		return utils.InternalError("Database error")
	}

	return tx.Commit(ctx)
}

// ── OAuth Login ───────────────────────────────────────────────────────────────

func (s *AuthService) HandleOAuthLogin(ctx context.Context, profile *models.OAuthProfile, meta models.SessionMeta) (*models.AuthResponse, error) {
	// Check if OAuth account already exists
	var oauthUserID string
	var oauthUserName string
	var oauthUserEmail string
	var oauthEmailVerified bool
	var oauthIsActive bool

	err := s.DB.Pool.QueryRow(ctx,
		`SELECT u.id, u.name, u.email, u.email_verified, u.is_active
		 FROM oauth_accounts oa JOIN users u ON u.id = oa.user_id
		 WHERE oa.provider = $1 AND oa.provider_account_id = $2`,
		string(profile.Provider), profile.ProviderAccountID,
	).Scan(&oauthUserID, &oauthUserName, &oauthUserEmail, &oauthEmailVerified, &oauthIsActive)

	if err == nil {
		// Update OAuth tokens
		_, _ = s.DB.Pool.Exec(ctx,
			`UPDATE oauth_accounts SET access_token = $1, refresh_token = $2, expires_at = $3, updated_at = NOW()
			 WHERE provider = $4 AND provider_account_id = $5`,
			profile.AccessToken, profile.RefreshToken, profile.ExpiresAt,
			string(profile.Provider), profile.ProviderAccountID,
		)

		if !oauthIsActive {
			return nil, utils.AccountDisabled()
		}

		user, err := s.getUserByID(ctx, oauthUserID)
		if err != nil {
			return nil, err
		}

		tokens, err := s.createSession(ctx, oauthUserID, oauthUserEmail, meta)
		if err != nil {
			return nil, err
		}

		return &models.AuthResponse{
			User:   user.ToPublic(),
			Tokens: *tokens,
		}, nil
	}

	if err != pgx.ErrNoRows {
		return nil, utils.InternalError("Database error")
	}

	// Check if a user with this email already exists (link accounts)
	existingUser, err := s.getUserByEmail(ctx, profile.Email)
	if err != nil {
		return nil, err
	}

	var userID string
	var userPublic models.PublicUser

	if existingUser != nil {
		userID = existingUser.ID
		userPublic = existingUser.ToPublic()
	} else {
		// Create new user
		avatarURL := profile.AvatarURL
		err := s.DB.Pool.QueryRow(ctx,
			`INSERT INTO users (email, name, avatar_url, email_verified) VALUES ($1, $2, $3, TRUE)
			 RETURNING id, email, name, avatar_url, email_verified, is_active, created_at, updated_at, last_login_at`,
			profile.Email, profile.Name, avatarURL,
		).Scan(&userID, &userPublic.Email, &userPublic.Name, &userPublic.AvatarURL,
			&userPublic.EmailVerified, new(bool), &userPublic.CreatedAt, new(time.Time), new(*time.Time),
		)
		if err != nil {
			return nil, utils.InternalError("Failed to create user")
		}
		userPublic.ID = userID
	}

	// Link OAuth account
	_, err = s.DB.Pool.Exec(ctx,
		`INSERT INTO oauth_accounts (user_id, provider, provider_account_id, access_token, refresh_token, expires_at)
		 VALUES ($1, $2, $3, $4, $5, $6)`,
		userID, string(profile.Provider), profile.ProviderAccountID,
		profile.AccessToken, profile.RefreshToken, profile.ExpiresAt,
	)
	if err != nil {
		return nil, utils.InternalError("Failed to link OAuth account")
	}

	tokens, err := s.createSession(ctx, userID, userPublic.Email, meta)
	if err != nil {
		return nil, err
	}

	return &models.AuthResponse{
		User:   userPublic,
		Tokens: *tokens,
	}, nil
}

// ── Sessions ──────────────────────────────────────────────────────────────────

func (s *AuthService) GetUserSessions(ctx context.Context, userID string) ([]models.SessionInfo, error) {
	rows, err := s.DB.Pool.Query(ctx,
		`SELECT id, user_agent, ip_address, created_at, expires_at
		 FROM refresh_tokens
		 WHERE user_id = $1 AND is_revoked = FALSE AND expires_at > NOW()
		 ORDER BY created_at DESC`,
		userID,
	)
	if err != nil {
		return nil, utils.InternalError("Database error")
	}
	defer rows.Close()

	var sessions []models.SessionInfo
	for rows.Next() {
		var s models.SessionInfo
		if err := rows.Scan(&s.ID, &s.UserAgent, &s.IPAddress, &s.CreatedAt, &s.ExpiresAt); err != nil {
			return nil, utils.InternalError("Database error")
		}
		sessions = append(sessions, s)
	}

	return sessions, nil
}

func (s *AuthService) RevokeSession(ctx context.Context, userID, sessionID string) error {
	var exists bool
	err := s.DB.Pool.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM refresh_tokens WHERE id = $1 AND user_id = $2)`,
		sessionID, userID,
	).Scan(&exists)

	if err != nil {
		return utils.InternalError("Database error")
	}
	if !exists {
		return utils.NotFound("Session not found")
	}

	_, err = s.DB.Pool.Exec(ctx, `UPDATE refresh_tokens SET is_revoked = TRUE WHERE id = $1`, sessionID)
	return err
}
