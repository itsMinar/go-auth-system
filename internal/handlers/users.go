package handlers

import (
	"encoding/json"
	"net/http"

	"auth-system/internal/database"
	"auth-system/internal/middleware"
	"auth-system/internal/utils"
)

type UserHandler struct {
	DB *database.DB
}

func NewUserHandler(db *database.DB) *UserHandler {
	return &UserHandler{DB: db}
}

// GetProfile returns current user profile with OAuth accounts
func (h *UserHandler) GetProfile(w http.ResponseWriter, r *http.Request) error {
	user := middleware.GetUser(r.Context())
	if user == nil {
		return utils.Unauthorized()
	}

	type OAuthInfo struct {
		Provider  string `json:"provider"`
		CreatedAt string `json:"createdAt"`
	}

	type UserProfile struct {
		ID            string      `json:"id"`
		Email         string      `json:"email"`
		Name          string      `json:"name"`
		AvatarURL     *string     `json:"avatarUrl,omitempty"`
		EmailVerified bool        `json:"emailVerified"`
		CreatedAt     string      `json:"createdAt"`
		UpdatedAt     string      `json:"updatedAt"`
		LastLoginAt   *string     `json:"lastLoginAt,omitempty"`
		OAuthAccounts []OAuthInfo `json:"oauthAccounts,omitempty"`
	}

	var profile UserProfile
	var avatarURL *string
	var createdAt, updatedAt string
	var lastLoginAt *string
	profile.OAuthAccounts = []OAuthInfo{}

	rows, err := h.DB.Pool.Query(r.Context(),
		`SELECT id, email, name, avatar_url, email_verified,
		        to_char(created_at, 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
		        to_char(updated_at, 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
		        CASE WHEN last_login_at IS NOT NULL
		             THEN to_char(last_login_at, 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
		             ELSE NULL END
		 FROM users WHERE id = $1`,
		user.ID,
	)
	if err != nil {
		return utils.InternalError("Database error")
	}
	defer rows.Close()

	if !rows.Next() {
		return utils.NotFound("User not found")
	}

	if err := rows.Scan(&profile.ID, &profile.Email, &profile.Name, &avatarURL,
		&profile.EmailVerified, &createdAt, &updatedAt, &lastLoginAt); err != nil {
		return utils.InternalError("Database error")
	}
	profile.AvatarURL = avatarURL
	profile.CreatedAt = createdAt
	profile.UpdatedAt = updatedAt
	profile.LastLoginAt = lastLoginAt

	// Get OAuth accounts
	oauthRows, err := h.DB.Pool.Query(r.Context(),
		`SELECT provider, to_char(created_at, 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
		 FROM oauth_accounts WHERE user_id = $1`,
		user.ID,
	)
	if err != nil {
		return utils.InternalError("Database error")
	}
	defer oauthRows.Close()

	for oauthRows.Next() {
		var oa OAuthInfo
		if err := oauthRows.Scan(&oa.Provider, &oa.CreatedAt); err != nil {
			continue
		}
		profile.OAuthAccounts = append(profile.OAuthAccounts, oa)
	}

	utils.Success(w, map[string]any{"user": profile})
	return nil
}

// UpdateProfile updates user's name and/or avatar URL
func (h *UserHandler) UpdateProfile(w http.ResponseWriter, r *http.Request) error {
	user := middleware.GetUser(r.Context())
	if user == nil {
		return utils.Unauthorized()
	}

	var req struct {
		Name      *string `json:"name"`
		AvatarURL *string `json:"avatarUrl"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return utils.BadRequest("Invalid JSON body")
	}

	// Build update query dynamically
	if req.Name == nil && req.AvatarURL == nil {
		return utils.BadRequest("Nothing to update")
	}

	type UpdatedUser struct {
		ID            string  `json:"id"`
		Email         string  `json:"email"`
		Name          string  `json:"name"`
		AvatarURL     *string `json:"avatarUrl,omitempty"`
		EmailVerified bool    `json:"emailVerified"`
		UpdatedAt     string  `json:"updatedAt"`
	}

	if req.Name != nil {
		result, err := h.DB.Pool.Exec(r.Context(),
			`UPDATE users SET name = $1, updated_at = NOW() WHERE id = $2`,
			*req.Name, user.ID,
		)
		if err != nil {
			return utils.InternalError("Database error")
		}
		if result.RowsAffected() == 0 {
			return utils.NotFound("User not found")
		}
	}

	if req.AvatarURL != nil {
		_, err := h.DB.Pool.Exec(r.Context(),
			`UPDATE users SET avatar_url = $1, updated_at = NOW() WHERE id = $2`,
			*req.AvatarURL, user.ID,
		)
		if err != nil {
			return utils.InternalError("Database error")
		}
	}

	// Fetch updated user
	var updated UpdatedUser
	var avatarURL *string
	var updatedAt string

	err := h.DB.Pool.QueryRow(r.Context(),
		`SELECT id, email, name, avatar_url, email_verified,
		        to_char(updated_at, 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
		 FROM users WHERE id = $1`, user.ID,
	).Scan(&updated.ID, &updated.Email, &updated.Name, &avatarURL, &updated.EmailVerified, &updatedAt)

	if err != nil {
		return utils.InternalError("Database error")
	}

	updated.AvatarURL = avatarURL
	updated.UpdatedAt = updatedAt

	utils.Success(w, map[string]any{"user": updated})
	return nil
}

// SoftDelete account
func (h *UserHandler) SoftDelete(w http.ResponseWriter, r *http.Request) error {
	user := middleware.GetUser(r.Context())
	if user == nil {
		return utils.Unauthorized()
	}

	_, err := h.DB.Pool.Exec(r.Context(),
		`UPDATE users SET is_active = FALSE WHERE id = $1`, user.ID,
	)
	if err != nil {
		return utils.InternalError("Database error")
	}

	utils.NoContent(w)
	return nil
}
