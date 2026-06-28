package handlers

import (
	"encoding/json"
	"net/http"
	"net/url"

	"auth-system/internal/middleware"
	"auth-system/internal/models"
	"auth-system/internal/services"
	"auth-system/internal/utils"

	"github.com/go-chi/chi/v5"
)

type AuthHandler struct {
	AuthService *services.AuthService
	AuthConfig  *AuthHandlerConfig
}

type AuthHandlerConfig struct {
	ClientURL          string
	GoogleClientID     string
	GoogleClientSecret string
	GoogleCallbackURL  string
	GitHubClientID     string
	GitHubClientSecret string
	GitHubCallbackURL  string
}

func NewAuthHandler(authService *services.AuthService, cfg *AuthHandlerConfig) *AuthHandler {
	return &AuthHandler{AuthService: authService, AuthConfig: cfg}
}

// ── Helper ────────────────────────────────────────────────────────────────────

func getSessionMeta(r *http.Request) models.SessionMeta {
	ip := r.RemoteAddr
	if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
		parts := splitAndTrim(forwarded, ",")
		if len(parts) > 0 {
			ip = parts[0]
		}
	}

	return models.SessionMeta{
		UserAgent: r.UserAgent(),
		IPAddress: ip,
	}
}

func splitAndTrim(s, sep string) []string {
	var result []string
	start := 0
	for i := 0; i < len(s); i++ {
		if i+len(sep) <= len(s) && s[i:i+len(sep)] == sep {
			part := trimSpace(s[start:i])
			if part != "" {
				result = append(result, part)
			}
			start = i + len(sep)
			i = i + len(sep) - 1
		}
	}
	part := trimSpace(s[start:])
	if part != "" {
		result = append(result, part)
	}
	return result
}

func trimSpace(s string) string {
	start, end := 0, len(s)
	for start < end && (s[start] == ' ' || s[start] == '\t' || s[start] == '\n' || s[start] == '\r') {
		start++
	}
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t' || s[end-1] == '\n' || s[end-1] == '\r') {
		end--
	}
	return s[start:end]
}

// ── Request Structs ───────────────────────────────────────────────────────────

type RegisterRequest struct {
	Email    string `json:"email" validate:"required,email"`
	Password string `json:"password" validate:"required,min=8,max=128"`
	Name     string `json:"name" validate:"required,min=2,max=100"`
}

type LoginRequest struct {
	Email    string `json:"email" validate:"required,email"`
	Password string `json:"password" validate:"required"`
}

type RefreshRequest struct {
	RefreshToken string `json:"refreshToken" validate:"required"`
}

type ForgotPasswordRequest struct {
	Email string `json:"email" validate:"required,email"`
}

type ResetPasswordRequest struct {
	Token    string `json:"token" validate:"required"`
	Password string `json:"password" validate:"required,min=8,max=128"`
}

type ChangePasswordRequest struct {
	CurrentPassword string `json:"currentPassword" validate:"required"`
	NewPassword     string `json:"newPassword" validate:"required,min=8,max=128"`
}

// ── Register ──────────────────────────────────────────────────────────────────

func (h *AuthHandler) Register(w http.ResponseWriter, r *http.Request) error {
	var req RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return utils.BadRequest("Invalid JSON body")
	}

	result, err := h.AuthService.Register(r.Context(), req.Email, req.Password, req.Name, getSessionMeta(r))
	if err != nil {
		return err
	}

	utils.Created(w, result, "Account created. Please check your email to verify your account.")
	return nil
}

// ── Login ─────────────────────────────────────────────────────────────────────

func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) error {
	var req LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return utils.BadRequest("Invalid JSON body")
	}

	result, err := h.AuthService.Login(r.Context(), req.Email, req.Password, getSessionMeta(r))
	if err != nil {
		return err
	}

	utils.Success(w, result)
	return nil
}

// ── Refresh Token ─────────────────────────────────────────────────────────────

func (h *AuthHandler) RefreshToken(w http.ResponseWriter, r *http.Request) error {
	var req RefreshRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return utils.BadRequest("Invalid JSON body")
	}

	tokens, err := h.AuthService.RefreshAccessToken(r.Context(), req.RefreshToken, getSessionMeta(r))
	if err != nil {
		return err
	}

	utils.Success(w, map[string]any{"tokens": tokens})
	return nil
}

// ── Logout ────────────────────────────────────────────────────────────────────

func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) error {
	var req RefreshRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		utils.NoContent(w)
		return nil
	}

	if req.RefreshToken != "" {
		if err := h.AuthService.Logout(r.Context(), req.RefreshToken); err != nil {
			return err
		}
	}

	utils.NoContent(w)
	return nil
}

func (h *AuthHandler) LogoutAll(w http.ResponseWriter, r *http.Request) error {
	user := middleware.GetUser(r.Context())
	if user == nil {
		return utils.Unauthorized()
	}

	if err := h.AuthService.LogoutAllDevices(r.Context(), user.ID); err != nil {
		return err
	}

	utils.NoContent(w)
	return nil
}

// ── Email Verification ────────────────────────────────────────────────────────

func (h *AuthHandler) VerifyEmail(w http.ResponseWriter, r *http.Request) error {
	token := r.URL.Query().Get("token")
	if token == "" {
		return utils.BadRequest("Token is required")
	}

	if err := h.AuthService.VerifyEmail(r.Context(), token); err != nil {
		return err
	}

	utils.Success(w, nil, map[string]any{"message": "Email verified successfully"})
	return nil
}

func (h *AuthHandler) ResendVerification(w http.ResponseWriter, r *http.Request) error {
	user := middleware.GetUser(r.Context())
	if user == nil {
		return utils.Unauthorized()
	}

	if err := h.AuthService.ResendVerificationEmail(r.Context(), user.ID); err != nil {
		return err
	}

	utils.Success(w, nil, map[string]any{"message": "Verification email sent"})
	return nil
}

// ── Password Reset ────────────────────────────────────────────────────────────

func (h *AuthHandler) ForgotPassword(w http.ResponseWriter, r *http.Request) error {
	var req ForgotPasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return utils.BadRequest("Invalid JSON body")
	}

	if err := h.AuthService.ForgotPassword(r.Context(), req.Email); err != nil {
		return err
	}

	utils.Success(w, nil, map[string]any{
		"message": "If that email exists, a reset link has been sent",
	})
	return nil
}

func (h *AuthHandler) ResetPassword(w http.ResponseWriter, r *http.Request) error {
	var req ResetPasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return utils.BadRequest("Invalid JSON body")
	}

	if err := h.AuthService.ResetPassword(r.Context(), req.Token, req.Password); err != nil {
		return err
	}

	utils.Success(w, nil, map[string]any{"message": "Password reset successfully"})
	return nil
}

func (h *AuthHandler) ChangePassword(w http.ResponseWriter, r *http.Request) error {
	user := middleware.GetUser(r.Context())
	if user == nil {
		return utils.Unauthorized()
	}

	var req ChangePasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return utils.BadRequest("Invalid JSON body")
	}

	if err := h.AuthService.ChangePassword(r.Context(), user.ID, req.CurrentPassword, req.NewPassword); err != nil {
		return err
	}

	utils.Success(w, nil, map[string]any{"message": "Password changed successfully"})
	return nil
}

// ── Sessions ──────────────────────────────────────────────────────────────────

func (h *AuthHandler) GetSessions(w http.ResponseWriter, r *http.Request) error {
	user := middleware.GetUser(r.Context())
	if user == nil {
		return utils.Unauthorized()
	}

	sessions, err := h.AuthService.GetUserSessions(r.Context(), user.ID)
	if err != nil {
		return err
	}

	utils.Success(w, map[string]any{"sessions": sessions})
	return nil
}

func (h *AuthHandler) RevokeSession(w http.ResponseWriter, r *http.Request) error {
	user := middleware.GetUser(r.Context())
	if user == nil {
		return utils.Unauthorized()
	}

	sessionID := chi.URLParam(r, "sessionId")

	if err := h.AuthService.RevokeSession(r.Context(), user.ID, sessionID); err != nil {
		return err
	}

	utils.NoContent(w)
	return nil
}

// ── OAuth: Google ─────────────────────────────────────────────────────────────

func (h *AuthHandler) GoogleRedirect(w http.ResponseWriter, r *http.Request) error {
	state := services.GenerateOAuthState()
	oauthURL := services.GetGoogleAuthURL(state, h.AuthConfig.GoogleClientID, h.AuthConfig.GoogleCallbackURL)
	http.Redirect(w, r, oauthURL, http.StatusFound)
	return nil
}

func (h *AuthHandler) GoogleCallback(w http.ResponseWriter, r *http.Request) error {
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")
	errorParam := r.URL.Query().Get("error")

	if errorParam != "" {
		http.Redirect(w, r, h.AuthConfig.ClientURL+"/auth/error?error="+url.QueryEscape(errorParam), http.StatusFound)
		return nil
	}

	if state == "" || !services.ValidateOAuthState(state) {
		return utils.BadRequest("Invalid OAuth state")
	}

	if code == "" {
		return utils.BadRequest("Authorization code missing")
	}

	profile, err := services.ExchangeGoogleCode(code, h.AuthConfig.GoogleClientID, h.AuthConfig.GoogleClientSecret, h.AuthConfig.GoogleCallbackURL)
	if err != nil {
		return err
	}

	result, err := h.AuthService.HandleOAuthLogin(r.Context(), profile, getSessionMeta(r))
	if err != nil {
		return err
	}

	params := url.Values{
		"accessToken":  {result.Tokens.AccessToken},
		"refreshToken": {result.Tokens.RefreshToken},
	}
	http.Redirect(w, r, h.AuthConfig.ClientURL+"/auth/callback?"+params.Encode(), http.StatusFound)
	return nil
}

// ── OAuth: GitHub ─────────────────────────────────────────────────────────────

func (h *AuthHandler) GitHubRedirect(w http.ResponseWriter, r *http.Request) error {
	state := services.GenerateOAuthState()
	oauthURL := services.GetGitHubAuthURL(state, h.AuthConfig.GitHubClientID, h.AuthConfig.GitHubCallbackURL)
	http.Redirect(w, r, oauthURL, http.StatusFound)
	return nil
}

func (h *AuthHandler) GitHubCallback(w http.ResponseWriter, r *http.Request) error {
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")
	errorParam := r.URL.Query().Get("error")

	if errorParam != "" {
		http.Redirect(w, r, h.AuthConfig.ClientURL+"/auth/error?error="+url.QueryEscape(errorParam), http.StatusFound)
		return nil
	}

	if state == "" || !services.ValidateOAuthState(state) {
		return utils.BadRequest("Invalid OAuth state")
	}

	if code == "" {
		return utils.BadRequest("Authorization code missing")
	}

	profile, err := services.ExchangeGitHubCode(code, h.AuthConfig.GitHubClientID, h.AuthConfig.GitHubClientSecret)
	if err != nil {
		return err
	}

	result, err := h.AuthService.HandleOAuthLogin(r.Context(), profile, getSessionMeta(r))
	if err != nil {
		return err
	}

	params := url.Values{
		"accessToken":  {result.Tokens.AccessToken},
		"refreshToken": {result.Tokens.RefreshToken},
	}
	http.Redirect(w, r, h.AuthConfig.ClientURL+"/auth/callback?"+params.Encode(), http.StatusFound)
	return nil
}
