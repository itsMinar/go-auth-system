package middleware

import (
	"context"
	"log/slog"
	"net/http"
	"strings"

	"auth-system/internal/database"
	"auth-system/internal/utils"

	"github.com/jackc/pgx/v5"
)

type contextKey string

const (
	UserContextKey contextKey = "user"
)

// AuthenticatedUser holds the authenticated user info extracted from the JWT
type AuthenticatedUser struct {
	ID            string
	Email         string
	Name          string
	EmailVerified bool
}

// GetUser extracts the authenticated user from the request context
func GetUser(ctx context.Context) *AuthenticatedUser {
	user, ok := ctx.Value(UserContextKey).(*AuthenticatedUser)
	if !ok {
		return nil
	}
	return user
}

// Authenticate is the JWT bearer auth guard middleware
func Authenticate(db *database.DB, jwtSecret string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeader := r.Header.Get("Authorization")

			if !strings.HasPrefix(authHeader, "Bearer ") {
				utils.ErrorResponse(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authorization header missing or malformed")
				return
			}

			token := strings.TrimPrefix(authHeader, "Bearer ")

			claims, err := utils.VerifyAccessToken(token, jwtSecret)
			if err != nil {
				utils.ErrorResponse(w, http.StatusUnauthorized, "INVALID_TOKEN", "Invalid or expired access token")
				return
			}

			// Lightweight DB check to ensure user still exists and is active
			var user struct {
				ID            string
				Email         string
				Name          string
				EmailVerified bool
				IsActive      bool
			}

			err = db.Pool.QueryRow(r.Context(),
				`SELECT id, email, name, email_verified, is_active FROM users WHERE id = $1`,
				claims.Subject,
			).Scan(&user.ID, &user.Email, &user.Name, &user.EmailVerified, &user.IsActive)

			if err != nil {
				if err == pgx.ErrNoRows {
					utils.ErrorResponse(w, http.StatusUnauthorized, "UNAUTHORIZED", "User no longer exists")
				} else {
					slog.Error("Database error in authenticate middleware", "error", err)
					utils.ErrorResponse(w, http.StatusInternalServerError, "INTERNAL_ERROR", "An unexpected error occurred")
				}
				return
			}

			if !user.IsActive {
				utils.ErrorResponse(w, http.StatusForbidden, "ACCOUNT_DISABLED", "Your account has been disabled")
				return
			}

			ctx := context.WithValue(r.Context(), UserContextKey, &AuthenticatedUser{
				ID:            user.ID,
				Email:         user.Email,
				Name:          user.Name,
				EmailVerified: user.EmailVerified,
			})

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireVerifiedEmail requires email to be verified. Must be used AFTER Authenticate.
func RequireVerifiedEmail(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := GetUser(r.Context())
		if user == nil || !user.EmailVerified {
			utils.ErrorResponse(w, http.StatusForbidden, "EMAIL_NOT_VERIFIED", "Please verify your email address before signing in")
			return
		}
		next.ServeHTTP(w, r)
	})
}
