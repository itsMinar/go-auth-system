package router

import (
	"net/http"
	"time"

	"auth-system/internal/database"
	"auth-system/internal/handlers"
	"auth-system/internal/middleware"
	"auth-system/internal/services"
	"auth-system/internal/utils"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
)

type RouterDependencies struct {
	DB          *database.DB
	AuthService *services.AuthService
	EmailSender *utils.EmailSender
	Config      *RouterConfig
}

type RouterConfig struct {
	ClientURL          string
	JWTAccessSecret    string
	RateLimitWindowMS  int
	RateLimitMax       int
	AuthRateLimitMax   int
	GoogleClientID     string
	GoogleClientSecret string
	GoogleCallbackURL  string
	GitHubClientID     string
	GitHubClientSecret string
	GitHubCallbackURL  string
}

func New(deps *RouterDependencies) http.Handler {
	r := chi.NewRouter()

	// ── Global Middleware ─────────────────────────────────────────────────────
	r.Use(chimw.RequestID)
	r.Use(chimw.RealIP)
	r.Use(middleware.RequestLogger)
	r.Use(middleware.ErrorHandler)
	r.Use(chimw.Recoverer)

	// Security headers
	r.Use(chimw.SetHeader("X-Content-Type-Options", "nosniff"))
	r.Use(chimw.SetHeader("X-Frame-Options", "DENY"))
	r.Use(chimw.SetHeader("X-XSS-Protection", "1; mode=block"))
	r.Use(chimw.SetHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains"))
	r.Use(chimw.SetHeader("Referrer-Policy", "strict-origin-when-cross-origin"))

	// CORS
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins:   []string{deps.Config.ClientURL},
		AllowedMethods:   []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Content-Type", "Authorization"},
		AllowCredentials: true,
		MaxAge:           300,
	}))

	// Body size limit middleware (10KB)
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, 10*1024)
			next.ServeHTTP(w, r)
		})
	})

	// ── Health Check ─────────────────────────────────────────────────────────
	r.Get("/health", func(w http.ResponseWriter, r *http.Request) {
		utils.Success(w, map[string]any{
			"status":    "ok",
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})
	})

	// ── Initialize Handlers ──────────────────────────────────────────────────
	authHandler := handlers.NewAuthHandler(deps.AuthService, &handlers.AuthHandlerConfig{
		ClientURL:          deps.Config.ClientURL,
		GoogleClientID:     deps.Config.GoogleClientID,
		GoogleClientSecret: deps.Config.GoogleClientSecret,
		GoogleCallbackURL:  deps.Config.GoogleCallbackURL,
		GitHubClientID:     deps.Config.GitHubClientID,
		GitHubClientSecret: deps.Config.GitHubClientSecret,
		GitHubCallbackURL:  deps.Config.GitHubCallbackURL,
	})
	userHandler := handlers.NewUserHandler(deps.DB)

	// ── Rate Limiters ────────────────────────────────────────────────────────
	apiLimiter := middleware.NewRateLimiter(deps.Config.RateLimitWindowMS, deps.Config.RateLimitMax, middleware.IPKeyFn)
	authLimiter := middleware.NewRateLimiter(deps.Config.RateLimitWindowMS, deps.Config.AuthRateLimitMax, middleware.IPEmailKeyFn)
	refreshLimiter := middleware.NewRateLimiter(60000, 20, middleware.IPKeyFn)

	// ── API Routes ───────────────────────────────────────────────────────────
	r.Route("/api", func(r chi.Router) {
		r.Use(apiLimiter.Middleware)

		// Auth routes
		r.Route("/auth", func(r chi.Router) {
			// Public routes
			r.With(authLimiter.Middleware).Post("/register", middleware.ErrorHandlerFunc(authHandler.Register))
			r.With(authLimiter.Middleware).Post("/login", middleware.ErrorHandlerFunc(authHandler.Login))
			r.With(refreshLimiter.Middleware).Post("/refresh", middleware.ErrorHandlerFunc(authHandler.RefreshToken))
			r.Post("/logout", middleware.ErrorHandlerFunc(authHandler.Logout))

			r.Get("/verify-email", middleware.ErrorHandlerFunc(authHandler.VerifyEmail))
			r.With(authLimiter.Middleware).Post("/forgot-password", middleware.ErrorHandlerFunc(authHandler.ForgotPassword))
			r.With(authLimiter.Middleware).Post("/reset-password", middleware.ErrorHandlerFunc(authHandler.ResetPassword))

			// OAuth
			r.Get("/oauth/google", middleware.ErrorHandlerFunc(authHandler.GoogleRedirect))
			r.Get("/oauth/google/callback", middleware.ErrorHandlerFunc(authHandler.GoogleCallback))
			r.Get("/oauth/github", middleware.ErrorHandlerFunc(authHandler.GitHubRedirect))
			r.Get("/oauth/github/callback", middleware.ErrorHandlerFunc(authHandler.GitHubCallback))

			// Authenticated routes
			r.Group(func(r chi.Router) {
				r.Use(middleware.Authenticate(deps.DB, deps.Config.JWTAccessSecret))

				r.Post("/logout-all", middleware.ErrorHandlerFunc(authHandler.LogoutAll))
				r.Post("/resend-verification", middleware.ErrorHandlerFunc(authHandler.ResendVerification))
				r.Put("/change-password", middleware.ErrorHandlerFunc(authHandler.ChangePassword))
				r.Get("/sessions", middleware.ErrorHandlerFunc(authHandler.GetSessions))
				r.Delete("/sessions/{sessionId}", middleware.ErrorHandlerFunc(authHandler.RevokeSession))
			})
		})

		// User routes
		r.Route("/users", func(r chi.Router) {
			r.Use(middleware.Authenticate(deps.DB, deps.Config.JWTAccessSecret))

			r.Get("/me", middleware.ErrorHandlerFunc(userHandler.GetProfile))
			r.Patch("/me", middleware.ErrorHandlerFunc(userHandler.UpdateProfile))
			r.Delete("/me", middleware.ErrorHandlerFunc(userHandler.SoftDelete))
		})
	})

	// ── 404 Handler ──────────────────────────────────────────────────────────
	r.NotFound(func(w http.ResponseWriter, r *http.Request) {
		utils.ErrorResponse(w, http.StatusNotFound, "NOT_FOUND",
			"Route "+r.Method+" "+r.URL.Path+" not found")
	})

	return r
}
