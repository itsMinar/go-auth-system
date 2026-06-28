package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"auth-system/internal/config"
	"auth-system/internal/database"
	"auth-system/internal/router"
	"auth-system/internal/services"
	"auth-system/internal/utils"
)

func main() {
	// Load configuration
	cfg := config.Load()

	// Initialize logger
	utils.InitLogger(cfg.NodeEnv)
	slog.Info("🚀  Starting Auth System server", "env", cfg.NodeEnv)

	// Connect to database
	db, err := database.New(cfg.DatabaseURL, cfg.NodeEnv)
	if err != nil {
		slog.Error("Failed to connect to database", "error", err)
		os.Exit(1)
	}
	defer db.Close()

	// Verify database connection
	ctx := context.Background()
	if err := db.Ping(ctx); err != nil {
		slog.Error("Failed to ping database", "error", err)
		os.Exit(1)
	}
	slog.Info("✅  Database connected")

	// Run migrations
	if err := db.RunMigrations(ctx); err != nil {
		slog.Error("Failed to run migrations", "error", err)
		os.Exit(1)
	}

	// Initialize email sender
	emailSender := utils.NewEmailSender(
		cfg.SMTPHost,
		cfg.SMTPPort,
		cfg.SMTPSecure,
		cfg.SMTPUser,
		cfg.SMTPPass,
		cfg.SMTPFrom,
	)

	// Initialize auth service
	authSvc := services.NewAuthService(db, &services.AuthServiceConfig{
		AccessSecret:  cfg.JWTAccessSecret,
		RefreshSecret: cfg.JWTRefreshSecret,
		AccessExpiry:  cfg.JWTAccessExpiresIn,
		RefreshExpiry: cfg.JWTRefreshExpiresIn,
		AppURL:        cfg.AppURL,
		ClientURL:     cfg.ClientURL,
	}, emailSender)

	// Create HTTP handler
	handler := router.New(&router.RouterDependencies{
		DB:          db,
		AuthService: authSvc,
		EmailSender: emailSender,
		Config: &router.RouterConfig{
			ClientURL:          cfg.ClientURL,
			JWTAccessSecret:    cfg.JWTAccessSecret,
			RateLimitWindowMS:  cfg.RateLimitWindowMS,
			RateLimitMax:       cfg.RateLimitMax,
			AuthRateLimitMax:   cfg.AuthRateLimitMax,
			GoogleClientID:     cfg.GoogleClientID,
			GoogleClientSecret: cfg.GoogleClientSecret,
			GoogleCallbackURL:  cfg.GoogleCallbackURL,
			GitHubClientID:     cfg.GitHubClientID,
			GitHubClientSecret: cfg.GitHubClientSecret,
			GitHubCallbackURL:  cfg.GitHubCallbackURL,
		},
	})

	// Create HTTP server
	server := &http.Server{
		Addr:         fmt.Sprintf(":%d", cfg.Port),
		Handler:      handler,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  30 * time.Second,
	}

	// Start server in goroutine
	go func() {
		slog.Info(fmt.Sprintf("🚀  Server running on http://localhost:%d", cfg.Port))
		slog.Info(fmt.Sprintf("   Environment: %s", cfg.NodeEnv))
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("Failed to start server", "error", err)
			os.Exit(1)
		}
	}()

	// ── Graceful Shutdown ────────────────────────────────────────────────────
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	sig := <-quit

	slog.Info(fmt.Sprintf("%s received — shutting down gracefully", sig.String()))

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := server.Shutdown(shutdownCtx); err != nil {
		slog.Error("Could not close connections in time, forcefully shutting down", "error", err)
		os.Exit(1)
	}

	slog.Info("HTTP server closed")
	db.Close()
	os.Exit(0)
}
