package config

import (
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"

	"github.com/joho/godotenv"
)

type Config struct {
	// Server
	Port      int
	NodeEnv   string
	AppURL    string
	ClientURL string

	// Database
	DatabaseURL string

	// JWT
	JWTAccessSecret     string
	JWTRefreshSecret    string
	JWTAccessExpiresIn  string
	JWTRefreshExpiresIn string

	// OAuth: Google
	GoogleClientID     string
	GoogleClientSecret string
	GoogleCallbackURL  string

	// OAuth: GitHub
	GitHubClientID     string
	GitHubClientSecret string
	GitHubCallbackURL  string

	// SMTP
	SMTPHost   string
	SMTPPort   int
	SMTPSecure bool
	SMTPUser   string
	SMTPPass   string
	SMTPFrom   string

	// Rate Limiting
	RateLimitWindowMS int
	RateLimitMax      int
	AuthRateLimitMax  int
}

func Load() *Config {
	if err := godotenv.Load(); err != nil {
		log.Println("⚠️  No .env file found, using environment variables")
	}

	cfg := &Config{
		Port:      getEnvInt("PORT", 8000),
		NodeEnv:   getEnv("NODE_ENV", "development"),
		AppURL:    getEnv("APP_URL", ""),
		ClientURL: getEnv("CLIENT_URL", ""),

		DatabaseURL: getEnv("DATABASE_URL", ""),

		JWTAccessSecret:     getEnv("JWT_ACCESS_SECRET", ""),
		JWTRefreshSecret:    getEnv("JWT_REFRESH_SECRET", ""),
		JWTAccessExpiresIn:  getEnv("JWT_ACCESS_EXPIRES_IN", "15m"),
		JWTRefreshExpiresIn: getEnv("JWT_REFRESH_EXPIRES_IN", "7d"),

		GoogleClientID:     getEnv("GOOGLE_CLIENT_ID", ""),
		GoogleClientSecret: getEnv("GOOGLE_CLIENT_SECRET", ""),
		GoogleCallbackURL:  getEnv("GOOGLE_CALLBACK_URL", ""),

		GitHubClientID:     getEnv("GITHUB_CLIENT_ID", ""),
		GitHubClientSecret: getEnv("GITHUB_CLIENT_SECRET", ""),
		GitHubCallbackURL:  getEnv("GITHUB_CALLBACK_URL", ""),

		SMTPHost:   getEnv("SMTP_HOST", ""),
		SMTPPort:   getEnvInt("SMTP_PORT", 587),
		SMTPSecure: getEnvBool("SMTP_SECURE", false),
		SMTPUser:   getEnv("SMTP_USER", ""),
		SMTPPass:   getEnv("SMTP_PASS", ""),
		SMTPFrom:   getEnv("SMTP_FROM", `"Auth System" <no-reply@example.com>`),

		RateLimitWindowMS: getEnvInt("RATE_LIMIT_WINDOW_MS", 900000),
		RateLimitMax:      getEnvInt("RATE_LIMIT_MAX", 100),
		AuthRateLimitMax:  getEnvInt("AUTH_RATE_LIMIT_MAX", 10),
	}

	// Validate required fields
	missing := make([]string, 0)
	if cfg.DatabaseURL == "" {
		missing = append(missing, "DATABASE_URL")
	}
	if cfg.AppURL == "" {
		missing = append(missing, "APP_URL")
	}
	if cfg.ClientURL == "" {
		missing = append(missing, "CLIENT_URL")
	}
	if len(cfg.JWTAccessSecret) < 32 {
		missing = append(missing, "JWT_ACCESS_SECRET (must be >= 32 chars)")
	}
	if len(cfg.JWTRefreshSecret) < 32 {
		missing = append(missing, "JWT_REFRESH_SECRET (must be >= 32 chars)")
	}

	if len(missing) > 0 {
		log.Fatalf("❌  Missing required environment variables: %s", strings.Join(missing, ", "))
	}

	return cfg
}

func getEnv(key, fallback string) string {
	if val, ok := os.LookupEnv(key); ok {
		return val
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if val, ok := os.LookupEnv(key); ok {
		if i, err := strconv.Atoi(val); err == nil {
			return i
		}
		fmt.Printf("⚠️  Invalid integer for %s, using default: %d\n", key, fallback)
	}
	return fallback
}

func getEnvBool(key string, fallback bool) bool {
	if val, ok := os.LookupEnv(key); ok {
		return val == "true" || val == "1" || val == "yes"
	}
	return fallback
}
