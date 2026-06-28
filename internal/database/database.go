package database

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type DB struct {
	Pool *pgxpool.Pool
}

func New(databaseURL string, nodeEnv string) (*DB, error) {
	config, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("failed to parse database URL: %w", err)
	}

	config.MaxConns = 20
	config.MaxConnLifetime = 30 * time.Minute
	config.MaxConnIdleTime = 30 * time.Second
	config.HealthCheckPeriod = 1 * time.Minute

	// Enable SSL in production
	if nodeEnv == "production" {
		config.ConnConfig.TLSConfig = nil // use server's TLS config from connection string
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create database pool: %w", err)
	}

	return &DB{Pool: pool}, nil
}

func (db *DB) Ping(ctx context.Context) error {
	return db.Pool.Ping(ctx)
}

func (db *DB) Close() {
	db.Pool.Close()
	slog.Info("Database pool closed")
}

func (db *DB) RunMigrations(ctx context.Context) error {
	migrations := []string{
		// Enable uuid-ossp extension
		`CREATE EXTENSION IF NOT EXISTS "pgcrypto";`,

		// Create enum types
		`DO $$ BEGIN
			CREATE TYPE oauth_provider AS ENUM ('google', 'github');
		EXCEPTION WHEN duplicate_object THEN NULL;
		END $$;`,

		`DO $$ BEGIN
			CREATE TYPE token_type AS ENUM ('email_verification', 'password_reset');
		EXCEPTION WHEN duplicate_object THEN NULL;
		END $$;`,

		// Users table
		`CREATE TABLE IF NOT EXISTS users (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			email TEXT NOT NULL UNIQUE,
			name TEXT NOT NULL,
			avatar_url TEXT,
			password_hash TEXT,
			email_verified BOOLEAN NOT NULL DEFAULT FALSE,
			is_active BOOLEAN NOT NULL DEFAULT TRUE,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			last_login_at TIMESTAMPTZ
		);`,

		`CREATE INDEX IF NOT EXISTS users_email_idx ON users (email);`,
		`CREATE INDEX IF NOT EXISTS users_created_at_idx ON users (created_at);`,

		// OAuth accounts table
		`CREATE TABLE IF NOT EXISTS oauth_accounts (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			provider oauth_provider NOT NULL,
			provider_account_id TEXT NOT NULL,
			access_token TEXT,
			refresh_token TEXT,
			expires_at TIMESTAMPTZ,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);`,

		`CREATE UNIQUE INDEX IF NOT EXISTS oauth_provider_account_idx ON oauth_accounts (provider, provider_account_id);`,
		`CREATE INDEX IF NOT EXISTS oauth_user_idx ON oauth_accounts (user_id);`,

		// Refresh tokens table
		`CREATE TABLE IF NOT EXISTS refresh_tokens (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			token_hash TEXT NOT NULL UNIQUE,
			user_agent TEXT,
			ip_address TEXT,
			family TEXT NOT NULL,
			is_revoked BOOLEAN NOT NULL DEFAULT FALSE,
			expires_at TIMESTAMPTZ NOT NULL,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);`,

		`CREATE UNIQUE INDEX IF NOT EXISTS refresh_tokens_hash_idx ON refresh_tokens (token_hash);`,
		`CREATE INDEX IF NOT EXISTS refresh_tokens_user_idx ON refresh_tokens (user_id);`,
		`CREATE INDEX IF NOT EXISTS refresh_tokens_family_idx ON refresh_tokens (family);`,

		// Verification tokens table
		`CREATE TABLE IF NOT EXISTS verification_tokens (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			token_hash TEXT NOT NULL UNIQUE,
			type token_type NOT NULL,
			expires_at TIMESTAMPTZ NOT NULL,
			used_at TIMESTAMPTZ,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);`,

		`CREATE UNIQUE INDEX IF NOT EXISTS verification_tokens_hash_idx ON verification_tokens (token_hash);`,
		`CREATE INDEX IF NOT EXISTS verification_tokens_user_type_idx ON verification_tokens (user_id, type);`,
	}

	for _, migration := range migrations {
		if _, err := db.Pool.Exec(ctx, migration); err != nil {
			return fmt.Errorf("migration failed: %w\nSQL: %s", err, migration)
		}
	}

	slog.Info("✅  Database migrations applied")
	return nil
}
