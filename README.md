# Auth System (Go)

A production-ready authentication system built with **Go**, **Chi router**, **pgx** (PostgreSQL driver), and **JWT**.

## Features

- **Email/Password** authentication with bcrypt (12 rounds)
- **JWT Access + Refresh Tokens** with automatic rotation and reuse detection
- **OAuth 2.0** — Google & GitHub (no external libraries, raw HTTP client)
- **Email Verification** with secure token hashing
- **Password Reset** flow with 1-hour expiring tokens
- **Session Management** — view and revoke individual sessions
- **Rate Limiting** — strict limits on auth endpoints, per IP+email
- **Input Validation** on all request bodies
- **Structured error responses** with error codes
- **Graceful shutdown** with connection draining

---

## Project Structure

```
cmd/
└── server/
    └── main.go                  # Entry point + graceful shutdown
internal/
├── config/
│   └── config.go                # Environment config
├── database/
│   └── database.go              # pgx pool + migrations
├── middleware/
│   ├── auth.go                  # JWT bearer auth guard
│   ├── error_handler.go         # Global error handler
│   ├── logging.go               # Request logging
│   ├── ratelimit.go             # In-memory rate limiter
│   └── validate.go              # Request validation
├── models/
│   └── models.go                # All struct definitions
├── handlers/
│   ├── auth.go                  # Auth route handlers
│   └── users.go                 # User profile handlers
├── services/
│   ├── auth.go                  # All auth business logic
│   └── oauth.go                 # Google + GitHub OAuth
├── utils/
│   ├── crypto.go                # Secure token generation + hashing
│   ├── email.go                 # SMTP email service
│   ├── errors.go                # AppError class + error codes
│   ├── jwt.go                   # Sign/verify access + refresh tokens
│   ├── logger.go                # Structured logging (slog)
│   ├── password.go              # bcrypt + strength validation
│   └── response.go              # API response helpers
└── router/
    └── router.go                # Chi router setup
migrations/
└── 001_initial.sql              # Database schema (for reference)
```

---

## Quick Start

### 1. Prerequisites

- Go 1.22+
- PostgreSQL 14+

### 2. Install dependencies

```bash
go mod tidy
```

### 3. Configure environment

```bash
cp .env.example .env
```

Edit `.env` with your values. At minimum you need:

```env
DATABASE_URL=postgresql://user:password@localhost:5432/auth_db
APP_URL=http://localhost:8000
CLIENT_URL=http://localhost:5173
JWT_ACCESS_SECRET=<generate with: openssl rand -hex 64>
JWT_REFRESH_SECRET=<generate separately>
```

### 4. Run database migrations

Migrations run automatically on startup. Just start the server.

### 5. Start the server

```bash
go run ./cmd/server
```

Or build and run:

```bash
go build -o server ./cmd/server
./server
```

---

## API Reference

### Auth Endpoints

| Method   | Path                              | Auth | Description                     |
| -------- | --------------------------------- | ---- | ------------------------------- |
| `POST`   | `/api/auth/register`              | —    | Register with email + password  |
| `POST`   | `/api/auth/login`                 | —    | Login, returns token pair       |
| `POST`   | `/api/auth/refresh`               | —    | Rotate refresh token            |
| `POST`   | `/api/auth/logout`                | —    | Revoke refresh token            |
| `POST`   | `/api/auth/logout-all`            | ✓    | Revoke all sessions             |
| `GET`    | `/api/auth/verify-email?token=`   | —    | Verify email address            |
| `POST`   | `/api/auth/resend-verification`   | ✓    | Resend verification email       |
| `POST`   | `/api/auth/forgot-password`       | —    | Send password reset email       |
| `POST`   | `/api/auth/reset-password`        | —    | Reset password with token       |
| `PUT`    | `/api/auth/change-password`       | ✓    | Change password (authenticated) |
| `GET`    | `/api/auth/sessions`              | ✓    | List active sessions            |
| `DELETE` | `/api/auth/sessions/:id`          | ✓    | Revoke a specific session       |
| `GET`    | `/api/auth/oauth/google`          | —    | Start Google OAuth flow         |
| `GET`    | `/api/auth/oauth/google/callback` | —    | Google OAuth callback           |
| `GET`    | `/api/auth/oauth/github`          | —    | Start GitHub OAuth flow         |
| `GET`    | `/api/auth/oauth/github/callback` | —    | GitHub OAuth callback           |

### User Endpoints

| Method   | Path            | Auth | Description              |
| -------- | --------------- | ---- | ------------------------ |
| `GET`    | `/api/users/me` | ✓    | Get current user profile |
| `PATCH`  | `/api/users/me` | ✓    | Update name / avatarUrl  |
| `DELETE` | `/api/users/me` | ✓    | Soft-delete account      |

### Request/Response Format

**Register:**

```json
POST /api/auth/register
{ "email": "user@example.com", "password": "Str0ng!Pass", "name": "Alice" }

201 → { "success": true, "data": { "user": {...}, "tokens": { "accessToken": "...", "refreshToken": "...", "expiresIn": 900 } }, "message": "Account created. Please check your email to verify your account." }
```

**Login:**

```json
POST /api/auth/login
{ "email": "user@example.com", "password": "Str0ng!Pass" }

200 → { "success": true, "data": { "user": {...}, "tokens": {...} } }
```

**Refresh:**

```json
POST /api/auth/refresh
{ "refreshToken": "<refresh_token>" }

200 → { "success": true, "data": { "tokens": {...} } }
```

**Authenticated requests:**

```
Authorization: Bearer <accessToken>
```

**Error format:**

```json
{
    "success": false,
    "error": {
        "code": "INVALID_CREDENTIALS",
        "message": "Invalid email or password"
    }
}
```

---

## Security Design

### Token Security

- **Access tokens** — short-lived (15m), signed HS256, verified on every request
- **Refresh tokens** — stored as SHA-256 hash in DB (never the raw token)
- **Token rotation** — each refresh issues a new pair; old token is revoked
- **Reuse detection** — if a revoked refresh token is used, the entire token family is revoked (detects theft)

### Password Security

- bcrypt with cost factor 12
- Strength validation: 8+ chars, uppercase, lowercase, number, special char
- Timing-safe comparison (dummy hash checked even for missing users)

### OAuth Security

- CSRF state parameter validated on every callback
- State stored server-side with 10-minute TTL
- OAuth emails marked as pre-verified
- Existing accounts linked by email (no duplicate users)

### API Security

- Security headers via Chi middleware (X-Content-Type-Options, X-Frame-Options, HSTS, etc.)
- Rate limiting: 10 req/15min on auth endpoints (per IP+email)
- 10KB body size limit
- Input validation on all requests

---

## OAuth Setup

### Google

1. Go to [Google Cloud Console](https://console.cloud.google.com)
2. Create OAuth 2.0 credentials
3. Add `http://localhost:8000/api/auth/oauth/google/callback` as authorized redirect URI
4. Set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_CALLBACK_URL` in `.env`

### GitHub

1. Go to [GitHub Settings → Developer settings → OAuth Apps](https://github.com/settings/developers)
2. Create a new OAuth app
3. Set callback URL to `http://localhost:8000/api/auth/oauth/github/callback`
4. Set `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GITHUB_CALLBACK_URL` in `.env`

---

## Email Setup

The system uses Go's standard library `net/smtp` for email delivery. In development with no SMTP config, emails are logged to the console.

For production, configure SMTP in `.env`:

```env
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=you@gmail.com
SMTP_PASS=your-app-password   # Use Gmail App Password, not your account password
SMTP_FROM="My App <no-reply@myapp.com>"
```

---

## Database Schema

```
users
  id, email, name, avatar_url, password_hash,
  email_verified, is_active, created_at, updated_at, last_login_at

oauth_accounts
  id, user_id → users, provider, provider_account_id,
  access_token, refresh_token, expires_at

refresh_tokens
  id (= jti), user_id → users, token_hash, family,
  user_agent, ip_address, is_revoked, expires_at

verification_tokens
  id, user_id → users, token_hash, type (email_verification|password_reset),
  expires_at, used_at
```

---
