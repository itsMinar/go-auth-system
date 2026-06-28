package middleware

import (
	"net/http"
	"sync"
	"time"

	"auth-system/internal/utils"
)

// ── In-memory Rate Limiter ────────────────────────────────────────────────────

type visitor struct {
	lastSeen time.Time
	count    int
}

type RateLimiter struct {
	mu       sync.RWMutex
	visitors map[string]*visitor
	windowMs time.Duration
	max      int
	keyFn    func(r *http.Request) string
}

func NewRateLimiter(windowMs int, max int, keyFn func(r *http.Request) string) *RateLimiter {
	rl := &RateLimiter{
		visitors: make(map[string]*visitor),
		windowMs: time.Duration(windowMs) * time.Millisecond,
		max:      max,
		keyFn:    keyFn,
	}

	// Cleanup old entries every 5 minutes
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			rl.mu.Lock()
			now := time.Now()
			for ip, v := range rl.visitors {
				if now.Sub(v.lastSeen) > rl.windowMs {
					delete(rl.visitors, ip)
				}
			}
			rl.mu.Unlock()
		}
	}()

	return rl
}

func (rl *RateLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := rl.keyFn(r)

		rl.mu.Lock()
		v, exists := rl.visitors[key]
		now := time.Now()

		if !exists || now.Sub(v.lastSeen) > rl.windowMs {
			rl.visitors[key] = &visitor{lastSeen: now, count: 1}
			rl.mu.Unlock()
			next.ServeHTTP(w, r)
			return
		}

		v.lastSeen = now
		v.count++
		count := v.count
		rl.mu.Unlock()

		if count > rl.max {
			utils.ErrorResponse(w, http.StatusTooManyRequests, "RATE_LIMITED", "Too many requests, please try again later")
			return
		}

		next.ServeHTTP(w, r)
	})
}

// ── Key Generators ────────────────────────────────────────────────────────────

func IPKeyFn(r *http.Request) string {
	ip := r.RemoteAddr
	if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
		parts := splitAndTrim(forwarded, ",")
		if len(parts) > 0 {
			ip = parts[0]
		}
	}
	return ip
}

func IPEmailKeyFn(r *http.Request) string {
	ip := r.RemoteAddr
	if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
		parts := splitAndTrim(forwarded, ",")
		if len(parts) > 0 {
			ip = parts[0]
		}
	}
	return ip + ":" + r.FormValue("email")
}

func splitAndTrim(s, sep string) []string {
	var result []string
	for _, part := range split(s, sep) {
		trimmed := trimSpace(part)
		if trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}

func split(s, sep string) []string {
	if s == "" {
		return nil
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if i+len(sep) <= len(s) && s[i:i+len(sep)] == sep {
			n++
		}
	}
	result := make([]string, 0, n+1)
	start := 0
	for i := 0; i < len(s); i++ {
		if i+len(sep) <= len(s) && s[i:i+len(sep)] == sep {
			result = append(result, s[start:i])
			start = i + len(sep)
			i = i + len(sep) - 1
		}
	}
	result = append(result, s[start:])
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
