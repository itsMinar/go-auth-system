package middleware

import (
	"log/slog"
	"net/http"
	"time"
)

// RequestLogger logs all incoming HTTP requests
func RequestLogger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()

		crw := &captureResponseWriter{ResponseWriter: w, statusCode: http.StatusOK}
		next.ServeHTTP(crw, r)

		duration := time.Since(start)

		slog.Info("",
			"method", r.Method,
			"path", r.URL.Path,
			"status", crw.statusCode,
			"duration", duration,
			"ip", r.RemoteAddr,
			"user_agent", r.UserAgent(),
		)
	})
}
