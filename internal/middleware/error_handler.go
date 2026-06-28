package middleware

import (
	"log/slog"
	"net/http"

	"auth-system/internal/utils"
)

// ErrorHandler is the global error handler middleware
func ErrorHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				slog.Error("Panic recovered",
					"path", r.URL.Path,
					"method", r.Method,
					"recover", rec,
				)
				utils.ErrorResponse(w, http.StatusInternalServerError, "INTERNAL_ERROR", "An unexpected error occurred")
			}
		}()

		// Create a custom response writer to catch errors
		crw := &captureResponseWriter{ResponseWriter: w, statusCode: http.StatusOK}
		next.ServeHTTP(crw, r)

		// The actual error handling happens in the handlers via the ErrorHandlerFunc wrapper
	})
}

// captureResponseWriter wraps http.ResponseWriter to capture status code
type captureResponseWriter struct {
	http.ResponseWriter
	statusCode int
	written    bool
}

func (w *captureResponseWriter) WriteHeader(statusCode int) {
	if !w.written {
		w.statusCode = statusCode
		w.written = true
	}
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *captureResponseWriter) Write(b []byte) (int, error) {
	if !w.written {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

// ErrorHandlerFunc wraps a handler that returns an error
func ErrorHandlerFunc(fn func(w http.ResponseWriter, r *http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := fn(w, r); err != nil {
			handleError(w, r, err)
		}
	}
}

func handleError(w http.ResponseWriter, r *http.Request, err error) {
	// Known application errors
	if appErr, ok := err.(*utils.AppError); ok {
		utils.ErrorResponse(w, appErr.StatusCode, string(appErr.Code), appErr.Message, appErr.Details)
		return
	}

	// Log unexpected errors
	slog.Error("Unhandled error",
		"message", err.Error(),
		"path", r.URL.Path,
		"method", r.Method,
	)

	utils.ErrorResponse(w, http.StatusInternalServerError, "INTERNAL_ERROR", "An unexpected error occurred")
}
