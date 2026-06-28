package utils

import "net/http"

type ErrorCode string

const (
	ErrValidation     ErrorCode = "VALIDATION_ERROR"
	ErrUnauthorized   ErrorCode = "UNAUTHORIZED"
	ErrForbidden      ErrorCode = "FORBIDDEN"
	ErrNotFound       ErrorCode = "NOT_FOUND"
	ErrConflict       ErrorCode = "CONFLICT"
	ErrRateLimited    ErrorCode = "RATE_LIMITED"
	ErrInvalidCreds   ErrorCode = "INVALID_CREDENTIALS"
	ErrInvalidToken   ErrorCode = "INVALID_TOKEN"
	ErrTokenExpired   ErrorCode = "TOKEN_EXPIRED"
	ErrEmailNotVerif  ErrorCode = "EMAIL_NOT_VERIFIED"
	ErrAccountDisable ErrorCode = "ACCOUNT_DISABLED"
	ErrOAuth          ErrorCode = "OAUTH_ERROR"
	ErrEmailSendFail  ErrorCode = "EMAIL_SEND_FAILED"
	ErrInternal       ErrorCode = "INTERNAL_ERROR"
)

type AppError struct {
	Code       ErrorCode `json:"code"`
	Message    string    `json:"message"`
	StatusCode int       `json:"-"`
	Details    any       `json:"details,omitempty"`
	err        error
}

func (e *AppError) Error() string {
	return e.Message
}

func (e *AppError) Unwrap() error {
	return e.err
}

func NewAppError(code ErrorCode, message string, statusCode int, details ...any) *AppError {
	err := &AppError{
		Code:       code,
		Message:    message,
		StatusCode: statusCode,
	}
	if len(details) > 0 {
		err.Details = details[0]
	}
	return err
}

func BadRequest(message string, details ...any) *AppError {
	return NewAppError(ErrValidation, message, http.StatusBadRequest, details...)
}

func Unauthorized(message ...string) *AppError {
	msg := "Unauthorized"
	if len(message) > 0 {
		msg = message[0]
	}
	return NewAppError(ErrUnauthorized, msg, http.StatusUnauthorized)
}

func Forbidden(message ...string) *AppError {
	msg := "Forbidden"
	if len(message) > 0 {
		msg = message[0]
	}
	return NewAppError(ErrForbidden, msg, http.StatusForbidden)
}

func NotFound(message ...string) *AppError {
	msg := "Not found"
	if len(message) > 0 {
		msg = message[0]
	}
	return NewAppError(ErrNotFound, msg, http.StatusNotFound)
}

func Conflict(message string) *AppError {
	return NewAppError(ErrConflict, message, http.StatusConflict)
}

func InvalidCredentials() *AppError {
	return NewAppError(ErrInvalidCreds, "Invalid email or password", http.StatusUnauthorized)
}

func InvalidToken(message ...string) *AppError {
	msg := "Invalid or expired token"
	if len(message) > 0 {
		msg = message[0]
	}
	return NewAppError(ErrInvalidToken, msg, http.StatusUnauthorized)
}

func EmailNotVerified() *AppError {
	return NewAppError(ErrEmailNotVerif, "Please verify your email address before signing in", http.StatusForbidden)
}

func AccountDisabled() *AppError {
	return NewAppError(ErrAccountDisable, "Your account has been disabled", http.StatusForbidden)
}

func OAuthError(message string) *AppError {
	return NewAppError(ErrOAuth, message, http.StatusBadRequest)
}

func InternalError(message ...string) *AppError {
	msg := "An unexpected error occurred"
	if len(message) > 0 {
		msg = message[0]
	}
	return NewAppError(ErrInternal, msg, http.StatusInternalServerError)
}
