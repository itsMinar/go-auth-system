package utils

import (
	"encoding/json"
	"net/http"
)

type APIResponse struct {
	Success bool        `json:"success"`
	Data    any         `json:"data,omitempty"`
	Message string      `json:"message,omitempty"`
	Error   *APIError   `json:"error,omitempty"`
}

type APIError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Details any    `json:"details,omitempty"`
}

func respondJSON(w http.ResponseWriter, statusCode int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	json.NewEncoder(w).Encode(body)
}

func Success(w http.ResponseWriter, data any, options ...map[string]any) {
	body := APIResponse{
		Success: true,
		Data:    data,
	}

	if len(options) > 0 {
		opt := options[0]
		if msg, ok := opt["message"]; ok {
			body.Message = msg.(string)
		}
	}

	statusCode := http.StatusOK
	if len(options) > 0 {
		if sc, ok := options[0]["statusCode"]; ok {
			statusCode = sc.(int)
		}
	}

	respondJSON(w, statusCode, body)
}

func Created(w http.ResponseWriter, data any, message ...string) {
	opts := map[string]any{"statusCode": http.StatusCreated}
	if len(message) > 0 {
		opts["message"] = message[0]
	}
	Success(w, data, opts)
}

func NoContent(w http.ResponseWriter) {
	w.WriteHeader(http.StatusNoContent)
}

func ErrorResponse(w http.ResponseWriter, statusCode int, code string, message string, details ...any) {
	body := APIResponse{
		Success: false,
		Error: &APIError{
			Code:    code,
			Message: message,
		},
	}

	if len(details) > 0 && details[0] != nil {
		body.Error.Details = details[0]
	}

	respondJSON(w, statusCode, body)
}
