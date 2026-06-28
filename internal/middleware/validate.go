package middleware

import (
	"encoding/json"
	"net/http"

	"auth-system/internal/utils"

	"github.com/go-playground/validator/v10"
)

var validate = validator.New()

// ValidateBody validates the request body against a struct
func ValidateBody[T any](next func(w http.ResponseWriter, r *http.Request, data *T) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var data T

		if err := json.NewDecoder(r.Body).Decode(&data); err != nil {
			utils.ErrorResponse(w, http.StatusBadRequest, "VALIDATION_ERROR", "Invalid JSON body")
			return
		}

		if err := validate.Struct(&data); err != nil {
			if validationErrors, ok := err.(validator.ValidationErrors); ok {
				details := make(map[string][]string)
				for _, ve := range validationErrors {
					field := ve.Field()
					details[field] = append(details[field],
						fieldLabelToMessage(ve.Field(), ve.Tag(), ve.Param()),
					)
				}
				utils.ErrorResponse(w, http.StatusBadRequest, "VALIDATION_ERROR", "Validation failed", details)
				return
			}
			utils.ErrorResponse(w, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
			return
		}

		next(w, r, &data)
	}
}

// ValidateQuery validates the request query parameters against a struct
func ValidateQuery[T any](next func(w http.ResponseWriter, r *http.Request, data *T) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var data T

		// Populate from query params using JSON tags as keys
		if err := decodeQuery(r, &data); err != nil {
			utils.ErrorResponse(w, http.StatusBadRequest, "VALIDATION_ERROR", "Invalid query parameters")
			return
		}

		if err := validate.Struct(&data); err != nil {
			if validationErrors, ok := err.(validator.ValidationErrors); ok {
				details := make(map[string][]string)
				for _, ve := range validationErrors {
					details[ve.Field()] = append(details[ve.Field()],
						fieldLabelToMessage(ve.Field(), ve.Tag(), ve.Param()),
					)
				}
				utils.ErrorResponse(w, http.StatusBadRequest, "VALIDATION_ERROR", "Validation failed", details)
				return
			}
			utils.ErrorResponse(w, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
			return
		}

		next(w, r, &data)
	}
}

func fieldLabelToMessage(field, tag, param string) string {
	switch tag {
	case "required":
		return field + " is required"
	case "email":
		return "Invalid email address"
	case "min":
		return field + " must be at least " + param + " characters"
	case "max":
		return field + " must be at most " + param + " characters"
	case "gte":
		return field + " must be at least " + param
	case "lte":
		return field + " must be at most " + param
	case "url":
		return "Invalid URL"
	default:
		return field + " is invalid"
	}
}

// decodeQuery decodes query parameters into a struct
func decodeQuery(r *http.Request, target any) error {
	// Use a simple approach: marshal to JSON then unmarshal
	vals := make(map[string]string)
	q := r.URL.Query()
	for key := range q {
		vals[key] = q.Get(key)
	}

	data, err := json.Marshal(vals)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, target)
}
