package v1

import (
	"fmt"
	"net/http"
)

// ErrorCode is a stable machine-readable Control API v1 error identifier.
type ErrorCode string

const (
	ErrCodeUnauthorized          ErrorCode = "UNAUTHORIZED"
	ErrCodeForbidden             ErrorCode = "FORBIDDEN"
	ErrCodeNotFound              ErrorCode = "NOT_FOUND"
	ErrCodeValidationFailed      ErrorCode = "VALIDATION_FAILED"
	ErrCodeVersionConflict       ErrorCode = "VERSION_CONFLICT"
	ErrCodeJobBusy               ErrorCode = "JOB_BUSY"
	ErrCodePlanExpired           ErrorCode = "PLAN_EXPIRED"
	ErrCodePlanConflict          ErrorCode = "PLAN_CONFLICT"
	ErrCodeProxyNotReady         ErrorCode = "PROXY_NOT_READY"
	ErrCodeProxyRestartRequired  ErrorCode = "PROXY_RESTART_REQUIRED"
	ErrCodeHostsPermissionDenied ErrorCode = "HOSTS_PERMISSION_DENIED"
	ErrCodeRateLimited           ErrorCode = "RATE_LIMITED"
	ErrCodeUnsupportedPlatform   ErrorCode = "UNSUPPORTED_PLATFORM"
	ErrCodeInternalError         ErrorCode = "INTERNAL_ERROR"
)

// ErrorEnvelope is the wire error format returned by all non-2xx endpoints.
type ErrorEnvelope struct {
	Error APIError `json:"error"`
}

// APIError describes a structured control-plane failure.
type APIError struct {
	Code      ErrorCode      `json:"code"`
	Message   string         `json:"message"`
	Details   map[string]any `json:"details,omitempty"`
	Retryable bool           `json:"retryable"`
	Status    int            `json:"-"`
}

func (e *APIError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("[%s] %s", e.Code, e.Message)
}

// HTTPStatus returns the HTTP status code appropriate for this error.
func (e *APIError) HTTPStatus() int {
	if e.Status > 0 {
		return e.Status
	}
	switch e.Code {
	case ErrCodeUnauthorized:
		return http.StatusUnauthorized
	case ErrCodeForbidden, ErrCodeHostsPermissionDenied:
		return http.StatusForbidden
	case ErrCodeNotFound:
		return http.StatusNotFound
	case ErrCodeValidationFailed:
		return http.StatusBadRequest
	case ErrCodeVersionConflict, ErrCodeJobBusy, ErrCodePlanConflict, ErrCodeProxyNotReady, ErrCodeProxyRestartRequired:
		return http.StatusConflict
	case ErrCodePlanExpired:
		return http.StatusGone
	case ErrCodeRateLimited:
		return http.StatusTooManyRequests
	case ErrCodeUnsupportedPlatform:
		return http.StatusNotImplemented
	default:
		return http.StatusInternalServerError
	}
}

// NewAPIError constructs a typed APIError.
func NewAPIError(code ErrorCode, message string, retryable bool, details map[string]any) *APIError {
	err := &APIError{
		Code:      code,
		Message:   message,
		Details:   details,
		Retryable: retryable,
	}
	err.Status = err.HTTPStatus()
	return err
}
