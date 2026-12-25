// Package apperr defines errors that are safe to show to API clients.
//
// A handler returns *apperr.Error for anything the client caused or can act
// on; the API layer renders it as an RFC 9457 problem with a stable Code.
// Any other error is treated as internal: logged with its detail, rendered as
// an opaque 500.
package apperr

import (
	"errors"
	"fmt"
	"net/http"
	"time"
)

type FieldError struct {
	Field string `json:"field"`
	Code  string `json:"code"`
}

type Error struct {
	Status     int
	Code       string
	Detail     string
	RetryAfter time.Duration
	Fields     []FieldError
}

func (e *Error) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("%s (%d): %s", e.Code, e.Status, e.Detail)
	}
	return fmt.Sprintf("%s (%d)", e.Code, e.Status)
}

func New(status int, code string) *Error { return &Error{Status: status, Code: code} }

// As extracts an *Error from err's chain.
func As(err error) (*Error, bool) {
	var e *Error
	ok := errors.As(err, &e)
	return e, ok
}

// Is reports whether err is an *Error with the given code.
func Is(err error, code string) bool {
	e, ok := As(err)
	return ok && e.Code == code
}

func BadRequest(code string, fields ...FieldError) *Error {
	return &Error{Status: http.StatusBadRequest, Code: code, Fields: fields}
}

func RateLimited(retryAfter time.Duration) *Error {
	return &Error{Status: http.StatusTooManyRequests, Code: "rate_limited", RetryAfter: retryAfter}
}

// Stable codes shared with the frontend (packages/i18n error messages).
const (
	CodeInvalidRequest        = "invalid_request"
	CodeValidationFailed      = "validation_failed"
	CodeInvalidCredentials    = "invalid_credentials"
	CodeEmailNotVerified      = "email_not_verified"
	CodeAccountDisabled       = "account_disabled"
	CodeRegistrationDisabled  = "registration_disabled"
	CodeInvalidToken          = "invalid_token"
	CodeFlowExpired           = "flow_expired"
	CodeFlowStep              = "flow_step_mismatch"
	CodeUnauthenticated       = "unauthenticated"
	CodePasswordTooShort      = "password_too_short"
	CodePasswordTooLong       = "password_too_long"
	CodePasswordBreached      = "password_breached"
	CodePasswordHasIdentifier = "password_contains_identifier"
)

var (
	ErrInvalidCredentials = New(http.StatusUnauthorized, CodeInvalidCredentials)
	ErrUnauthenticated    = New(http.StatusUnauthorized, CodeUnauthenticated)
	ErrFlowExpired        = New(http.StatusGone, CodeFlowExpired)
	ErrInvalidToken       = New(http.StatusBadRequest, CodeInvalidToken)
)
