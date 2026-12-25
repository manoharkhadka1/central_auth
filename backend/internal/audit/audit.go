// Package audit records security-relevant events.
//
// Audit writes never fail the user's request: an unavailable audit trail is
// logged loudly, but refusing logins because of it would turn an audit outage
// into a full outage. Details must never contain secrets (passwords, tokens);
// the "reason" detail carries the precise internal cause that the API
// deliberately hides from the client (unknown_user vs bad_password).
package audit

import (
	"context"
	"encoding/json"
	"log/slog"

	"github.com/google/uuid"

	"centralauth/internal/httpx"
	"centralauth/internal/store/dbgen"
)

// Actions. Dotted, past tense, stable: dashboards and alerts key on them.
const (
	UserRegistered         = "user.registered"
	RegistrationExisting   = "user.registration_existing"
	EmailVerified          = "user.email_verified"
	LoginSucceeded         = "auth.login.succeeded"
	LoginFailed            = "auth.login.failed"
	LoginRateLimited       = "auth.login.rate_limited"
	Logout                 = "auth.logout"
	PasswordResetRequested = "auth.password_reset.requested"
	PasswordResetCompleted = "auth.password_reset.completed"
	PasswordRehashed       = "auth.password.rehashed"
	VerificationResent     = "user.verification_resent"
	OIDCAuthorized         = "oidc.authorized"
	OIDCConsentGranted     = "oidc.consent.granted"
	OIDCConsentDenied      = "oidc.consent.denied"
	OIDCCodeReused         = "oidc.code.reused"
	OIDCRefreshReused      = "oidc.refresh_token.reused"
	MFATOTPEnabled         = "mfa.totp.enabled"
	MFATOTPDisabled        = "mfa.totp.disabled"
	MFAPasskeyAdded        = "mfa.passkey.added"
	MFAPasskeyRemoved      = "mfa.passkey.removed"
	MFAEmailEnabled        = "mfa.email.enabled"
	MFAEmailDisabled       = "mfa.email.disabled"
	MFARecoveryRegenerated = "mfa.recovery.regenerated"
	MFARecoveryUsed        = "mfa.recovery.used"
	LoginCodeRequested     = "auth.login_code.requested"
	SocialLogin            = "auth.social.login"
	SocialFailed           = "auth.social.failed"
	SocialLinked           = "identity.linked"
	SocialUnlinked         = "identity.unlinked"
	MFASucceeded           = "auth.mfa.succeeded"
	MFAFailed              = "auth.mfa.failed"
	DeviceTrusted          = "auth.device.trusted"
	Reauthenticated        = "auth.reauthenticated"
)

type Event struct {
	Action  string
	Success bool
	Actor   *uuid.UUID
	Subject *uuid.UUID
	Details map[string]any
}

type inserter interface {
	InsertAuditEvent(ctx context.Context, arg dbgen.InsertAuditEventParams) error
}

type Writer struct {
	q      inserter
	logger *slog.Logger
}

func NewWriter(q inserter, logger *slog.Logger) *Writer { return &Writer{q: q, logger: logger} }

func (w *Writer) Record(ctx context.Context, meta httpx.Meta, e Event) {
	result := "failure"
	if e.Success {
		result = "success"
	}
	details := []byte("{}")
	if len(e.Details) > 0 {
		if b, err := json.Marshal(e.Details); err == nil {
			details = b
		}
	}
	// Detached from the request context: a client disconnect must not drop
	// the record of what it just did.
	err := w.q.InsertAuditEvent(context.WithoutCancel(ctx), dbgen.InsertAuditEventParams{
		Action:        e.Action,
		Result:        result,
		ActorUserID:   e.Actor,
		SubjectUserID: e.Subject,
		Ip:            meta.IPPtr(),
		UserAgent:     meta.UserAgent,
		RequestID:     meta.RequestID,
		Details:       details,
	})
	if err != nil {
		w.logger.Error("AUDIT WRITE FAILED", "action", e.Action, "result", result, "request_id", meta.RequestID, "error", err)
	}
}

// Ptr is a helper for optional user ids.
func Ptr(id uuid.UUID) *uuid.UUID { return &id }
