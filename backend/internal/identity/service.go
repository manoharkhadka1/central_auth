// Package identity implements registration, email verification, password
// sign-in, password reset and sign-out.
//
// Enumeration resistance is a property of every operation here: responses
// (and, as far as practical, timings) are identical whether or not an account
// exists. Where the true outcome matters, it goes to the audit log, never to
// the client.
package identity

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"centralauth/internal/apperr"
	"centralauth/internal/audit"
	"centralauth/internal/crypto/token"
	"centralauth/internal/flow"
	"centralauth/internal/httpx"
	"centralauth/internal/mail"
	"centralauth/internal/mfa"
	"centralauth/internal/password"
	"centralauth/internal/ratelimit"
	"centralauth/internal/session"
	"centralauth/internal/settings"
	"centralauth/internal/social"
	"centralauth/internal/store"
	"centralauth/internal/store/dbgen"
)

const (
	PurposeVerify = "email_verification"
	PurposeReset  = "password_reset"

	verifyTokenPrefix = "cev_"
	resetTokenPrefix  = "cpr_"

	VerifyTTL = 24 * time.Hour
	ResetTTL  = 30 * time.Minute
)

type Service struct {
	st       *store.Store
	hasher   *password.Hasher
	policy   password.Policy
	sessions *session.Manager
	flows    *flow.Service
	outbox   *mail.Outbox
	limiter  *ratelimit.Limiter
	audit    *audit.Writer
	settings *settings.Service
	mfa      *mfa.Service
	social   *social.Registry
	public   *url.URL
	logger   *slog.Logger
}

type Deps struct {
	Store     *store.Store
	Hasher    *password.Hasher
	Policy    password.Policy
	Sessions  *session.Manager
	Flows     *flow.Service
	Outbox    *mail.Outbox
	Limiter   *ratelimit.Limiter
	Audit     *audit.Writer
	Settings  *settings.Service
	MFA       *mfa.Service
	Social    *social.Registry
	PublicURL *url.URL
	Logger    *slog.Logger
}

func New(d Deps) *Service {
	return &Service{
		st: d.Store, hasher: d.Hasher, policy: d.Policy, sessions: d.Sessions, flows: d.Flows,
		outbox: d.Outbox, limiter: d.Limiter, audit: d.Audit, settings: d.Settings, mfa: d.MFA, social: d.Social,
		public: d.PublicURL, logger: d.Logger,
	}
}

func (s *Service) Policy() password.Policy { return s.policy }

// link builds an absolute portal URL. Tokens travel in the fragment, which
// browsers never send to servers or in Referer headers — so they cannot end
// up in access logs, proxies or analytics.
func (s *Service) link(path, tok string) string {
	u := *s.public
	u.Path = path
	if tok != "" {
		u.Fragment = "token=" + tok
	}
	return u.String()
}

// limit applies a rule and converts a rejection into a 429.
func (s *Service) limit(ctx context.Context, rule ratelimit.Rule, key string) (ratelimit.Result, error) {
	res, err := s.limiter.Hit(ctx, rule, key)
	if err != nil {
		return res, err
	}
	if !res.Allowed {
		return res, apperr.RateLimited(res.RetryAfter)
	}
	return res, nil
}

// quietLimit applies a per-target rule whose rejection must not be visible
// (it would reveal that the target exists). It reports whether to proceed.
func (s *Service) quietLimit(ctx context.Context, rule ratelimit.Rule, key string) (bool, error) {
	res, err := s.limiter.Hit(ctx, rule, key)
	return err == nil && res.Allowed, err
}

func ipKey(m httpx.Meta) string { return m.IP.String() }

func (s *Service) getUserByEmail(ctx context.Context, q *dbgen.Queries, email string) (*dbgen.User, error) {
	u, err := q.GetUserByEmail(ctx, &email)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func identifiers(email, name string) []string {
	local, _, _ := strings.Cut(email, "@")
	return []string{local, name}
}

// --- registration ---

type RegisterInput struct {
	Email    string
	Password string
	Name     string
	Locale   string
}

// Register always answers the same way ("check your email"). What actually
// happens depends on whether the address is new, registered-but-unverified
// or already verified — and only the mailbox owner ever learns which.
func (s *Service) Register(ctx context.Context, meta httpx.Meta, in RegisterInput) error {
	if !s.settings.RegistrationEnabled(ctx) {
		return apperr.New(http.StatusForbidden, apperr.CodeRegistrationDisabled)
	}
	if _, err := s.limit(ctx, ratelimit.RegisterIP, ipKey(meta)); err != nil {
		return err
	}

	email, ok := NormalizeEmail(in.Email)
	var fields []apperr.FieldError
	if !ok {
		fields = append(fields, apperr.FieldError{Field: "email", Code: "invalid_email"})
	}
	name, nameOK := NormalizeName(in.Name)
	if !nameOK || name == "" {
		fields = append(fields, apperr.FieldError{Field: "name", Code: "invalid_name"})
	}
	if len(fields) > 0 {
		return apperr.BadRequest(apperr.CodeValidationFailed, fields...)
	}
	locale := NormalizeLocale(in.Locale)
	if err := s.policy.Validate(ctx, in.Password, identifiers(email, name)...); err != nil {
		return err
	}

	// Hash before looking the address up: every branch then costs one Argon2id.
	hash, err := s.hasher.Hash(ctx, in.Password)
	if err != nil {
		return err
	}

	var created *uuid.UUID
	var outcome string
	err = s.st.InTx(ctx, func(q *dbgen.Queries) error {
		existing, err := s.getUserByEmail(ctx, q, email)
		if err != nil {
			return err
		}
		switch {
		case existing == nil:
			u, err := q.CreateUser(ctx, dbgen.CreateUserParams{Email: &email, Name: name, Locale: locale})
			if err != nil {
				return err
			}
			if err := q.UpsertPassword(ctx, dbgen.UpsertPasswordParams{UserID: u.ID, Hash: hash}); err != nil {
				return err
			}
			created, outcome = &u.ID, "created"
			return s.sendVerification(ctx, q, u)
		case existing.EmailVerifiedAt == nil:
			// Re-send the link; never overwrite the password of an existing row
			// (that would let anyone take over a pending registration).
			outcome = "pending_resent"
			if ok, err := s.quietLimit(ctx, ratelimit.EmailSendAccount, email); err != nil || !ok {
				return err
			}
			return s.sendVerification(ctx, q, *existing)
		default:
			outcome = "already_verified"
			if ok, err := s.quietLimit(ctx, ratelimit.EmailSendAccount, email); err != nil || !ok {
				return err
			}
			return s.outbox.Enqueue(ctx, q, mail.Email{
				Template: mail.TplAccountExists, To: mail.Addr(existing.Email), Locale: existing.Locale,
				Data: mail.Data{"name": existing.Name, "login_link": s.link("/login", ""), "reset_link": s.link("/forgot-password", "")},
			})
		}
	})
	if err != nil {
		return err
	}
	action := audit.RegistrationExisting
	if created != nil {
		action = audit.UserRegistered
	}
	s.audit.Record(ctx, meta, audit.Event{Action: action, Success: true, Subject: created, Details: map[string]any{"outcome": outcome}})
	return nil
}

func (s *Service) sendVerification(ctx context.Context, q *dbgen.Queries, u dbgen.User) error {
	if err := q.RetireOneTimeTokens(ctx, dbgen.RetireOneTimeTokensParams{UserID: u.ID, Purpose: PurposeVerify}); err != nil {
		return err
	}
	tok := token.New(verifyTokenPrefix)
	if err := q.CreateOneTimeToken(ctx, dbgen.CreateOneTimeTokenParams{
		Purpose: PurposeVerify, TokenHash: token.Hash(tok), UserID: u.ID, Email: mail.Addr(u.Email), ExpiresAt: time.Now().Add(VerifyTTL),
	}); err != nil {
		return err
	}
	return s.outbox.Enqueue(ctx, q, mail.Email{
		Template: mail.TplVerifyEmail, To: mail.Addr(u.Email), Locale: u.Locale,
		Data: mail.Data{"name": u.Name, "link": s.link("/verify-email", tok), "expires_hours": strconv.Itoa(int(VerifyTTL.Hours()))},
	})
}

// ResendVerification re-sends the link to an unverified account. Always "ok".
func (s *Service) ResendVerification(ctx context.Context, meta httpx.Meta, rawEmail string) error {
	if _, err := s.limit(ctx, ratelimit.EmailSendIP, ipKey(meta)); err != nil {
		return err
	}
	email, ok := NormalizeEmail(rawEmail)
	if !ok {
		return apperr.BadRequest(apperr.CodeValidationFailed, apperr.FieldError{Field: "email", Code: "invalid_email"})
	}
	if ok, err := s.quietLimit(ctx, ratelimit.EmailSendAccount, email); err != nil || !ok {
		return err
	}
	var subject *uuid.UUID
	err := s.st.InTx(ctx, func(q *dbgen.Queries) error {
		u, err := s.getUserByEmail(ctx, q, email)
		if err != nil || u == nil || u.EmailVerifiedAt != nil || u.Status != "active" {
			return err
		}
		subject = &u.ID
		return s.sendVerification(ctx, q, *u)
	})
	if err != nil {
		return err
	}
	if subject != nil {
		s.audit.Record(ctx, meta, audit.Event{Action: audit.VerificationResent, Success: true, Subject: subject})
	}
	return nil
}

// VerifyEmail consumes a verification token and returns the verified address.
func (s *Service) VerifyEmail(ctx context.Context, meta httpx.Meta, tok string) (string, error) {
	if _, err := s.limit(ctx, ratelimit.TokenIP, ipKey(meta)); err != nil {
		return "", err
	}
	if !token.HasPrefix(tok, verifyTokenPrefix) || len(tok) > 128 {
		return "", apperr.ErrInvalidToken
	}
	var verified dbgen.User
	err := s.st.InTx(ctx, func(q *dbgen.Queries) error {
		t, err := q.ConsumeOneTimeToken(ctx, dbgen.ConsumeOneTimeTokenParams{Purpose: PurposeVerify, TokenHash: token.Hash(tok)})
		if errors.Is(err, pgx.ErrNoRows) {
			return apperr.ErrInvalidToken
		}
		if err != nil {
			return err
		}
		u, err := q.GetUserByID(ctx, t.UserID)
		if err != nil {
			return err
		}
		if !strings.EqualFold(mail.Addr(u.Email), t.Email) {
			return apperr.ErrInvalidToken // address changed since the link was sent
		}
		verified, err = q.MarkEmailVerified(ctx, u.ID)
		return err
	})
	if err != nil {
		return "", err
	}
	s.audit.Record(ctx, meta, audit.Event{Action: audit.EmailVerified, Success: true, Subject: audit.Ptr(verified.ID)})
	return mail.Addr(verified.Email), nil
}

func (s *Service) notifyLocked(ctx context.Context, userID uuid.UUID) {
	u, err := s.st.Q.GetUserByID(ctx, userID)
	if err != nil {
		return
	}
	err = s.outbox.Enqueue(ctx, s.st.Q, mail.Email{
		Template: mail.TplAccountLocked, To: mail.Addr(u.Email), Locale: u.Locale,
		Data: mail.Data{"name": u.Name, "reset_link": s.link("/forgot-password", ""),
			"minutes": strconv.Itoa(int(ratelimit.LoginAccount.Window.Minutes()))},
	})
	if err != nil {
		s.logger.Error("enqueue lock notice", "error", err)
	}
}

// Logout revokes the session behind tok (if any).
func (s *Service) Logout(ctx context.Context, meta httpx.Meta, tok string) {
	if tok == "" {
		return
	}
	a, err := s.sessions.Lookup(ctx, tok, session.KindUser)
	if err != nil {
		return
	}
	if err := s.sessions.Revoke(ctx, a.Session.ID, "logout"); err != nil {
		s.logger.Error("revoke session", "error", err)
		return
	}
	s.audit.Record(ctx, meta, audit.Event{Action: audit.Logout, Success: true, Actor: &a.User.ID, Subject: &a.User.ID})
}

// --- password reset ---

// RequestPasswordReset emails a reset link if (and only if) an active account
// exists. The caller always gets the same answer.
func (s *Service) RequestPasswordReset(ctx context.Context, meta httpx.Meta, rawEmail string) error {
	if _, err := s.limit(ctx, ratelimit.EmailSendIP, ipKey(meta)); err != nil {
		return err
	}
	email, ok := NormalizeEmail(rawEmail)
	if !ok {
		return apperr.BadRequest(apperr.CodeValidationFailed, apperr.FieldError{Field: "email", Code: "invalid_email"})
	}
	if ok, err := s.quietLimit(ctx, ratelimit.EmailSendAccount, email); err != nil || !ok {
		return err
	}
	var subject *uuid.UUID
	err := s.st.InTx(ctx, func(q *dbgen.Queries) error {
		u, err := s.getUserByEmail(ctx, q, email)
		if err != nil || u == nil || u.Status != "active" {
			return err
		}
		subject = &u.ID
		if err := q.RetireOneTimeTokens(ctx, dbgen.RetireOneTimeTokensParams{UserID: u.ID, Purpose: PurposeReset}); err != nil {
			return err
		}
		tok := token.New(resetTokenPrefix)
		if err := q.CreateOneTimeToken(ctx, dbgen.CreateOneTimeTokenParams{
			Purpose: PurposeReset, TokenHash: token.Hash(tok), UserID: u.ID, Email: mail.Addr(u.Email), ExpiresAt: time.Now().Add(ResetTTL),
		}); err != nil {
			return err
		}
		return s.outbox.Enqueue(ctx, q, mail.Email{
			Template: mail.TplPasswordReset, To: mail.Addr(u.Email), Locale: u.Locale,
			Data: mail.Data{"name": u.Name, "link": s.link("/reset-password", tok), "expires_minutes": strconv.Itoa(int(ResetTTL.Minutes()))},
		})
	})
	if err != nil {
		return err
	}
	s.audit.Record(ctx, meta, audit.Event{Action: audit.PasswordResetRequested, Success: subject != nil, Subject: subject})
	return nil
}

// ResetPassword sets a new password from a reset token. It also proves
// control of the mailbox, so it verifies the email; and it ends every
// session, because a reset usually means the old password was compromised.
func (s *Service) ResetPassword(ctx context.Context, meta httpx.Meta, tok, newPassword string) error {
	if _, err := s.limit(ctx, ratelimit.TokenIP, ipKey(meta)); err != nil {
		return err
	}
	if !token.HasPrefix(tok, resetTokenPrefix) || len(tok) > 128 {
		return apperr.ErrInvalidToken
	}
	digest := token.Hash(tok)

	// Validate the new password BEFORE spending the token, so a rejected
	// password does not force the user to request a fresh email.
	t, err := s.st.Q.GetUsableOneTimeToken(ctx, dbgen.GetUsableOneTimeTokenParams{Purpose: PurposeReset, TokenHash: digest})
	if errors.Is(err, pgx.ErrNoRows) {
		return apperr.ErrInvalidToken
	}
	if err != nil {
		return err
	}
	u, err := s.st.Q.GetUserByID(ctx, t.UserID)
	if err != nil {
		return err
	}
	if !strings.EqualFold(mail.Addr(u.Email), t.Email) || u.Status != "active" {
		return apperr.ErrInvalidToken
	}
	if err := s.policy.Validate(ctx, newPassword, identifiers(mail.Addr(u.Email), u.Name)...); err != nil {
		return err
	}
	hash, err := s.hasher.Hash(ctx, newPassword)
	if err != nil {
		return err
	}

	var revoked int64
	err = s.st.InTx(ctx, func(q *dbgen.Queries) error {
		// Atomic consume: of two concurrent submissions exactly one wins.
		if _, err := q.ConsumeOneTimeToken(ctx, dbgen.ConsumeOneTimeTokenParams{Purpose: PurposeReset, TokenHash: digest}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return apperr.ErrInvalidToken
			}
			return err
		}
		if err := q.UpsertPassword(ctx, dbgen.UpsertPasswordParams{UserID: u.ID, Hash: hash}); err != nil {
			return err
		}
		if _, err := q.MarkEmailVerified(ctx, u.ID); err != nil {
			return err
		}
		if err := q.RetireOneTimeTokens(ctx, dbgen.RetireOneTimeTokensParams{UserID: u.ID, Purpose: PurposeReset}); err != nil {
			return err
		}
		if revoked, err = s.sessions.RevokeAll(ctx, q, u.ID, "password_reset"); err != nil {
			return err
		}
		return s.outbox.Enqueue(ctx, q, mail.Email{
			Template: mail.TplPasswordChanged, To: mail.Addr(u.Email), Locale: u.Locale,
			Data: mail.Data{"name": u.Name, "time": time.Now().UTC().Format("2006-01-02 15:04 UTC"), "reset_link": s.link("/forgot-password", "")},
		})
	})
	if err != nil {
		return err
	}
	s.audit.Record(ctx, meta, audit.Event{Action: audit.PasswordResetCompleted, Success: true, Actor: &u.ID, Subject: &u.ID,
		Details: map[string]any{"sessions_revoked": revoked}})
	return nil
}

// ErrNotSignedIn is returned by CurrentSession when there is no valid session.
var ErrNotSignedIn = fmt.Errorf("not signed in")

// CurrentSession resolves the browser's session.
func (s *Service) CurrentSession(ctx context.Context, tok string) (*session.Active, error) {
	if tok == "" {
		return nil, ErrNotSignedIn
	}
	a, err := s.sessions.Lookup(ctx, tok, session.KindUser)
	if errors.Is(err, session.ErrNoSession) {
		return nil, ErrNotSignedIn
	}
	return a, err
}
