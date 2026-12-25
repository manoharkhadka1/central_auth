// Package flow manages sign-in flows: server-side state machines bound to one
// browser by a __Host- cookie.
//
// The SPA never decides what comes next. It asks for the current step and
// submits input for that step; the server validates the transition. That is
// what makes it impossible to skip a step (Phase 3 inserts MFA between
// password and done) by calling a later endpoint directly.
package flow

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"centralauth/internal/crypto/token"
	"centralauth/internal/httpx"
	"centralauth/internal/store/dbgen"
)

const (
	Cookie      = "__Host-ca_flow"
	tokenPrefix = "caf_"

	StepIdentify  = "identify"
	StepPassword  = "password"
	StepEmailCode = "email_code"
	StepMFA       = "mfa"
	StepSocial    = "social"
	StepDone      = "done"

	// MaxFailures ends a flow after this many wrong passwords; the user starts
	// over at identify (and the rate limiter keeps counting across flows).
	MaxFailures = 5

	DefaultReturnTo = "/account"
)

var ErrNoFlow = errors.New("flow: none")

type querier interface {
	CreateLoginFlow(ctx context.Context, arg dbgen.CreateLoginFlowParams) (dbgen.LoginFlow, error)
	GetOpenLoginFlow(ctx context.Context, tokenHash []byte) (dbgen.LoginFlow, error)
	SetLoginFlowIdentity(ctx context.Context, arg dbgen.SetLoginFlowIdentityParams) (dbgen.LoginFlow, error)
	IncrementLoginFlowFailures(ctx context.Context, id uuid.UUID) (int32, error)
	CompleteLoginFlow(ctx context.Context, id uuid.UUID) error
	CreateStepUpFlow(ctx context.Context, arg dbgen.CreateStepUpFlowParams) (dbgen.LoginFlow, error)
	SetLoginFlowMFA(ctx context.Context, arg dbgen.SetLoginFlowMFAParams) error
	SetLoginFlowStep(ctx context.Context, arg dbgen.SetLoginFlowStepParams) error
	SetLoginFlowWebAuthn(ctx context.Context, arg dbgen.SetLoginFlowWebAuthnParams) error
	SetLoginFlowCode(ctx context.Context, arg dbgen.SetLoginFlowCodeParams) error
	IncrementLoginFlowCodeAttempts(ctx context.Context, id uuid.UUID) (int32, error)
	ClearLoginFlowCode(ctx context.Context, id uuid.UUID) error
	SetLoginFlowLink(ctx context.Context, arg dbgen.SetLoginFlowLinkParams) error
	SetLoginFlowSocialStep(ctx context.Context, id uuid.UUID) error
	ResetLoginFlowToIdentify(ctx context.Context, id uuid.UUID) error
	SetLoginFlowUser(ctx context.Context, arg dbgen.SetLoginFlowUserParams) error
}

type Service struct {
	q   querier
	ttl time.Duration
}

func NewService(q querier, ttl time.Duration) *Service { return &Service{q: q, ttl: ttl} }

// Start opens a new flow and binds it to the browser. Any previous flow cookie
// is simply replaced.
func (s *Service) Start(ctx context.Context, w http.ResponseWriter, returnTo string, meta httpx.Meta) (dbgen.LoginFlow, error) {
	tok := token.New(tokenPrefix)
	f, err := s.q.CreateLoginFlow(ctx, dbgen.CreateLoginFlowParams{
		TokenHash: token.Hash(tok),
		ReturnTo:  SafeReturnTo(returnTo),
		Ip:        meta.IPPtr(),
		ExpiresAt: time.Now().Add(s.ttl),
	})
	if err != nil {
		return dbgen.LoginFlow{}, err
	}
	s.setCookie(w, tok)
	return f, nil
}

func (s *Service) setCookie(w http.ResponseWriter, tok string) {
	http.SetCookie(w, &http.Cookie{
		Name: Cookie, Value: tok, Path: "/", MaxAge: int(s.ttl.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

// StartStepUp opens a flow at the MFA step for an existing session (an
// application requires a second factor the session does not have yet).
func (s *Service) StartStepUp(ctx context.Context, w http.ResponseWriter, returnTo string, meta httpx.Meta, sessionID, userID uuid.UUID, email string, amr []string) (dbgen.LoginFlow, error) {
	tok := token.New(tokenPrefix)
	f, err := s.q.CreateStepUpFlow(ctx, dbgen.CreateStepUpFlowParams{
		TokenHash: token.Hash(tok), ReturnTo: SafeReturnTo(returnTo), Ip: meta.IPPtr(),
		ExpiresAt: time.Now().Add(s.ttl), Email: &email, UserID: &userID, Amr: amr, StepupSessionID: &sessionID,
	})
	if err != nil {
		return dbgen.LoginFlow{}, err
	}
	s.setCookie(w, tok)
	return f, nil
}

// ReuseOrStart returns this browser's open flow when it is still before the
// credential step (so a passkey ceremony begun on the identify screen and the
// typed email share one flow), or starts a new one.
//
// A flow waiting to link a provider identity is reused only when the page
// says it is continuing that (continueLink): otherwise the next person to
// sign in on a shared browser could get someone else's identity linked.
func (s *Service) ReuseOrStart(ctx context.Context, w http.ResponseWriter, r *http.Request, returnTo string, meta httpx.Meta, continueLink bool) (dbgen.LoginFlow, error) {
	if f, err := s.Current(ctx, r); err == nil && f.StepupSessionID == nil &&
		(f.Step == StepIdentify || f.Step == StepPassword) &&
		(f.LinkProvider == nil || continueLink) &&
		(returnTo == "" || SafeReturnTo(returnTo) == f.ReturnTo) {
		return f, nil
	}
	return s.Start(ctx, w, returnTo, meta)
}

// SetLink records a provider identity to link when this flow completes.
func (s *Service) SetLink(ctx context.Context, id uuid.UUID, provider, subject, email string, verified bool, name string) error {
	var e *string
	if email != "" {
		e = &email
	}
	return s.q.SetLoginFlowLink(ctx, dbgen.SetLoginFlowLinkParams{
		ID: id, LinkProvider: &provider, LinkSubject: &subject, LinkEmail: e, LinkEmailVerified: verified, LinkName: name,
	})
}

// SetUser binds the flow to the user a first factor identified (a provider
// or passkey sign-in starts without an email).
func (s *Service) SetUser(ctx context.Context, id, userID uuid.UUID, email *string) error {
	return s.q.SetLoginFlowUser(ctx, dbgen.SetLoginFlowUserParams{ID: id, UserID: &userID, Email: email})
}

// ToSocialChoice moves the flow to the "create an account or sign in to an
// existing one" step.
func (s *Service) ToSocialChoice(ctx context.Context, id uuid.UUID) error {
	return s.q.SetLoginFlowSocialStep(ctx, id)
}

// ToIdentify restarts the credential steps, keeping the pending link.
func (s *Service) ToIdentify(ctx context.Context, id uuid.UUID) error {
	return s.q.ResetLoginFlowToIdentify(ctx, id)
}

func (s *Service) SetMFA(ctx context.Context, id uuid.UUID, amr []string) error {
	return s.q.SetLoginFlowMFA(ctx, dbgen.SetLoginFlowMFAParams{ID: id, Amr: amr})
}

func (s *Service) SetStep(ctx context.Context, id uuid.UUID, step string) error {
	return s.q.SetLoginFlowStep(ctx, dbgen.SetLoginFlowStepParams{ID: id, Step: step})
}

func (s *Service) SetWebAuthn(ctx context.Context, id uuid.UUID, session []byte) error {
	return s.q.SetLoginFlowWebAuthn(ctx, dbgen.SetLoginFlowWebAuthnParams{ID: id, WebauthnSession: session})
}

func (s *Service) SetCode(ctx context.Context, id uuid.UUID, hash []byte, expires time.Time) error {
	return s.q.SetLoginFlowCode(ctx, dbgen.SetLoginFlowCodeParams{ID: id, CodeHash: hash, CodeExpiresAt: &expires})
}

func (s *Service) CodeAttempt(ctx context.Context, id uuid.UUID) (int32, error) {
	return s.q.IncrementLoginFlowCodeAttempts(ctx, id)
}

func (s *Service) ClearCode(ctx context.Context, id uuid.UUID) error {
	return s.q.ClearLoginFlowCode(ctx, id)
}

// Current returns the open flow bound to this browser.
func (s *Service) Current(ctx context.Context, r *http.Request) (dbgen.LoginFlow, error) {
	c, err := r.Cookie(Cookie)
	if err != nil || !token.HasPrefix(c.Value, tokenPrefix) || len(c.Value) > 128 {
		return dbgen.LoginFlow{}, ErrNoFlow
	}
	f, err := s.q.GetOpenLoginFlow(ctx, token.Hash(c.Value))
	if errors.Is(err, pgx.ErrNoRows) {
		return dbgen.LoginFlow{}, ErrNoFlow
	}
	return f, err
}

// Identify records who is signing in and advances to the password step.
// userID is nil for unknown emails: the flow proceeds identically so the
// response reveals nothing about whether the account exists.
func (s *Service) Identify(ctx context.Context, id uuid.UUID, email string, userID *uuid.UUID) (dbgen.LoginFlow, error) {
	return s.q.SetLoginFlowIdentity(ctx, dbgen.SetLoginFlowIdentityParams{ID: id, Email: &email, UserID: userID})
}

// Fail counts a failed attempt and reports whether the flow is now exhausted.
func (s *Service) Fail(ctx context.Context, id uuid.UUID) (exhausted bool, err error) {
	n, err := s.q.IncrementLoginFlowFailures(ctx, id)
	if err != nil {
		return false, err
	}
	if n >= MaxFailures {
		return true, s.q.CompleteLoginFlow(ctx, id)
	}
	return false, nil
}

// Complete closes the flow and drops its cookie.
func (s *Service) Complete(ctx context.Context, w http.ResponseWriter, id uuid.UUID) error {
	ClearCookie(w)
	return s.q.CompleteLoginFlow(ctx, id)
}

func ClearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: Cookie, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

// SafeReturnTo accepts only a same-origin, absolute path. Anything else —
// another host, a scheme, a protocol-relative "//evil", a backslash trick
// "/\evil" that some browsers normalise to "//evil" — becomes the default.
// (OIDC client redirects are validated separately against registered URIs in
// Phase 2.)
func SafeReturnTo(raw string) string {
	if raw == "" || len(raw) > 2048 || !strings.HasPrefix(raw, "/") ||
		strings.HasPrefix(raw, "//") || strings.ContainsAny(raw, "\\\r\n\t") {
		return DefaultReturnTo
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return DefaultReturnTo
	}
	return u.String()
}
