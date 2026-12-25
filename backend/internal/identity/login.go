package identity

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"centralauth/internal/apperr"
	"centralauth/internal/audit"
	"centralauth/internal/flow"
	"centralauth/internal/httpx"
	"centralauth/internal/mail"
	"centralauth/internal/mfa"
	"centralauth/internal/password"
	"centralauth/internal/ratelimit"
	"centralauth/internal/session"
	"centralauth/internal/store/dbgen"
)

// Authentication method references (RFC 8176) recorded on sessions and in ID
// tokens. "email" and "recovery" have no registered value; applications that
// care about strength should check "mfa".
const (
	AMRPassword = "pwd"
	AMRPasskey  = "hwk"
	AMRTOTP     = "otp"
	AMREmail    = "email"
	AMRRecovery = "recovery"
	AMRMFA      = "mfa"
	// AMRFederated: signed in through Google, Microsoft or LINE. One factor:
	// we cannot know how the provider authenticated the user.
	AMRFederated = "fed"
)

const (
	codeTTL         = 10 * time.Minute
	codeMaxAttempts = 5
	codeResendAfter = 30 * time.Second
	// ReauthWindow is how long a confirmation (or a fresh sign-in) allows
	// sensitive account changes.
	ReauthWindow = 5 * time.Minute
)

var (
	ErrCodeExpired   = apperr.New(http.StatusUnauthorized, "code_expired")
	ErrResendTooSoon = apperr.New(http.StatusTooManyRequests, "code_resend_too_soon")
)

// methodFor maps a factor's amr to the portal's method name.
var methodFor = map[string]string{
	AMRPassword: "password", AMRPasskey: mfa.MethodPasskey, AMRTOTP: mfa.MethodTOTP,
	AMREmail: mfa.MethodEmail, AMRRecovery: mfa.MethodRecovery, AMRFederated: "federated",
}

// factors counts the distinct authentication factors in amr.
func factors(amr []string) int {
	n := 0
	for _, a := range amr {
		if _, ok := methodFor[a]; ok {
			n++
		}
	}
	return n
}

func addAMR(amr []string, v ...string) []string {
	out := slices.Clone(amr)
	for _, x := range v {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// Login carries the HTTP context of a sign-in request (cookies are read and
// written by the steps).
type Login struct {
	W    http.ResponseWriter
	R    *http.Request
	Meta httpx.Meta
}

type LoginResult struct {
	Done         bool
	SessionToken string
	RedirectTo   string
	User         dbgen.User
	Flow         dbgen.LoginFlow // when !Done: the next step
}

// --- identify ---

// LoginIdentify records the email on the flow and moves to the password step.
// The response is the same for every syntactically valid address. It reuses
// the browser's open flow (so a passkey ceremony started for autofill on the
// same page stays valid).
func (s *Service) LoginIdentify(ctx context.Context, l Login, returnTo, rawEmail string, continueLink bool) (dbgen.LoginFlow, error) {
	if _, err := s.limit(ctx, ratelimit.IdentifyIP, ipKey(l.Meta)); err != nil {
		return dbgen.LoginFlow{}, err
	}
	email, ok := NormalizeEmail(rawEmail)
	if !ok {
		return dbgen.LoginFlow{}, apperr.BadRequest(apperr.CodeValidationFailed, apperr.FieldError{Field: "email", Code: "invalid_email"})
	}
	f, err := s.flows.ReuseOrStart(ctx, l.W, l.R, returnTo, l.Meta, continueLink)
	if err != nil {
		return f, err
	}
	u, err := s.getUserByEmail(ctx, s.st.Q, email)
	if err != nil {
		return f, err
	}
	var uid *uuid.UUID
	if u != nil {
		uid = &u.ID
	}
	return s.flows.Identify(ctx, f.ID, email, uid)
}

// FlowMethods lists how the mfa step can be completed (empty at other steps).
func (s *Service) FlowMethods(ctx context.Context, f dbgen.LoginFlow) []string {
	if f.Step != flow.StepMFA || f.UserID == nil {
		return nil
	}
	u, err := s.st.Q.GetUserByID(ctx, *f.UserID)
	if err != nil {
		return nil
	}
	m, _ := s.secondFactors(ctx, u, f.Amr)
	return m
}

// secondFactors returns the methods that can add a second factor to amr, or
// nil if the account has no second factor configured. A method already used
// cannot count twice; when that leaves nothing (an email-MFA account that
// signed in with an emailed code), the password is the second factor.
func (s *Service) secondFactors(ctx context.Context, u dbgen.User, amr []string) ([]string, error) {
	o, err := s.mfa.Overview(ctx, u)
	if err != nil || !o.MFAEnabled() {
		return nil, err
	}
	var used []string
	for _, a := range amr {
		if m, ok := methodFor[a]; ok {
			used = append(used, m)
		}
	}
	m, err := s.mfa.Methods(ctx, u, used...)
	if err != nil {
		return nil, err
	}
	if len(m) == 0 && !slices.Contains(amr, AMRPassword) && s.hasPassword(ctx, u.ID) {
		m = []string{"password"}
	}
	return m, nil
}

func (s *Service) hasPassword(ctx context.Context, userID uuid.UUID) bool {
	_, err := s.st.Q.GetPasswordHash(ctx, userID)
	return err == nil
}

// HasPassword reports whether the user can sign in with a password.
func (s *Service) HasPassword(ctx context.Context, userID uuid.UUID) bool {
	return s.hasPassword(ctx, userID)
}

// --- the common tail of every factor ---

// finishFactor records a proven factor and decides what comes next: the
// second step (if the account has one, the browser is not remembered, and
// the factors so far are not already two), or a session.
func (s *Service) finishFactor(ctx context.Context, l Login, f dbgen.LoginFlow, u dbgen.User, factor string, remember bool) (*LoginResult, error) {
	amr := addAMR(f.Amr, factor)
	// A passkey with user verification is two factors by itself (the device,
	// plus the biometric or PIN that unlocked it).
	if factor == AMRPasskey || factors(amr) >= 2 {
		amr = addAMR(amr, AMRMFA)
	}
	if f.StepupSessionID != nil {
		return s.completeStepUp(ctx, l, f, u, amr, remember)
	}
	if !slices.Contains(amr, AMRMFA) {
		methods, err := s.secondFactors(ctx, u, amr)
		if err != nil {
			return nil, err
		}
		if len(methods) > 0 && !s.mfa.IsTrusted(ctx, l.R, u) {
			if err := s.flows.SetMFA(ctx, f.ID, amr); err != nil {
				return nil, err
			}
			// The second step is for this user, whoever the flow started with
			// (a provider sign-in has no email; the passkey picks the user).
			if f.UserID == nil || *f.UserID != u.ID {
				if err := s.flows.SetUser(ctx, f.ID, u.ID, u.Email); err != nil {
					return nil, err
				}
				f.UserID, f.Email = &u.ID, u.Email
			}
			f.Step, f.Amr = flow.StepMFA, amr
			return &LoginResult{Flow: f, User: u}, nil
		}
	}
	return s.complete(ctx, l, f, u, amr, remember)
}

// complete opens the session. Same user re-authenticating in this browser:
// the session continues with a new token (applications keep their tokens and
// sid). Anyone else: a new session, and the previous one here ends.
func (s *Service) complete(ctx context.Context, l Login, f dbgen.LoginFlow, u dbgen.User, amr []string, remember bool) (*LoginResult, error) {
	var (
		tok  string
		sess dbgen.Session
		old  *session.Active
		err  error
	)
	if prev := session.TokenFrom(l.R); prev != "" {
		old, _ = s.sessions.Lookup(ctx, prev, session.KindUser)
	}
	if old != nil && old.User.ID == u.ID {
		tok, sess, err = s.sessions.Reauthenticate(ctx, old.Session.ID, amr, l.Meta)
	} else {
		tok, sess, err = s.sessions.Create(ctx, nil, u.ID, session.KindUser, amr, l.Meta)
		if err == nil && old != nil {
			_ = s.sessions.Revoke(ctx, old.Session.ID, "replaced_by_login")
		}
	}
	if err != nil {
		return nil, err
	}
	if err := s.st.Q.TouchLastLogin(ctx, u.ID); err != nil {
		s.logger.Warn("touch last login", "error", err)
	}
	if err := s.flows.Complete(ctx, l.W, f.ID); err != nil {
		return nil, err
	}
	s.audit.Record(ctx, l.Meta, audit.Event{Action: audit.LoginSucceeded, Success: true, Actor: &u.ID, Subject: &u.ID,
		Details: map[string]any{"amr": amr, "session_id": sess.ID.String()}})
	s.mfa.SeenDevice(ctx, l.W, l.R, l.Meta, u)
	s.remember(ctx, l, u, amr, remember)
	if f.LinkProvider != nil && f.LinkSubject != nil {
		s.linkPending(ctx, l.Meta, f, u)
	}
	return &LoginResult{Done: true, SessionToken: tok, RedirectTo: f.ReturnTo, User: u}, nil
}

// completeStepUp adds the second factor to the existing session that an
// application asked to step up. Only that session, in this browser, may.
func (s *Service) completeStepUp(ctx context.Context, l Login, f dbgen.LoginFlow, u dbgen.User, amr []string, remember bool) (*LoginResult, error) {
	a, err := s.sessions.Lookup(ctx, session.TokenFrom(l.R), session.KindUser)
	if err != nil || a.Session.ID != *f.StepupSessionID || a.User.ID != u.ID {
		_ = s.flows.Complete(ctx, l.W, f.ID)
		return nil, apperr.ErrFlowExpired
	}
	tok, sess, err := s.sessions.Reauthenticate(ctx, a.Session.ID, amr, l.Meta)
	if err != nil {
		return nil, err
	}
	if err := s.flows.Complete(ctx, l.W, f.ID); err != nil {
		return nil, err
	}
	s.audit.Record(ctx, l.Meta, audit.Event{Action: audit.LoginSucceeded, Success: true, Actor: &u.ID, Subject: &u.ID,
		Details: map[string]any{"amr": amr, "session_id": sess.ID.String(), "step_up": true}})
	s.remember(ctx, l, u, amr, remember)
	return &LoginResult{Done: true, SessionToken: tok, RedirectTo: f.ReturnTo, User: u}, nil
}

func (s *Service) remember(ctx context.Context, l Login, u dbgen.User, amr []string, remember bool) {
	if !remember || !slices.Contains(amr, AMRMFA) {
		return
	}
	if err := s.mfa.TrustDevice(ctx, l.W, l.R, l.Meta, u); err != nil {
		s.logger.Error("trust device", "error", err)
		return
	}
	s.audit.Record(ctx, l.Meta, audit.Event{Action: audit.DeviceTrusted, Success: true, Actor: &u.ID, Subject: &u.ID})
}

// --- password ---

func (s *Service) loginFailure(ctx context.Context, l Login, f dbgen.LoginFlow, reason string, err error) error {
	s.audit.Record(ctx, l.Meta, audit.Event{Action: audit.LoginFailed, Subject: f.UserID, Details: map[string]any{"reason": reason}})
	exhausted, ferr := s.flows.Fail(ctx, f.ID)
	if ferr != nil {
		return ferr
	}
	if exhausted {
		flow.ClearCookie(l.W)
	}
	return err
}

// loginLimits applies the per-IP, per-account and per-IP+account limits to a
// first-factor attempt against email.
func (s *Service) loginLimits(ctx context.Context, l Login, f dbgen.LoginFlow, email string) error {
	if _, err := s.limit(ctx, ratelimit.LoginIP, ipKey(l.Meta)); err != nil {
		return err
	}
	if _, err := s.limit(ctx, ratelimit.LoginIPAccount, ipKey(l.Meta)+"|"+email); err != nil {
		return err
	}
	if res, err := s.limit(ctx, ratelimit.LoginAccount, email); err != nil {
		if res.JustTripped && f.UserID != nil {
			s.notifyLocked(ctx, *f.UserID)
		}
		s.audit.Record(ctx, l.Meta, audit.Event{Action: audit.LoginRateLimited, Subject: f.UserID})
		return err
	}
	return nil
}

// checkPassword verifies pw for the flow's identity in constant work whether
// or not the account exists, and only then reveals account state.
func (s *Service) checkPassword(ctx context.Context, l Login, f dbgen.LoginFlow, pw string) (dbgen.User, error) {
	fail := func(reason string) (dbgen.User, error) {
		return dbgen.User{}, s.loginFailure(ctx, l, f, reason, apperr.ErrInvalidCredentials)
	}
	key := ""
	switch {
	case f.Email != nil && *f.Email != "":
		key = *f.Email
	case f.UserID != nil:
		key = "user:" + f.UserID.String() // an account without an email address
	default:
		return dbgen.User{}, apperr.New(http.StatusConflict, apperr.CodeFlowStep)
	}
	if err := s.loginLimits(ctx, l, f, key); err != nil {
		return dbgen.User{}, err
	}
	if len(pw) > password.MaxBytes {
		return fail("oversized_password")
	}
	if f.UserID == nil {
		s.hasher.DummyVerify(ctx, pw)
		return fail("unknown_user")
	}
	user, err := s.st.Q.GetUserByID(ctx, *f.UserID)
	if errors.Is(err, pgx.ErrNoRows) {
		s.hasher.DummyVerify(ctx, pw)
		return fail("unknown_user")
	}
	if err != nil {
		return user, err
	}
	hash, err := s.st.Q.GetPasswordHash(ctx, user.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		s.hasher.DummyVerify(ctx, pw)
		return fail("no_password")
	}
	if err != nil {
		return user, err
	}
	ok, rehash, err := s.hasher.Verify(ctx, pw, hash)
	if err != nil {
		s.logger.Error("password hash unverifiable", "user_id", user.ID, "error", err)
		return fail("hash_error")
	}
	if !ok {
		return fail("bad_password")
	}
	if err := s.revealState(ctx, l, user); err != nil {
		return user, err
	}
	if rehash {
		if newHash, err := s.hasher.Hash(ctx, pw); err == nil {
			if err := s.st.Q.UpsertPassword(ctx, dbgen.UpsertPasswordParams{UserID: user.ID, Hash: newHash}); err == nil {
				s.audit.Record(ctx, l.Meta, audit.Event{Action: audit.PasswordRehashed, Success: true, Subject: &user.ID})
			}
		}
	}
	return user, nil
}

// revealState: a factor is proven, so account state may now be disclosed.
func (s *Service) revealState(ctx context.Context, l Login, u dbgen.User) error {
	if u.Status != "active" {
		s.audit.Record(ctx, l.Meta, audit.Event{Action: audit.LoginFailed, Subject: &u.ID, Details: map[string]any{"reason": "suspended"}})
		return apperr.New(http.StatusForbidden, apperr.CodeAccountDisabled)
	}
	if u.EmailVerifiedAt == nil {
		s.audit.Record(ctx, l.Meta, audit.Event{Action: audit.LoginFailed, Subject: &u.ID, Details: map[string]any{"reason": "email_not_verified"}})
		return apperr.New(http.StatusForbidden, apperr.CodeEmailNotVerified)
	}
	return nil
}

// LoginPassword verifies the password (first factor).
func (s *Service) LoginPassword(ctx context.Context, l Login, f dbgen.LoginFlow, pw string) (*LoginResult, error) {
	if f.Step != flow.StepPassword || f.Email == nil {
		return nil, apperr.New(http.StatusConflict, apperr.CodeFlowStep)
	}
	user, err := s.checkPassword(ctx, l, f, pw)
	if err != nil {
		return nil, err
	}
	return s.finishFactor(ctx, l, f, user, AMRPassword, false)
}

// --- emailed codes ---

// SendCode emails a one-time code. At the password step it switches the flow
// to code sign-in; at the mfa step it serves the email method. For unknown
// or ineligible addresses the flow advances identically but nothing is sent.
func (s *Service) SendCode(ctx context.Context, l Login, f dbgen.LoginFlow) (dbgen.LoginFlow, error) {
	switch f.Step {
	case flow.StepPassword, flow.StepEmailCode, flow.StepMFA:
	default:
		return f, apperr.New(http.StatusConflict, apperr.CodeFlowStep)
	}
	if f.Email == nil {
		return f, apperr.New(http.StatusConflict, apperr.CodeFlowStep)
	}
	if f.CodeSentAt != nil && time.Since(*f.CodeSentAt) < codeResendAfter {
		return f, ErrResendTooSoon
	}
	if _, err := s.limit(ctx, ratelimit.EmailSendIP, ipKey(l.Meta)); err != nil {
		return f, err
	}

	var user *dbgen.User
	if f.UserID != nil {
		if u, err := s.st.Q.GetUserByID(ctx, *f.UserID); err == nil {
			user = &u
		}
	}
	send := false
	if f.Step == flow.StepMFA {
		// The first factor is proven: limits and eligibility may be visible.
		if user == nil || !slices.Contains(s.FlowMethods(ctx, f), mfa.MethodEmail) {
			return f, apperr.New(http.StatusConflict, apperr.CodeFlowStep)
		}
		if _, err := s.limit(ctx, ratelimit.EmailSendAccount, *f.Email); err != nil {
			return f, err
		}
		send = true
	} else {
		eligible := user != nil && user.Status == "active" && user.EmailVerifiedAt != nil
		if eligible {
			ok, err := s.quietLimit(ctx, ratelimit.EmailSendAccount, *f.Email)
			if err != nil {
				return f, err
			}
			send = ok
		}
		s.audit.Record(ctx, l.Meta, audit.Event{Action: audit.LoginCodeRequested, Success: send, Subject: f.UserID,
			Details: map[string]any{"sent": send}})
	}

	code := mfa.NewEmailCode()
	digest := mfa.EmailCodeHash(s.mfa.Pepper(), f.ID.String(), code)
	if !send {
		// Nothing is sent: store random bytes that no input can hash to, so
		// the flow looks the same but cannot be completed.
		digest = make([]byte, 32)
		_, _ = rand.Read(digest)
	}
	if err := s.flows.SetCode(ctx, f.ID, digest, time.Now().Add(codeTTL)); err != nil {
		return f, err
	}
	if f.Step == flow.StepPassword {
		if err := s.flows.SetStep(ctx, f.ID, flow.StepEmailCode); err != nil {
			return f, err
		}
		f.Step = flow.StepEmailCode
	}
	if send {
		if err := s.outbox.Enqueue(ctx, s.st.Q, mail.Email{
			Template: mail.TplLoginCode, To: mail.Addr(user.Email), Locale: user.Locale,
			Data: mail.Data{"name": user.Name, "code": code, "minutes": strconv.Itoa(int(codeTTL.Minutes()))},
		}); err != nil {
			return f, err
		}
	}
	now := time.Now()
	f.CodeSentAt = &now
	return f, nil
}

// checkCode verifies the flow's emailed code: single use, expiring, and at
// most codeMaxAttempts guesses per code.
func (s *Service) checkCode(ctx context.Context, f dbgen.LoginFlow, code string) error {
	if f.CodeHash == nil || f.CodeExpiresAt == nil || time.Now().After(*f.CodeExpiresAt) {
		return ErrCodeExpired
	}
	n, err := s.flows.CodeAttempt(ctx, f.ID)
	if err != nil {
		return err
	}
	if n > codeMaxAttempts {
		_ = s.flows.ClearCode(ctx, f.ID)
		return ErrCodeExpired
	}
	if len(mfa.NormalizeDigits(code)) != 6 || !hmac.Equal(mfa.EmailCodeHash(s.mfa.Pepper(), f.ID.String(), code), f.CodeHash) {
		return mfa.ErrInvalidCode
	}
	return s.flows.ClearCode(ctx, f.ID)
}

// LoginCode signs in with an emailed code (first factor).
func (s *Service) LoginCode(ctx context.Context, l Login, f dbgen.LoginFlow, code string) (*LoginResult, error) {
	if f.Step != flow.StepEmailCode || f.Email == nil {
		return nil, apperr.New(http.StatusConflict, apperr.CodeFlowStep)
	}
	if err := s.loginLimits(ctx, l, f, *f.Email); err != nil {
		return nil, err
	}
	if err := s.checkCode(ctx, f, code); err != nil {
		return nil, s.loginFailure(ctx, l, f, "bad_email_code", err)
	}
	if f.UserID == nil {
		return nil, s.loginFailure(ctx, l, f, "unknown_user", mfa.ErrInvalidCode) // unreachable: no code was sent
	}
	user, err := s.st.Q.GetUserByID(ctx, *f.UserID)
	if err != nil {
		return nil, s.loginFailure(ctx, l, f, "unknown_user", mfa.ErrInvalidCode)
	}
	if err := s.revealState(ctx, l, user); err != nil {
		return nil, err
	}
	return s.finishFactor(ctx, l, f, user, AMREmail, false)
}

// --- passkeys ---

// PasskeyOptions starts a username-less passkey sign-in on this browser's
// flow (reused, so the autofill ceremony and the email form share it).
func (s *Service) PasskeyOptions(ctx context.Context, l Login, returnTo string, continueLink bool) (map[string]any, error) {
	if _, err := s.limit(ctx, ratelimit.PasskeyIP, ipKey(l.Meta)); err != nil {
		return nil, err
	}
	f, err := s.flows.ReuseOrStart(ctx, l.W, l.R, returnTo, l.Meta, continueLink)
	if err != nil {
		return nil, err
	}
	opts, sd, err := s.mfa.BeginDiscoverableLogin()
	if err != nil {
		return nil, err
	}
	return opts, s.flows.SetWebAuthn(ctx, f.ID, sd)
}

// LoginPasskey finishes a passkey sign-in. The passkey names the user.
func (s *Service) LoginPasskey(ctx context.Context, l Login, f dbgen.LoginFlow, credential []byte) (*LoginResult, error) {
	if (f.Step != flow.StepIdentify && f.Step != flow.StepPassword) || f.WebauthnSession == nil || f.StepupSessionID != nil {
		return nil, apperr.New(http.StatusConflict, apperr.CodeFlowStep)
	}
	if _, err := s.limit(ctx, ratelimit.LoginIP, ipKey(l.Meta)); err != nil {
		return nil, err
	}
	// Single use: the challenge is gone whatever the outcome.
	if err := s.flows.SetWebAuthn(ctx, f.ID, nil); err != nil {
		return nil, err
	}
	user, verified, err := s.mfa.FinishDiscoverableLogin(ctx, f.WebauthnSession, credential)
	if err != nil || !verified {
		return nil, s.loginFailure(ctx, l, f, "bad_passkey", mfa.ErrPasskey)
	}
	if err := s.revealState(ctx, l, user); err != nil {
		return nil, err
	}
	return s.finishFactor(ctx, l, f, user, AMRPasskey, false)
}

// --- second step ---

func (s *Service) mfaUser(ctx context.Context, l Login, f dbgen.LoginFlow, method string) (dbgen.User, error) {
	if f.Step != flow.StepMFA || f.UserID == nil {
		return dbgen.User{}, apperr.New(http.StatusConflict, apperr.CodeFlowStep)
	}
	u, err := s.st.Q.GetUserByID(ctx, *f.UserID)
	if err != nil {
		return u, apperr.ErrFlowExpired
	}
	if !slices.Contains(s.FlowMethods(ctx, f), method) {
		return u, apperr.New(http.StatusConflict, apperr.CodeFlowStep)
	}
	res, err := s.limiter.Hit(ctx, ratelimit.MFAAccount, u.ID.String())
	if err != nil {
		return u, err
	}
	if !res.Allowed {
		if res.JustTripped {
			// The first factor was right but the second keeps failing: the
			// password (or mailbox) may be in someone else's hands.
			s.mfa.Alert(ctx, l.Meta, u, "mfa_failures", "")
		}
		s.audit.Record(ctx, l.Meta, audit.Event{Action: audit.LoginRateLimited, Subject: &u.ID, Details: map[string]any{"step": "mfa"}})
		return u, apperr.RateLimited(res.RetryAfter)
	}
	return u, nil
}

func (s *Service) mfaFailure(ctx context.Context, l Login, f dbgen.LoginFlow, u dbgen.User, method string, err error) error {
	s.audit.Record(ctx, l.Meta, audit.Event{Action: audit.MFAFailed, Subject: &u.ID, Details: map[string]any{"method": method}})
	exhausted, ferr := s.flows.Fail(ctx, f.ID)
	if ferr != nil {
		return ferr
	}
	if exhausted {
		flow.ClearCookie(l.W)
	}
	return err
}

// LoginMFA completes the second step with a code or the password.
func (s *Service) LoginMFA(ctx context.Context, l Login, f dbgen.LoginFlow, method, code, pw string, remember bool) (*LoginResult, error) {
	u, err := s.mfaUser(ctx, l, f, method)
	if err != nil {
		return nil, err
	}
	var factor string
	switch method {
	case mfa.MethodTOTP:
		factor, err = AMRTOTP, s.mfa.VerifyTOTP(ctx, u, code)
	case mfa.MethodRecovery:
		factor, err = AMRRecovery, s.mfa.UseRecoveryCode(ctx, l.Meta, u, code)
	case mfa.MethodEmail:
		factor, err = AMREmail, s.checkCode(ctx, f, code)
	case "password":
		factor = AMRPassword
		if _, err := s.checkPassword(ctx, l, f, pw); err != nil {
			return nil, err
		}
	default:
		return nil, apperr.New(http.StatusConflict, apperr.CodeFlowStep)
	}
	if err != nil {
		if _, ok := apperr.As(err); ok {
			return nil, s.mfaFailure(ctx, l, f, u, method, err)
		}
		return nil, err
	}
	s.audit.Record(ctx, l.Meta, audit.Event{Action: audit.MFASucceeded, Success: true, Actor: &u.ID, Subject: &u.ID, Details: map[string]any{"method": method}})
	return s.finishFactor(ctx, l, f, u, factor, remember)
}

// MFAPasskeyOptions starts the second step with one of the user's passkeys.
func (s *Service) MFAPasskeyOptions(ctx context.Context, l Login, f dbgen.LoginFlow) (map[string]any, error) {
	u, err := s.mfaUser(ctx, l, f, mfa.MethodPasskey)
	if err != nil {
		return nil, err
	}
	opts, sd, err := s.mfa.BeginUserLogin(ctx, u)
	if err != nil {
		return nil, err
	}
	return opts, s.flows.SetWebAuthn(ctx, f.ID, sd)
}

func (s *Service) LoginMFAPasskey(ctx context.Context, l Login, f dbgen.LoginFlow, credential []byte, remember bool) (*LoginResult, error) {
	if f.WebauthnSession == nil {
		return nil, apperr.New(http.StatusConflict, apperr.CodeFlowStep)
	}
	u, err := s.mfaUser(ctx, l, f, mfa.MethodPasskey)
	if err != nil {
		return nil, err
	}
	if err := s.flows.SetWebAuthn(ctx, f.ID, nil); err != nil {
		return nil, err
	}
	if err := s.mfa.FinishUserLogin(ctx, u, f.WebauthnSession, credential); err != nil {
		return nil, s.mfaFailure(ctx, l, f, u, mfa.MethodPasskey, mfa.ErrPasskey)
	}
	s.audit.Record(ctx, l.Meta, audit.Event{Action: audit.MFASucceeded, Success: true, Actor: &u.ID, Subject: &u.ID, Details: map[string]any{"method": mfa.MethodPasskey}})
	return s.finishFactor(ctx, l, f, u, AMRPasskey, remember)
}

// --- step-up for applications that require a second factor ---

// BeginStepUp opens a second-step flow for the browser's session. It returns
// false if the account has no second factor yet (the user must set one up).
func (s *Service) BeginStepUp(ctx context.Context, w http.ResponseWriter, meta httpx.Meta, a *session.Active, returnTo string) (bool, error) {
	methods, err := s.secondFactors(ctx, a.User, a.Session.Amr)
	if err != nil || len(methods) == 0 {
		return false, err
	}
	_, err = s.flows.StartStepUp(ctx, w, returnTo, meta, a.Session.ID, a.User.ID, mail.Addr(a.User.Email), a.Session.Amr)
	return err == nil, err
}

// --- re-authentication for sensitive changes ---

// RecentlyAuthenticated reports whether the session may make sensitive
// changes now, and until when.
func RecentlyAuthenticated(a *session.Active) (time.Time, bool) {
	last := a.Session.AuthTime
	if a.Session.ReauthAt != nil && a.Session.ReauthAt.After(last) {
		last = *a.Session.ReauthAt
	}
	until := last.Add(ReauthWindow)
	return until, time.Now().Before(until)
}

// RequireRecent fails with reauthentication_required unless the session
// signed in or confirmed its identity within ReauthWindow.
func RequireRecent(a *session.Active) error {
	if _, ok := RecentlyAuthenticated(a); !ok {
		return mfa.ErrReauthNeeded
	}
	return nil
}

func (s *Service) reauthLimit(ctx context.Context, a *session.Active) error {
	_, err := s.limit(ctx, ratelimit.ReauthAccount, a.User.ID.String())
	return err
}

func (s *Service) reauthDone(ctx context.Context, meta httpx.Meta, a *session.Active, method string) (time.Time, error) {
	if err := s.st.Q.MarkSessionReauthenticated(ctx, a.Session.ID); err != nil {
		return time.Time{}, err
	}
	s.audit.Record(ctx, meta, audit.Event{Action: audit.Reauthenticated, Success: true, Actor: &a.User.ID, Subject: &a.User.ID,
		Details: map[string]any{"method": method}})
	return time.Now().Add(ReauthWindow), nil
}

// Reauthenticate confirms the signed-in user's identity with their password
// or authenticator app.
func (s *Service) Reauthenticate(ctx context.Context, meta httpx.Meta, a *session.Active, method, pw, code string) (time.Time, error) {
	if err := s.reauthLimit(ctx, a); err != nil {
		return time.Time{}, err
	}
	failed := func() (time.Time, error) {
		s.audit.Record(ctx, meta, audit.Event{Action: audit.Reauthenticated, Actor: &a.User.ID, Subject: &a.User.ID,
			Details: map[string]any{"method": method}})
		if method == "password" {
			return time.Time{}, apperr.ErrInvalidCredentials
		}
		return time.Time{}, mfa.ErrInvalidCode
	}
	switch method {
	case "password":
		hash, err := s.st.Q.GetPasswordHash(ctx, a.User.ID)
		if err != nil || len(pw) > password.MaxBytes {
			s.hasher.DummyVerify(ctx, pw)
			return failed()
		}
		if ok, _, err := s.hasher.Verify(ctx, pw, hash); err != nil || !ok {
			return failed()
		}
	case mfa.MethodTOTP:
		if err := s.mfa.VerifyTOTP(ctx, a.User, code); err != nil {
			return failed()
		}
	default:
		return time.Time{}, apperr.BadRequest(apperr.CodeInvalidRequest)
	}
	return s.reauthDone(ctx, meta, a, method)
}

func (s *Service) ReauthPasskeyOptions(ctx context.Context, a *session.Active) (map[string]any, error) {
	if err := s.reauthLimit(ctx, a); err != nil {
		return nil, err
	}
	return s.mfa.BeginReauthPasskey(ctx, a.Session.ID, a.User)
}

func (s *Service) ReauthPasskey(ctx context.Context, meta httpx.Meta, a *session.Active, credential []byte) (time.Time, error) {
	if err := s.mfa.FinishReauthPasskey(ctx, a.Session.ID, a.User, credential); err != nil {
		s.audit.Record(ctx, meta, audit.Event{Action: audit.Reauthenticated, Actor: &a.User.ID, Subject: &a.User.ID,
			Details: map[string]any{"method": mfa.MethodPasskey}})
		return time.Time{}, err
	}
	return s.reauthDone(ctx, meta, a, mfa.MethodPasskey)
}
