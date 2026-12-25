package identity

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"centralauth/internal/apperr"
	"centralauth/internal/audit"
	"centralauth/internal/crypto/token"
	"centralauth/internal/flow"
	"centralauth/internal/httpx"
	"centralauth/internal/ratelimit"
	"centralauth/internal/session"
	"centralauth/internal/social"
	"centralauth/internal/store/dbgen"
)

const socialStateTTL = 10 * time.Minute

// Error codes the portal shows after a provider round trip (?social_error=).
const (
	SocialCancelled       = "social_cancelled"
	SocialFailed          = "social_failed"
	SocialExpired         = "social_expired"
	ProviderUnavailable   = "provider_unavailable"
	IdentityInUse         = "identity_in_use"
	ProviderConnected     = "provider_already_connected"
	LastSignInMethod      = "last_sign_in_method"
	socialAccountDisabled = "account_disabled"
	socialRegistrationOff = "registration_disabled"
)

var (
	ErrProviderUnavailable = apperr.New(http.StatusNotFound, ProviderUnavailable)
	ErrProviderConnected   = apperr.New(http.StatusConflict, ProviderConnected)
	ErrLastSignInMethod    = apperr.New(http.StatusConflict, LastSignInMethod)
)

// SocialProviders lists the providers users can sign in with.
func (s *Service) SocialProviders() []string { return s.social.Enabled() }

func (s *Service) newSocialState(ctx context.Context, p *social.Provider, purpose string, flowID, sessionID *uuid.UUID) (string, error) {
	state := token.New("cst_")
	nonce := token.New("csn_")
	verifier := token.New("csv_") // 43+ characters of base64url: a valid PKCE verifier
	if err := s.st.Q.CreateSocialState(ctx, dbgen.CreateSocialStateParams{
		StateHash: token.Hash(state), Provider: p.Name(), Purpose: purpose, FlowID: flowID, SessionID: sessionID,
		Nonce: nonce, CodeVerifier: verifier, ExpiresAt: time.Now().Add(socialStateTTL),
	}); err != nil {
		return "", err
	}
	authURL, err := p.AuthURL(ctx, state, nonce, verifier)
	if err != nil {
		s.logger.Warn("social provider unavailable", "provider", p.Name(), "error", err)
		return "", ErrProviderUnavailable
	}
	return authURL, nil
}

// SocialStart begins signing in with a provider: a fresh flow bound to this
// browser, and the provider's authorization URL.
func (s *Service) SocialStart(ctx context.Context, l Login, provider, returnTo string) (string, error) {
	p, err := s.social.Get(provider)
	if err != nil {
		return "", ErrProviderUnavailable
	}
	if _, err := s.limit(ctx, ratelimit.IdentifyIP, ipKey(l.Meta)); err != nil {
		return "", err
	}
	f, err := s.flows.Start(ctx, l.W, returnTo, l.Meta)
	if err != nil {
		return "", err
	}
	return s.newSocialState(ctx, p, "login", &f.ID, nil)
}

// SocialConnectStart begins connecting a provider to the signed-in account.
func (s *Service) SocialConnectStart(ctx context.Context, a *session.Active, provider string) (string, error) {
	p, err := s.social.Get(provider)
	if err != nil {
		return "", ErrProviderUnavailable
	}
	ids, err := s.st.Q.ListIdentities(ctx, a.User.ID)
	if err != nil {
		return "", err
	}
	for _, i := range ids {
		if i.Provider == provider {
			return "", ErrProviderConnected
		}
	}
	return s.newSocialState(ctx, p, "link", nil, &a.Session.ID)
}

// CallbackResult is where the browser goes after a provider round trip, and
// the session token to set if the user is now signed in.
type CallbackResult struct {
	Redirect     string
	SessionToken string
}

// loginPage is the portal page that continues a flow with this return_to.
func loginPage(returnTo, errCode string) string {
	q := url.Values{}
	if id, ok := strings.CutPrefix(returnTo, "/oauth2/login?id="); ok && id != "" {
		q.Set("auth_request", id)
	} else if returnTo != "" && returnTo != flow.DefaultReturnTo {
		q.Set("return_to", returnTo)
	}
	if errCode != "" {
		q.Set("social_error", errCode)
	}
	if len(q) == 0 {
		return "/login"
	}
	return "/login?" + q.Encode()
}

func accountPage(param, value string) string {
	return "/account?" + url.Values{param: {value}}.Encode()
}

// SocialCallback finishes a provider round trip.
func (s *Service) SocialCallback(ctx context.Context, l Login, provider string, q url.Values) CallbackResult {
	st, err := s.st.Q.TakeSocialState(ctx, token.Hash(q.Get("state")))
	if err != nil || st.Provider != provider {
		return CallbackResult{Redirect: loginPage("", SocialExpired)}
	}
	fail := func(code string) CallbackResult {
		if st.Purpose == "link" {
			return CallbackResult{Redirect: accountPage("social_error", code)}
		}
		return CallbackResult{Redirect: loginPage("", code)}
	}
	if q.Get("error") != "" || q.Get("code") == "" {
		return fail(SocialCancelled)
	}
	p, err := s.social.Get(provider)
	if err != nil {
		return fail(ProviderUnavailable)
	}
	claims, err := p.Exchange(ctx, q.Get("code"), st.CodeVerifier, st.Nonce)
	if err != nil {
		s.logger.Warn("social sign-in failed", "provider", provider, "error", err)
		s.audit.Record(ctx, l.Meta, audit.Event{Action: audit.SocialFailed, Details: map[string]any{"provider": provider}})
		return fail(SocialFailed)
	}

	if st.Purpose == "link" {
		// Only the session that started the connection may finish it.
		a, err := s.sessions.Lookup(ctx, session.TokenFrom(l.R), session.KindUser)
		if err != nil || st.SessionID == nil || a.Session.ID != *st.SessionID {
			return fail(SocialExpired)
		}
		if code := s.linkIdentity(ctx, l.Meta, a.User, provider, claims); code != "" {
			return fail(code)
		}
		return CallbackResult{Redirect: accountPage("connected", provider)}
	}

	// Login: only the browser that started it (its flow cookie) may finish it,
	// so nobody can sign a victim in to the attacker's account (login CSRF).
	f, err := s.flows.Current(ctx, l.R)
	if err != nil || st.FlowID == nil || f.ID != *st.FlowID {
		return fail(SocialExpired)
	}
	res, code := s.socialLogin(ctx, l, f, provider, claims)
	if code != "" {
		return CallbackResult{Redirect: loginPage(f.ReturnTo, code)}
	}
	if res.Done {
		return CallbackResult{Redirect: res.RedirectTo, SessionToken: res.SessionToken}
	}
	return CallbackResult{Redirect: loginPage(f.ReturnTo, "")}
}

// socialLogin decides what a provider sign-in means.
func (s *Service) socialLogin(ctx context.Context, l Login, f dbgen.LoginFlow, provider string, c social.Claims) (*LoginResult, string) {
	ident, err := s.st.Q.GetIdentity(ctx, dbgen.GetIdentityParams{Provider: provider, Subject: c.Subject})
	switch {
	case err == nil:
		// A known identity: that account.
		u, err := s.st.Q.GetUserByID(ctx, ident.UserID)
		if err != nil {
			return nil, SocialFailed
		}
		if u.Status != "active" {
			s.audit.Record(ctx, l.Meta, audit.Event{Action: audit.LoginFailed, Subject: &u.ID, Details: map[string]any{"reason": "suspended", "provider": provider}})
			return nil, socialAccountDisabled
		}
		_ = s.st.Q.TouchIdentity(ctx, dbgen.TouchIdentityParams{ID: ident.ID, Email: strPtr(c.Email), EmailVerified: c.EmailVerified, Name: c.Name})
		return s.socialFinish(ctx, l, f, u, provider)
	case !errors.Is(err, pgx.ErrNoRows):
		return nil, SocialFailed
	}

	if c.EmailVerified && c.Email != "" {
		if email, ok := NormalizeEmail(c.Email); ok {
			existing, err := s.getUserByEmail(ctx, s.st.Q, email)
			if err != nil {
				return nil, SocialFailed
			}
			if existing != nil && existing.EmailVerifiedAt != nil {
				// The provider proved the address; the account's owner must
				// still prove it is theirs (sign in once) before it is linked.
				if err := s.flows.SetLink(ctx, f.ID, provider, c.Subject, email, true, c.Name); err != nil {
					return nil, SocialFailed
				}
				if _, err := s.flows.Identify(ctx, f.ID, email, &existing.ID); err != nil {
					return nil, SocialFailed
				}
				return &LoginResult{}, ""
			}
			// No account, or only an unverified registration (which may be a
			// squatter's): a new account owning the verified address.
			u, code := s.createSocialUser(ctx, l.Meta, provider, c, &email)
			if code != "" {
				return nil, code
			}
			return s.socialFinish(ctx, l, f, u, provider)
		}
	}

	// No verified address: let the user say whether they already have an
	// account. The question is the same whether or not one exists.
	if err := s.flows.SetLink(ctx, f.ID, provider, c.Subject, c.Email, false, c.Name); err != nil {
		return nil, SocialFailed
	}
	if err := s.flows.ToSocialChoice(ctx, f.ID); err != nil {
		return nil, SocialFailed
	}
	return &LoginResult{}, ""
}

func (s *Service) socialFinish(ctx context.Context, l Login, f dbgen.LoginFlow, u dbgen.User, provider string) (*LoginResult, string) {
	s.audit.Record(ctx, l.Meta, audit.Event{Action: audit.SocialLogin, Success: true, Actor: &u.ID, Subject: &u.ID, Details: map[string]any{"provider": provider}})
	res, err := s.finishFactor(ctx, l, f, u, AMRFederated, false)
	if err != nil {
		if e, ok := apperr.As(err); ok {
			return nil, e.Code
		}
		s.logger.Error("social sign-in", "error", err)
		return nil, SocialFailed
	}
	return res, ""
}

// createSocialUser makes an account for a provider identity. email is set
// only when the provider verified it.
func (s *Service) createSocialUser(ctx context.Context, meta httpx.Meta, provider string, c social.Claims, email *string) (dbgen.User, string) {
	if !s.settings.RegistrationEnabled(ctx) {
		return dbgen.User{}, socialRegistrationOff
	}
	name, _ := NormalizeName(c.Name)
	var u dbgen.User
	err := s.st.InTx(ctx, func(q *dbgen.Queries) error {
		var verifiedAt *time.Time
		if email != nil {
			if n, err := q.DeleteUnverifiedUserByEmail(ctx, email); err != nil {
				return err
			} else if n > 0 {
				s.logger.Info("pending registration replaced by a provider-verified account", "provider", provider)
			}
			now := time.Now()
			verifiedAt = &now
		}
		var err error
		u, err = q.CreateSocialUser(ctx, dbgen.CreateSocialUserParams{
			Email: email, EmailVerifiedAt: verifiedAt, Name: name, Locale: s.settings.DefaultLocale(ctx),
		})
		if err != nil {
			return err
		}
		_, err = q.CreateIdentity(ctx, dbgen.CreateIdentityParams{
			UserID: u.ID, Provider: provider, Subject: c.Subject, Email: strPtr(c.Email), EmailVerified: c.EmailVerified, Name: c.Name,
		})
		return err
	})
	if err != nil {
		s.logger.Error("create social account", "provider", provider, "error", err)
		return u, SocialFailed
	}
	s.audit.Record(ctx, meta, audit.Event{Action: audit.UserRegistered, Success: true, Subject: &u.ID,
		Details: map[string]any{"provider": provider, "email": email != nil}})
	return u, ""
}

// SocialCreate answers "create a new account" at the choice step.
func (s *Service) SocialCreate(ctx context.Context, l Login, f dbgen.LoginFlow) (*LoginResult, error) {
	if f.Step != flow.StepSocial || f.LinkProvider == nil || f.LinkSubject == nil {
		return nil, apperr.New(http.StatusConflict, apperr.CodeFlowStep)
	}
	provider := *f.LinkProvider
	c := social.Claims{Subject: *f.LinkSubject, Email: deref(f.LinkEmail), EmailVerified: f.LinkEmailVerified, Name: f.LinkName}
	// The identity may have been linked elsewhere meanwhile.
	if _, err := s.st.Q.GetIdentity(ctx, dbgen.GetIdentityParams{Provider: provider, Subject: c.Subject}); err == nil {
		return nil, apperr.New(http.StatusConflict, IdentityInUse)
	}
	u, code := s.createSocialUser(ctx, l.Meta, provider, c, nil)
	if code != "" {
		return nil, apperr.New(http.StatusForbidden, code)
	}
	f.LinkProvider, f.LinkSubject = nil, nil // already linked
	res, code := s.socialFinish(ctx, l, f, u, provider)
	if code != "" {
		return nil, apperr.New(http.StatusConflict, code)
	}
	return res, nil
}

// SocialExisting answers "I already have an account": sign in to it, and the
// identity is linked once that succeeds.
func (s *Service) SocialExisting(ctx context.Context, f dbgen.LoginFlow) (dbgen.LoginFlow, error) {
	if f.Step != flow.StepSocial || f.LinkProvider == nil {
		return f, apperr.New(http.StatusConflict, apperr.CodeFlowStep)
	}
	if err := s.flows.ToIdentify(ctx, f.ID); err != nil {
		return f, err
	}
	f.Step, f.Email, f.UserID, f.FailedAttempts = flow.StepIdentify, nil, nil, 0
	return f, nil
}

// linkPending links the flow's provider identity to the account that just
// signed in (it proved the account is theirs).
func (s *Service) linkPending(ctx context.Context, meta httpx.Meta, f dbgen.LoginFlow, u dbgen.User) {
	c := social.Claims{Subject: *f.LinkSubject, Email: deref(f.LinkEmail), EmailVerified: f.LinkEmailVerified, Name: f.LinkName}
	if code := s.linkIdentity(ctx, meta, u, *f.LinkProvider, c); code != "" {
		s.logger.Info("pending identity not linked", "provider", *f.LinkProvider, "reason", code)
	}
}

// linkIdentity attaches an identity to an account. Returns an error code, or "".
func (s *Service) linkIdentity(ctx context.Context, meta httpx.Meta, u dbgen.User, provider string, c social.Claims) string {
	if existing, err := s.st.Q.GetIdentity(ctx, dbgen.GetIdentityParams{Provider: provider, Subject: c.Subject}); err == nil {
		if existing.UserID == u.ID {
			return "" // already linked here
		}
		s.audit.Record(ctx, meta, audit.Event{Action: audit.SocialLinked, Actor: &u.ID, Subject: &u.ID,
			Details: map[string]any{"provider": provider, "reason": "identity_in_use"}})
		return IdentityInUse
	}
	_, err := s.st.Q.CreateIdentity(ctx, dbgen.CreateIdentityParams{
		UserID: u.ID, Provider: provider, Subject: c.Subject, Email: strPtr(c.Email), EmailVerified: c.EmailVerified, Name: c.Name,
	})
	if err != nil {
		// UNIQUE (user_id, provider): this account already has one.
		return ProviderConnected
	}
	s.audit.Record(ctx, meta, audit.Event{Action: audit.SocialLinked, Success: true, Actor: &u.ID, Subject: &u.ID,
		Details: map[string]any{"provider": provider}})
	s.mfa.Alert(ctx, meta, u, "identity_linked", providerLabel(provider))
	return ""
}

func providerLabel(p string) string {
	switch p {
	case social.Google:
		return "Google"
	case social.Microsoft:
		return "Microsoft"
	case social.LINE:
		return "LINE"
	}
	return p
}

// Identities lists the providers linked to the account.
func (s *Service) Identities(ctx context.Context, userID uuid.UUID) ([]dbgen.UserIdentity, error) {
	return s.st.Q.ListIdentities(ctx, userID)
}

// DisconnectIdentity unlinks a provider, unless it is the account's only way
// to sign in.
func (s *Service) DisconnectIdentity(ctx context.Context, meta httpx.Meta, a *session.Active, id uuid.UUID) error {
	ids, err := s.st.Q.ListIdentities(ctx, a.User.ID)
	if err != nil {
		return err
	}
	var target *dbgen.UserIdentity
	for i := range ids {
		if ids[i].ID == id {
			target = &ids[i]
		}
	}
	if target == nil {
		return apperr.New(http.StatusNotFound, "not_found")
	}
	if len(ids) == 1 && !s.hasOtherSignIn(ctx, a.User) {
		return ErrLastSignInMethod
	}
	if _, err := s.st.Q.DeleteIdentity(ctx, dbgen.DeleteIdentityParams{ID: id, UserID: a.User.ID}); err != nil {
		return err
	}
	s.audit.Record(ctx, meta, audit.Event{Action: audit.SocialUnlinked, Success: true, Actor: &a.User.ID, Subject: &a.User.ID,
		Details: map[string]any{"provider": target.Provider}})
	s.mfa.Alert(ctx, meta, a.User, "identity_unlinked", providerLabel(target.Provider))
	return nil
}

// hasOtherSignIn: a password, a passkey, or a verified email (code sign-in).
func (s *Service) hasOtherSignIn(ctx context.Context, u dbgen.User) bool {
	if s.hasPassword(ctx, u.ID) || (u.Email != nil && u.EmailVerifiedAt != nil) {
		return true
	}
	o, err := s.mfa.Overview(ctx, u)
	return err == nil && len(o.Passkeys) > 0
}

// --- LINE LIFF token exchange (used by the OIDC provider) ---

// LIFFSubject is a verified LINE identity offered for token exchange.
type LIFFSubject struct {
	Claims social.Claims
	UserID *uuid.UUID // nil: no account yet
}

// VerifyLIFF checks a LINE ID token (from liff.getIDToken()) against our
// LINE channel and finds the linked account, if any.
func (s *Service) VerifyLIFF(ctx context.Context, raw string) (LIFFSubject, error) {
	p, err := s.social.Get(social.LINE)
	if err != nil {
		return LIFFSubject{}, ErrProviderUnavailable
	}
	c, err := p.VerifyIDToken(ctx, raw)
	if err != nil {
		return LIFFSubject{}, err
	}
	out := LIFFSubject{Claims: c}
	if ident, err := s.st.Q.GetIdentity(ctx, dbgen.GetIdentityParams{Provider: social.LINE, Subject: c.Subject}); err == nil {
		out.UserID = &ident.UserID
	}
	return out, nil
}

// LIFFAllowed reports why a LIFF exchange must go through the browser
// instead ("" if it may proceed): a suspended account, or one with a second
// factor (an exchange is a single factor).
func (s *Service) LIFFAllowed(ctx context.Context, userID uuid.UUID) string {
	u, err := s.st.Q.GetUserByID(ctx, userID)
	if err != nil || u.Status != "active" {
		return socialAccountDisabled
	}
	if o, err := s.mfa.Overview(ctx, u); err != nil || o.MFAEnabled() {
		return "mfa_required"
	}
	return ""
}

// LIFFProvision creates the account for a new LINE identity (as the browser
// flow's "create a new account" would) and opens a session for the exchange,
// so its tokens end with "sign out everywhere" like any other.
func (s *Service) LIFFProvision(ctx context.Context, meta httpx.Meta, subj LIFFSubject, clientID string) (uuid.UUID, uuid.UUID, error) {
	userID := subj.UserID
	if userID == nil {
		u, code := s.createSocialUser(ctx, meta, social.LINE, subj.Claims, nil)
		if code != "" {
			return uuid.Nil, uuid.Nil, errors.New(code)
		}
		userID = &u.ID
	}
	meta.UserAgent = "LINE LIFF (" + clientID + ")"
	_, sess, err := s.sessions.Create(ctx, nil, *userID, session.KindUser, []string{AMRFederated}, meta)
	if err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	s.audit.Record(ctx, meta, audit.Event{Action: audit.SocialLogin, Success: true, Actor: userID, Subject: userID,
		Details: map[string]any{"provider": social.LINE, "liff_client": clientID, "session_id": sess.ID.String()}})
	return *userID, sess.ID, nil
}

// VerifyLINE, LINEAllowed and LINEProvision implement oidcop.LINEExchanger.
func (s *Service) VerifyLINE(ctx context.Context, raw string) (string, *uuid.UUID, error) {
	subj, err := s.VerifyLIFF(ctx, raw)
	if err != nil {
		return "", nil, err
	}
	return subj.Claims.Subject, subj.UserID, nil
}

func (s *Service) LINEAllowed(ctx context.Context, userID uuid.UUID) string {
	return s.LIFFAllowed(ctx, userID)
}

func (s *Service) LINEProvision(ctx context.Context, meta httpx.Meta, raw, clientID string) (uuid.UUID, uuid.UUID, error) {
	subj, err := s.VerifyLIFF(ctx, raw)
	if err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	return s.LIFFProvision(ctx, meta, subj, clientID)
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
