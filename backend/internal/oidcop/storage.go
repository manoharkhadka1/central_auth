package oidcop

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"golang.org/x/text/language"

	"centralauth/internal/audit"
	"centralauth/internal/crypto/token"
	"centralauth/internal/httpx"
	"centralauth/internal/session"
	"centralauth/internal/store"
	"centralauth/internal/store/dbgen"
)

const (
	authRequestTTL     = 30 * time.Minute
	refreshTokenPrefix = "car_"
	rtIDPrefix         = "rt:" // marks a refresh-token id handed between GetRefreshTokenInfo and RevokeToken
)

// Storage implements op.Storage on PostgreSQL.
type Storage struct {
	st       *store.Store
	keys     *KeyManager
	sessions *session.Manager
	audit    *audit.Writer
	public   *url.URL
	logger   *slog.Logger
	// logoutPage builds the portal URL that asks the user to confirm a logout.
	logoutPage  func(requestID string) string
	devMode     bool
	line        LINEExchanger
	lineEnabled bool
}

var (
	_ op.Storage                            = (*Storage)(nil)
	_ op.CanSetUserinfoFromRequest          = (*Storage)(nil)
	_ op.TokenExchangeStorage               = (*Storage)(nil)
	_ op.TokenExchangeTokensVerifierStorage = (*Storage)(nil)
	_ op.CanTerminateSessionFromRequest     = (*Storage)(nil)
)

type notFound struct{ error }

func (notFound) IsNotFound() {}

func (s *Storage) loginURL(id string) string {
	u := *s.public
	u.Path = "/oauth2/login"
	u.RawQuery = url.Values{"id": {id}}.Encode()
	return u.String()
}

// --- clients ---

func (s *Storage) getClient(ctx context.Context, id string) (*Client, error) {
	row, err := s.st.Q.GetClient(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, notFound{oidc.ErrInvalidClient().WithDescription("unknown client")}
	}
	if err != nil {
		return nil, err
	}
	if row.Status != "active" {
		return nil, oidc.ErrInvalidClient().WithDescription("client is disabled")
	}
	return &Client{row: row, loginURL: s.loginURL, devMode: s.devMode}, nil
}

func (s *Storage) GetClientByClientID(ctx context.Context, clientID string) (op.Client, error) {
	return s.getClient(ctx, clientID)
}

// AuthorizeClientIDSecret compares against every active secret in constant
// time (several can be active during rotation).
func (s *Storage) AuthorizeClientIDSecret(ctx context.Context, clientID, secret string) error {
	c, err := s.getClient(ctx, clientID)
	if err != nil {
		return oidc.ErrInvalidClient()
	}
	if c.IsPublic() || !token.HasPrefix(secret, secretPrefix) || len(secret) > 128 {
		return oidc.ErrInvalidClient()
	}
	rows, err := s.st.Q.ListActiveClientSecretHashes(ctx, clientID)
	if err != nil {
		return err
	}
	for _, r := range rows {
		if token.Equal(secret, r.SecretHash) {
			_ = s.st.Q.TouchClientSecret(context.WithoutCancel(ctx), r.ID)
			return nil
		}
	}
	return oidc.ErrInvalidClient()
}

// --- authorization requests ---

// CreateAuthRequest stores a validated request. Policy the library does not
// enforce is enforced here, after the redirect URI has been validated (so
// these errors are safely returned to the client): code flow only, query
// response mode, openid scope, scopes limited to the registration, and
// PKCE with S256 (never "plain").
func (s *Storage) CreateAuthRequest(ctx context.Context, req *oidc.AuthRequest, hintSubject string) (op.AuthRequest, error) {
	c, err := s.getClient(ctx, req.ClientID)
	if err != nil {
		return nil, err
	}
	if req.ResponseType != oidc.ResponseTypeCode {
		return nil, &oidc.Error{ErrorType: "unsupported_response_type", Description: "only response_type=code is supported"}
	}
	if req.ResponseMode != "" && req.ResponseMode != oidc.ResponseModeQuery {
		return nil, oidc.ErrInvalidRequest().WithDescription("only response_mode=query is supported")
	}
	if !slices.Contains(req.Scopes, oidc.ScopeOpenID) {
		return nil, oidc.ErrInvalidScope().WithDescription("the openid scope is required")
	}
	scopes := make([]string, 0, len(req.Scopes))
	for _, sc := range req.Scopes {
		if c.IsScopeAllowed(sc) && !slices.Contains(scopes, sc) {
			scopes = append(scopes, sc)
		}
	}
	if req.CodeChallenge != "" && req.CodeChallengeMethod != oidc.CodeChallengeMethodS256 {
		return nil, oidc.ErrInvalidRequest().WithDescription("code_challenge_method must be S256")
	}
	if req.CodeChallenge == "" && c.RequiresPKCE() {
		return nil, oidc.ErrInvalidRequest().WithDescription("PKCE is required: send code_challenge with code_challenge_method=S256")
	}
	var maxAge *int32
	if req.MaxAge != nil {
		v := int32(min(*req.MaxAge, 1<<30))
		maxAge = &v
	}
	locales := []string{}
	for _, l := range req.UILocales {
		locales = append(locales, l.String())
	}
	row, err := s.st.Q.CreateAuthRequest(ctx, dbgen.CreateAuthRequestParams{
		ID:                  token.Random(32),
		ClientID:            c.GetID(),
		RedirectUri:         req.RedirectURI,
		Scopes:              scopes,
		State:               truncate(req.State, 2048),
		Nonce:               truncate(req.Nonce, 512),
		ResponseType:        string(req.ResponseType),
		ResponseMode:        string(req.ResponseMode),
		CodeChallenge:       req.CodeChallenge,
		CodeChallengeMethod: string(req.CodeChallengeMethod),
		Prompt:              nonNil(req.Prompt),
		MaxAge:              maxAge,
		UiLocales:           locales,
		LoginHint:           truncate(req.LoginHint, 254),
		HintSubject:         hintSubject,
		AcrValues:           nonNil(req.ACRValues),
		ExpiresAt:           time.Now().Add(authRequestTTL),
	})
	if err != nil {
		return nil, err
	}
	return &AuthRequest{row: row}, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (s *Storage) AuthRequestByID(ctx context.Context, id string) (op.AuthRequest, error) {
	row, err := s.st.Q.GetAuthRequest(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, notFound{oidc.ErrInvalidRequest().WithDescription("unknown or expired authorization request")}
	}
	if err != nil {
		return nil, err
	}
	return &AuthRequest{row: row}, nil
}

// SaveAuthCode stores only the code's digest and cuts the request's lifetime
// to 60 seconds (codes are short-lived, RFC 6749 §4.1.2).
func (s *Storage) SaveAuthCode(ctx context.Context, id, code string) error {
	return s.st.Q.SaveAuthCode(ctx, dbgen.SaveAuthCodeParams{ID: id, CodeHash: token.Hash(code)})
}

// AuthRequestByCode finds the request for a code. A code presented a second
// time is an attack signature (RFC 6749 §4.1.2): every token issued from the
// first redemption is revoked.
func (s *Storage) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	row, err := s.st.Q.GetAuthRequestByCode(ctx, token.Hash(code))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, oidc.ErrInvalidGrant().WithDescription("invalid authorization code")
	}
	if err != nil {
		return nil, err
	}
	if row.ConsumedAt != nil {
		ar := &AuthRequest{row: row}
		if err := s.st.Q.RevokeTokenFamily(ctx, ar.familyID()); err != nil {
			s.logger.Error("revoke tokens after code reuse", "error", err)
		}
		s.logger.Warn("authorization code reused; tokens from its first redemption revoked", "client_id", row.ClientID)
		s.audit.Record(ctx, metaOf(ctx), audit.Event{Action: audit.OIDCCodeReused, Subject: row.UserID,
			Details: map[string]any{"client_id": row.ClientID}})
		return nil, oidc.ErrInvalidGrant().WithDescription("authorization code already used")
	}
	if !row.Done || row.ExpiresAt.Before(time.Now()) {
		return nil, oidc.ErrInvalidGrant().WithDescription("authorization code expired")
	}
	return &AuthRequest{row: row}, nil
}

// DeleteAuthRequest is called after a successful code exchange. The row is
// marked consumed rather than deleted so a replay can be detected; the purge
// job removes it later.
func (s *Storage) DeleteAuthRequest(ctx context.Context, id string) error {
	n, err := s.st.Q.ConsumeAuthRequest(ctx, id)
	if err != nil {
		return err
	}
	if n == 0 {
		return oidc.ErrInvalidGrant().WithDescription("authorization code already used")
	}
	return nil
}

// --- tokens ---

type tokenContext struct {
	clientID  string
	userID    uuid.UUID
	sessionID *uuid.UUID
	familyID  uuid.UUID
	scopes    []string
	audience  []string
	amr       []string
	authTime  time.Time
}

func (s *Storage) contextOf(req op.TokenRequest) (tokenContext, error) {
	switch r := req.(type) {
	case *AuthRequest:
		if r.row.UserID == nil {
			return tokenContext{}, oidc.ErrInvalidGrant()
		}
		return tokenContext{
			clientID: r.row.ClientID, userID: *r.row.UserID, sessionID: r.row.SessionID,
			familyID: r.familyID(), scopes: r.row.Scopes, audience: r.GetAudience(),
			amr: r.row.Amr, authTime: r.GetAuthTime(),
		}, nil
	case *RefreshTokenRequest:
		return tokenContext{
			clientID: r.row.ClientID, userID: r.row.UserID, sessionID: r.row.SessionID,
			familyID: r.row.FamilyID, scopes: r.scopes, audience: r.row.Audience,
			amr: r.row.Amr, authTime: r.row.AuthTime,
		}, nil
	case op.TokenExchangeRequest:
		return exchangeContext(r)
	}
	return tokenContext{}, fmt.Errorf("unsupported token request %T", req)
}

func (s *Storage) recordAccessToken(ctx context.Context, q *dbgen.Queries, c *Client, tc tokenContext) (string, time.Time, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return "", time.Time{}, err
	}
	exp := time.Now().Add(c.AccessTokenLifetime())
	family := tc.familyID
	err = q.CreateAccessTokenRecord(ctx, dbgen.CreateAccessTokenRecordParams{
		ID: id, ClientID: tc.clientID, UserID: tc.userID, SessionID: tc.sessionID, FamilyID: &family,
		Scopes: tc.scopes, Audience: tc.audience, ExpiresAt: exp,
	})
	if err != nil {
		return "", time.Time{}, err
	}
	if tc.sessionID != nil {
		if err := q.AddSessionClient(ctx, dbgen.AddSessionClientParams{SessionID: *tc.sessionID, ClientID: tc.clientID}); err != nil {
			return "", time.Time{}, err
		}
	}
	return id.String(), exp, nil
}

func (s *Storage) CreateAccessToken(ctx context.Context, req op.TokenRequest) (string, time.Time, error) {
	tc, err := s.contextOf(req)
	if err != nil {
		return "", time.Time{}, err
	}
	c, err := s.getClient(ctx, tc.clientID)
	if err != nil {
		return "", time.Time{}, err
	}
	return s.recordAccessToken(ctx, s.st.Q, c, tc)
}

// CreateAccessAndRefreshTokens issues an access token and a fresh refresh
// token. When refreshing, the presented token is rotated out atomically; if
// it was already rotated (replay, or a stolen copy racing the real client)
// the whole family is revoked.
func (s *Storage) CreateAccessAndRefreshTokens(ctx context.Context, req op.TokenRequest, current string) (string, string, time.Time, error) {
	tc, err := s.contextOf(req)
	if err != nil {
		return "", "", time.Time{}, err
	}
	c, err := s.getClient(ctx, tc.clientID)
	if err != nil {
		return "", "", time.Time{}, err
	}
	var atID, rt string
	var exp time.Time
	reused := false
	err = s.st.InTx(ctx, func(q *dbgen.Queries) error {
		if r, ok := req.(*RefreshTokenRequest); ok && current != "" {
			n, err := q.RotateRefreshToken(ctx, r.row.ID)
			if err != nil {
				return err
			}
			if n == 0 {
				reused = true
				return op.ErrInvalidRefreshToken
			}
		}
		rt = token.New(refreshTokenPrefix)
		if _, err := q.CreateRefreshToken(ctx, dbgen.CreateRefreshTokenParams{
			TokenHash: token.Hash(rt), FamilyID: tc.familyID, ClientID: tc.clientID, UserID: tc.userID,
			SessionID: tc.sessionID, Scopes: tc.scopes, Audience: tc.audience, Amr: nonNil(tc.amr),
			AuthTime: tc.authTime, ExpiresAt: time.Now().Add(c.RefreshTokenLifetime()),
		}); err != nil {
			return err
		}
		atID, exp, err = s.recordAccessToken(ctx, q, c, tc)
		return err
	})
	if reused {
		s.revokeFamilyOnReuse(ctx, tc)
	}
	return atID, rt, exp, err
}

func (s *Storage) revokeFamilyOnReuse(ctx context.Context, tc tokenContext) {
	if err := s.st.Q.RevokeTokenFamily(context.WithoutCancel(ctx), tc.familyID); err != nil {
		s.logger.Error("revoke token family after refresh-token reuse", "error", err)
	}
	s.logger.Warn("refresh token reuse detected; token family revoked", "client_id", tc.clientID, "user_id", tc.userID)
	uid := tc.userID
	s.audit.Record(ctx, metaOf(ctx), audit.Event{Action: audit.OIDCRefreshReused, Subject: &uid,
		Details: map[string]any{"client_id": tc.clientID, "family_id": tc.familyID.String()}})
}

func (s *Storage) TokenRequestByRefreshToken(ctx context.Context, rt string) (op.RefreshTokenRequest, error) {
	if !token.HasPrefix(rt, refreshTokenPrefix) || len(rt) > 128 {
		return nil, op.ErrInvalidRefreshToken
	}
	row, err := s.st.Q.GetRefreshTokenByHash(ctx, token.Hash(rt))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, op.ErrInvalidRefreshToken
	}
	if err != nil {
		return nil, err
	}
	if row.RotatedAt != nil && row.RevokedAt == nil {
		s.revokeFamilyOnReuse(ctx, tokenContext{clientID: row.ClientID, userID: row.UserID, familyID: row.FamilyID})
		return nil, op.ErrInvalidRefreshToken
	}
	if row.RevokedAt != nil || row.RotatedAt != nil || row.ExpiresAt.Before(time.Now()) {
		return nil, op.ErrInvalidRefreshToken
	}
	u, err := s.st.Q.GetUserByID(ctx, row.UserID)
	if err != nil || u.Status != "active" {
		return nil, op.ErrInvalidRefreshToken
	}
	return &RefreshTokenRequest{row: row, scopes: row.Scopes}, nil
}

func (s *Storage) GetRefreshTokenInfo(ctx context.Context, clientID, rt string) (string, string, error) {
	if !token.HasPrefix(rt, refreshTokenPrefix) || len(rt) > 128 {
		return "", "", op.ErrInvalidRefreshToken
	}
	row, err := s.st.Q.GetRefreshTokenByHash(ctx, token.Hash(rt))
	if err != nil || row.ClientID != clientID {
		return "", "", op.ErrInvalidRefreshToken
	}
	return row.UserID.String(), rtIDPrefix + row.FamilyID.String(), nil
}

// RevokeToken (RFC 7009). Revoking a refresh token revokes its whole family,
// access tokens included. Unknown tokens, or tokens of another client, are
// silently ignored: the response must not confirm they exist.
func (s *Storage) RevokeToken(ctx context.Context, tokenOrID, _ string, clientID string) *oidc.Error {
	if fam, ok := strings.CutPrefix(tokenOrID, rtIDPrefix); ok {
		id, err := uuid.Parse(fam)
		if err == nil {
			if err := s.st.Q.RevokeTokenFamily(ctx, id); err != nil {
				return oidc.ErrServerError()
			}
		}
		return nil
	}
	if id, err := uuid.Parse(tokenOrID); err == nil {
		if _, err := s.st.Q.RevokeAccessToken(ctx, dbgen.RevokeAccessTokenParams{ID: id, ClientID: clientID}); err != nil {
			return oidc.ErrServerError()
		}
	}
	return nil
}

func (s *Storage) TerminateSession(context.Context, string, string) error { return nil }

// --- keys ---

func (s *Storage) SigningKey(ctx context.Context) (op.SigningKey, error) {
	return s.keys.SigningKey(ctx)
}
func (s *Storage) KeySet(ctx context.Context) ([]op.Key, error) { return s.keys.KeySet(ctx) }
func (s *Storage) SignatureAlgorithms(ctx context.Context) ([]jose.SignatureAlgorithm, error) {
	return s.keys.Algorithms(ctx)
}

// --- claims ---

func (s *Storage) userinfo(ctx context.Context, info *oidc.UserInfo, userID string, scopes []string) error {
	id, err := uuid.Parse(userID)
	if err != nil {
		return oidc.ErrInvalidRequest()
	}
	u, err := s.st.Q.GetUserByID(ctx, id)
	if err != nil {
		return err
	}
	if u.Status != "active" {
		return oidc.ErrAccessDenied().WithDescription("account disabled")
	}
	info.Subject = u.ID.String()
	for _, sc := range scopes {
		switch sc {
		case oidc.ScopeProfile:
			info.Name = u.Name
			info.Locale = oidc.NewLocale(languageTag(u.Locale))
			info.UpdatedAt = oidc.FromTime(u.UpdatedAt)
			// Applications message users through LINE with this id (kept from
			// the legacy service's tokens).
			if sub, err := s.st.Q.GetLineSubject(ctx, u.ID); err == nil {
				info.AppendClaims("line_user_id", sub)
			}
		case oidc.ScopeEmail:
			// Accounts without an email address get no email claims at all.
			if u.Email != nil {
				info.Email = *u.Email
				info.EmailVerified = oidc.Bool(u.EmailVerifiedAt != nil)
			}
		}
	}
	return nil
}

func (s *Storage) SetUserinfoFromScopes(ctx context.Context, info *oidc.UserInfo, userID, _ string, scopes []string) error {
	return s.userinfo(ctx, info, userID, scopes)
}

// SetUserinfoFromRequest adds "sid" to ID tokens: the session id that a
// back-channel logout token will later name.
func (s *Storage) SetUserinfoFromRequest(_ context.Context, info *oidc.UserInfo, req op.IDTokenRequest, _ []string) error {
	type sessioned interface{ sessionID() *uuid.UUID }
	if r, ok := req.(sessioned); ok {
		if sid := r.sessionID(); sid != nil {
			info.AppendClaims("sid", sid.String())
		}
	}
	return nil
}

func (s *Storage) activeAccessToken(ctx context.Context, tokenID, subject string) (dbgen.OidcAccessToken, error) {
	id, err := uuid.Parse(tokenID)
	if err != nil {
		return dbgen.OidcAccessToken{}, oidc.ErrInvalidRequest()
	}
	t, err := s.st.Q.GetActiveAccessToken(ctx, id)
	if err != nil {
		return t, oidc.ErrAccessDenied().WithDescription("token is not active")
	}
	if t.UserID.String() != subject {
		return t, oidc.ErrAccessDenied()
	}
	return t, nil
}

func (s *Storage) SetUserinfoFromToken(ctx context.Context, info *oidc.UserInfo, tokenID, subject, _ string) error {
	t, err := s.activeAccessToken(ctx, tokenID, subject)
	if err != nil {
		return err
	}
	return s.userinfo(ctx, info, subject, t.Scopes)
}

// SetIntrospectionFromToken: a token is reported active only to the client
// it was issued to (RFC 7662 §2.2 lets the AS restrict who may introspect).
func (s *Storage) SetIntrospectionFromToken(ctx context.Context, resp *oidc.IntrospectionResponse, tokenID, subject, clientID string) error {
	t, err := s.activeAccessToken(ctx, tokenID, subject)
	if err != nil {
		return err
	}
	if t.ClientID != clientID && !slices.Contains(t.Audience, clientID) {
		return oidc.ErrAccessDenied()
	}
	resp.Scope = t.Scopes
	resp.ClientID = t.ClientID
	resp.TokenType = oidc.BearerToken
	resp.Expiration = oidc.FromTime(t.ExpiresAt)
	resp.IssuedAt = oidc.FromTime(t.CreatedAt)
	resp.Subject = subject
	resp.Audience = t.Audience
	resp.Issuer = s.public.String()
	resp.JWTID = t.ID.String()
	return nil
}

// Phase 5 adds per-application roles and permissions here.
func (s *Storage) GetPrivateClaimsFromScopes(context.Context, string, string, []string) (map[string]any, error) {
	return nil, nil
}

func (s *Storage) GetKeyByIDAndClientID(context.Context, string, string) (*jose.JSONWebKey, error) {
	return nil, errors.New("private_key_jwt is not supported")
}

func (s *Storage) ValidateJWTProfileScopes(context.Context, string, []string) ([]string, error) {
	return nil, errors.New("JWT profile grant is not supported")
}

func (s *Storage) Health(ctx context.Context) error { return s.st.Ping(ctx) }

// --- logout ---

// TerminateSessionFromRequest handles RP-initiated logout. The browser's
// session is ended immediately only when the request proves it comes from an
// application of this user (a valid id_token_hint for the current session).
// Otherwise the user is asked to confirm: a bare cross-site link must not be
// able to sign people out (the legacy service's end_session was CSRF-able).
func (s *Storage) TerminateSessionFromRequest(ctx context.Context, req *op.EndSessionRequest) (string, error) {
	w, r, ok := httpx.HTTPFrom(ctx)
	if !ok {
		return "", errors.New("end_session: request context missing")
	}
	active, err := s.sessions.Lookup(ctx, session.TokenFrom(r), session.KindUser)
	if err != nil {
		// Nothing to end; still honour the (validated) redirect.
		return req.RedirectURI, nil
	}
	if hintMatches(req, active) {
		if err := s.sessions.Revoke(ctx, active.Session.ID, "rp_logout"); err != nil {
			return "", err
		}
		session.ClearCookie(w)
		uid := active.User.ID
		s.audit.Record(ctx, httpx.MetaFrom(r), audit.Event{Action: audit.Logout, Success: true, Actor: &uid, Subject: &uid,
			Details: map[string]any{"via": "end_session", "client_id": req.ClientID}})
		return req.RedirectURI, nil
	}
	id := token.Random(24)
	var clientID *string
	if req.ClientID != "" {
		clientID = &req.ClientID
	}
	if err := s.st.Q.CreateLogoutRequest(ctx, dbgen.CreateLogoutRequestParams{
		ID: id, ClientID: clientID, RedirectUri: req.RedirectURI, ExpiresAt: time.Now().Add(10 * time.Minute),
	}); err != nil {
		return "", err
	}
	return s.logoutPage(id), nil
}

func hintMatches(req *op.EndSessionRequest, a *session.Active) bool {
	if req.IDTokenHintClaims == nil || req.UserID != a.User.ID.String() {
		return false
	}
	if sid, ok := req.IDTokenHintClaims.Claims["sid"].(string); ok && sid != "" {
		return sid == a.Session.ID.String()
	}
	return true
}

func metaOf(ctx context.Context) httpx.Meta {
	if _, r, ok := httpx.HTTPFrom(ctx); ok {
		return httpx.MetaFrom(r)
	}
	return httpx.Meta{}
}

func languageTag(locale string) language.Tag {
	if locale == "en" {
		return language.English
	}
	return language.Japanese
}
