package oidcop

import (
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"centralauth/internal/httpx"
)

// GrantTokenExchange (RFC 8693) lets a LINE LIFF application's backend trade
// the user's LINE ID token (liff.getIDToken()) for our tokens. Opt-in per
// application, confidential clients only.
const GrantTokenExchange = string(oidc.GrantTypeTokenExchange)

// Claims carried on the exchange request between our storage hooks.
const (
	xLineSubject = "ca_line_subject"
	xSessionID   = "ca_session_id"
)

// LINEExchanger verifies LINE ID tokens and provisions accounts and sessions
// (implemented by identity.Service).
type LINEExchanger interface {
	// VerifyLINE checks a LINE ID token for our channel; userID is nil when
	// the LINE account is not linked to anyone yet.
	VerifyLINE(ctx context.Context, raw string) (lineSubject string, userID *uuid.UUID, err error)
	// LINEAllowed returns why the exchange must happen in the browser instead
	// ("" if it may proceed).
	LINEAllowed(ctx context.Context, userID uuid.UUID) string
	// LINEProvision creates the account if needed and opens a session.
	LINEProvision(ctx context.Context, meta httpx.Meta, raw, clientID string) (userID, sessionID uuid.UUID, err error)
}

var errExchangeDenied = errors.New("token exchange denied")

// VerifyExchangeSubjectToken accepts only LINE ID tokens (our own tokens are
// verified by the library first and are never valid subjects here).
func (s *Storage) VerifyExchangeSubjectToken(ctx context.Context, raw string, tokenType oidc.TokenType) (string, string, map[string]any, error) {
	if s.line == nil || !s.lineEnabled || (tokenType != oidc.IDTokenType && tokenType != oidc.JWTTokenType) {
		return "", "", nil, errExchangeDenied
	}
	sub, userID, err := s.line.VerifyLINE(ctx, raw)
	if err != nil {
		return "", "", nil, err
	}
	subject := "line:" + sub // no account yet; replaced once provisioned
	if userID != nil {
		subject = userID.String()
	}
	return raw, subject, map[string]any{xLineSubject: sub}, nil
}

func (s *Storage) VerifyExchangeActorToken(context.Context, string, oidc.TokenType) (string, string, map[string]any, error) {
	return "", "", nil, errExchangeDenied // no delegation
}

func (s *Storage) ValidateTokenExchangeRequest(ctx context.Context, req op.TokenExchangeRequest) error {
	c, err := s.getClient(ctx, req.GetClientID())
	if err != nil {
		return oidc.ErrInvalidClient()
	}
	if !slices.Contains(c.row.GrantTypes, GrantTokenExchange) || c.row.AuthMethod == "none" {
		return oidc.ErrUnauthorizedClient().WithDescription("this application may not exchange tokens")
	}
	if _, ok := req.GetExchangeSubjectTokenClaims()[xLineSubject]; !ok || req.GetExchangeActor() != "" {
		return oidc.ErrInvalidRequest().WithDescription("subject_token must be a LINE ID token")
	}
	switch req.GetRequestedTokenType() {
	case "":
		if slices.Contains(c.row.GrantTypes, "refresh_token") {
			req.SetRequestedTokenType(oidc.RefreshTokenType)
		} else {
			req.SetRequestedTokenType(oidc.AccessTokenType)
		}
	case oidc.AccessTokenType:
	case oidc.RefreshTokenType:
		if !slices.Contains(c.row.GrantTypes, "refresh_token") {
			return oidc.ErrInvalidRequest().WithDescription("refresh tokens are not enabled for this application")
		}
	default:
		return oidc.ErrInvalidRequest().WithDescription("requested_token_type must be access_token or refresh_token")
	}
	for _, a := range req.GetAudience() {
		if a != c.GetID() {
			return oidc.ErrInvalidTarget()
		}
	}
	scopes := req.GetScopes()
	if len(scopes) == 0 {
		scopes = []string{oidc.ScopeOpenID, oidc.ScopeProfile}
	}
	for _, sc := range scopes {
		if !slices.Contains(c.row.AllowedScopes, sc) || sc == oidc.ScopeOfflineAccess {
			return oidc.ErrInvalidScope()
		}
	}
	req.SetCurrentScopes(scopes)

	// A LINE token is one factor: never enough for an application or an
	// account that requires a second one. Those users sign in in the browser.
	if c.row.RequireMfa {
		return oidc.ErrInvalidGrant().WithDescription("mfa_required: this application requires two-step verification; sign in through the browser")
	}
	if uid, err := uuid.Parse(req.GetSubject()); err == nil {
		switch reason := s.line.LINEAllowed(ctx, uid); reason {
		case "":
		case "mfa_required":
			return oidc.ErrInvalidGrant().WithDescription("mfa_required: the account uses two-step verification; sign in through the browser")
		default:
			return oidc.ErrInvalidGrant().WithDescription("%s", reason)
		}
	}
	return nil
}

// CreateTokenExchangeRequest runs after validation: create the account if
// this LINE user is new, and a session the tokens belong to.
func (s *Storage) CreateTokenExchangeRequest(ctx context.Context, req op.TokenExchangeRequest) error {
	userID, sessionID, err := s.line.LINEProvision(ctx, metaOf(ctx), req.GetExchangeSubjectTokenIDOrToken(), req.GetClientID())
	if err != nil {
		switch err.Error() {
		case "registration_disabled", "account_disabled":
			return oidc.ErrInvalidGrant().WithDescription("%s", err.Error())
		}
		s.logger.Error("token exchange provisioning", "error", err)
		return oidc.ErrServerError()
	}
	req.SetSubject(userID.String())
	// The claims map is shared with the request the library hands back to
	// contextOf when the tokens are created.
	req.GetExchangeSubjectTokenClaims()[xSessionID] = sessionID.String()
	return nil
}

func (s *Storage) GetPrivateClaimsFromTokenExchangeRequest(context.Context, op.TokenExchangeRequest) (map[string]any, error) {
	return nil, nil
}

func (s *Storage) SetUserinfoFromTokenExchangeRequest(ctx context.Context, info *oidc.UserInfo, req op.TokenExchangeRequest) error {
	return s.userinfo(ctx, info, req.GetSubject(), req.GetScopes())
}

func exchangeContext(r op.TokenExchangeRequest) (tokenContext, error) {
	uid, err := uuid.Parse(r.GetSubject())
	if err != nil {
		return tokenContext{}, oidc.ErrInvalidGrant()
	}
	sidStr, _ := r.GetExchangeSubjectTokenClaims()[xSessionID].(string)
	sid, err := uuid.Parse(sidStr)
	if err != nil {
		return tokenContext{}, oidc.ErrServerError()
	}
	family, _ := uuid.NewV7()
	return tokenContext{
		clientID: r.GetClientID(), userID: uid, sessionID: &sid, familyID: family,
		scopes: r.GetScopes(), audience: []string{r.GetClientID()}, amr: []string{"fed"}, authTime: r.GetAuthTime(),
	}, nil
}
