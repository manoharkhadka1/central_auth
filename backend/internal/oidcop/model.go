package oidcop

import (
	"time"

	"github.com/google/uuid"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"centralauth/internal/store/dbgen"
)

// AuthRequest adapts a stored authorization request to op.AuthRequest.
type AuthRequest struct{ row dbgen.OidcAuthRequest }

var _ op.AuthRequest = (*AuthRequest)(nil)

func (a *AuthRequest) Row() dbgen.OidcAuthRequest { return a.row }
func (a *AuthRequest) GetID() string              { return a.row.ID }
func (a *AuthRequest) GetACR() string             { return "" }
func (a *AuthRequest) GetAMR() []string           { return a.row.Amr }
func (a *AuthRequest) GetAudience() []string      { return []string{a.row.ClientID} }
func (a *AuthRequest) GetClientID() string        { return a.row.ClientID }
func (a *AuthRequest) GetNonce() string           { return a.row.Nonce }
func (a *AuthRequest) GetRedirectURI() string     { return a.row.RedirectUri }
func (a *AuthRequest) GetScopes() []string        { return a.row.Scopes }
func (a *AuthRequest) GetState() string           { return a.row.State }
func (a *AuthRequest) Done() bool                 { return a.row.Done }

func (a *AuthRequest) GetResponseType() oidc.ResponseType {
	return oidc.ResponseType(a.row.ResponseType)
}
func (a *AuthRequest) GetResponseMode() oidc.ResponseMode {
	return oidc.ResponseMode(a.row.ResponseMode)
}

func (a *AuthRequest) GetAuthTime() time.Time {
	if a.row.AuthTime == nil {
		return time.Time{}
	}
	return *a.row.AuthTime
}

func (a *AuthRequest) GetSubject() string {
	if a.row.UserID == nil {
		return ""
	}
	return a.row.UserID.String()
}

func (a *AuthRequest) GetCodeChallenge() *oidc.CodeChallenge {
	if a.row.CodeChallenge == "" {
		return nil
	}
	return &oidc.CodeChallenge{Challenge: a.row.CodeChallenge, Method: oidc.CodeChallengeMethod(a.row.CodeChallengeMethod)}
}

// sessionID is the browser session that completed the request (→ "sid").
func (a *AuthRequest) sessionID() *uuid.UUID { return a.row.SessionID }

// familyID deterministically names the token family born from this request,
// so a second redemption of the code can find and revoke it.
func (a *AuthRequest) familyID() uuid.UUID { return familyFor(a.row.ID) }

var familyNS = uuid.MustParse("4b0f6a2e-6f1c-4a8e-9a55-1c7b8c2d9e10")

func familyFor(authRequestID string) uuid.UUID { return uuid.NewSHA1(familyNS, []byte(authRequestID)) }

// RefreshTokenRequest adapts a stored refresh token to op.RefreshTokenRequest.
type RefreshTokenRequest struct {
	row    dbgen.OidcRefreshToken
	scopes []string
}

var _ op.RefreshTokenRequest = (*RefreshTokenRequest)(nil)

func (r *RefreshTokenRequest) GetAMR() []string            { return r.row.Amr }
func (r *RefreshTokenRequest) GetAudience() []string       { return r.row.Audience }
func (r *RefreshTokenRequest) GetAuthTime() time.Time      { return r.row.AuthTime }
func (r *RefreshTokenRequest) GetClientID() string         { return r.row.ClientID }
func (r *RefreshTokenRequest) GetScopes() []string         { return r.scopes }
func (r *RefreshTokenRequest) GetSubject() string          { return r.row.UserID.String() }
func (r *RefreshTokenRequest) SetCurrentScopes(s []string) { r.scopes = s }

func (r *RefreshTokenRequest) sessionID() *uuid.UUID { return r.row.SessionID }
