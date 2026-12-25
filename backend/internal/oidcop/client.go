package oidcop

import (
	"net/url"
	"slices"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"centralauth/internal/store/dbgen"
)

// Client adapts a registered application to op.Client.
type Client struct {
	row      dbgen.OauthClient
	loginURL func(authRequestID string) string
	devMode  bool
}

var _ op.Client = (*Client)(nil)

func (c *Client) Row() dbgen.OauthClient           { return c.row }
func (c *Client) GetID() string                    { return c.row.ID }
func (c *Client) RedirectURIs() []string           { return c.row.RedirectUris }
func (c *Client) PostLogoutRedirectURIs() []string { return c.row.PostLogoutRedirectUris }
func (c *Client) LoginURL(id string) string        { return c.loginURL(id) }

// DevMode lets the library accept http redirect URIs for public clients. It
// is on only outside production, and only matters for URIs that passed
// registration (which allows http solely for loopback addresses); the
// exact-match check against registered URIs always applies.
func (c *Client) DevMode() bool            { return c.devMode }
func (c *Client) ClockSkew() time.Duration { return 0 }

func (c *Client) ApplicationType() op.ApplicationType {
	switch c.row.AppType {
	case "spa":
		return op.ApplicationTypeUserAgent
	case "native":
		return op.ApplicationTypeNative
	default:
		return op.ApplicationTypeWeb
	}
}

func (c *Client) AuthMethod() oidc.AuthMethod {
	switch c.row.AuthMethod {
	case "client_secret_post":
		return oidc.AuthMethodPost
	case "none":
		return oidc.AuthMethodNone
	default:
		return oidc.AuthMethodBasic
	}
}

// Only the authorization code flow: no implicit, no hybrid (OAuth 2.1).
func (c *Client) ResponseTypes() []oidc.ResponseType {
	return []oidc.ResponseType{oidc.ResponseTypeCode}
}

func (c *Client) GrantTypes() []oidc.GrantType {
	out := make([]oidc.GrantType, 0, len(c.row.GrantTypes))
	for _, g := range c.row.GrantTypes {
		out = append(out, oidc.GrantType(g))
	}
	return out
}

// Access tokens are RFC 9068-style JWTs that resource servers verify offline
// against the JWKS; jti is recorded so userinfo/introspection honour revocation.
func (c *Client) AccessTokenType() op.AccessTokenType { return op.AccessTokenTypeJWT }

func (c *Client) IDTokenLifetime() time.Duration {
	return time.Duration(c.row.IDTokenTtlSeconds) * time.Second
}

func (c *Client) AccessTokenLifetime() time.Duration {
	return time.Duration(c.row.AccessTokenTtlSeconds) * time.Second
}

func (c *Client) RefreshTokenLifetime() time.Duration {
	return time.Duration(c.row.RefreshTokenTtlSeconds) * time.Second
}

func identity(scopes []string) []string { return scopes }

func (c *Client) RestrictAdditionalIdTokenScopes() func([]string) []string     { return identity }
func (c *Client) RestrictAdditionalAccessTokenScopes() func([]string) []string { return identity }

func (c *Client) IsScopeAllowed(scope string) bool {
	return slices.Contains(c.row.AllowedScopes, scope)
}

// Profile/email claims are included in the ID token as well as at userinfo:
// the applications this replaces read them from the ID token.
func (c *Client) IDTokenUserinfoClaimsAssertion() bool { return true }

// IsPublic reports whether the client cannot keep a secret (SPA/native).
func (c *Client) IsPublic() bool { return c.row.AuthMethod == "none" }

// RequiresPKCE: always for public clients; per registration otherwise.
func (c *Client) RequiresPKCE() bool { return c.IsPublic() || c.row.RequirePkce }

// --- URI validation for registrations ---

// ValidateRedirectURI enforces the registration rules for redirect and
// post-logout URIs: absolute, no fragment, https — except loopback http for
// native apps and local development, and private-use schemes for native apps.
func ValidateRedirectURI(raw, appType string, allowHTTPLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return errInvalidURI(raw, "not an absolute URI")
	}
	if u.Fragment != "" || u.RawFragment != "" {
		return errInvalidURI(raw, "must not contain a fragment")
	}
	if u.User != nil {
		return errInvalidURI(raw, "must not contain credentials")
	}
	switch u.Scheme {
	case "https":
		if u.Host == "" {
			return errInvalidURI(raw, "missing host")
		}
		return nil
	case "http":
		if isLoopback(u.Hostname()) && (appType == "native" || allowHTTPLoopback) {
			return nil
		}
		return errInvalidURI(raw, "http is only allowed for loopback addresses (native apps / development)")
	default:
		// Private-use URI schemes (com.example.app:/callback) for native apps,
		// RFC 8252 §7.1. Never for web or SPA clients.
		if appType == "native" && len(u.Scheme) > 3 && slices.Contains([]byte(u.Scheme), '.') {
			return nil
		}
		return errInvalidURI(raw, "unsupported scheme")
	}
}

// ValidateBackchannelURI: https only (http loopback in development).
func ValidateBackchannelURI(raw string, allowHTTPLoopback bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Fragment != "" {
		return errInvalidURI(raw, "not an absolute URL")
	}
	if u.Scheme == "https" || (u.Scheme == "http" && allowHTTPLoopback && isLoopback(u.Hostname())) {
		return nil
	}
	return errInvalidURI(raw, "must be https")
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

type URIError struct{ URI, Reason string }

func (e *URIError) Error() string { return "invalid URI " + e.URI + ": " + e.Reason }

func errInvalidURI(uri, reason string) error { return &URIError{URI: uri, Reason: reason} }
