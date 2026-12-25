package oidcop

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"

	"github.com/rs/cors"
	"github.com/zitadel/oidc/v3/pkg/op"
	"golang.org/x/text/language"

	"centralauth/internal/audit"
	"centralauth/internal/httpx"
	"centralauth/internal/session"
	"centralauth/internal/store"
)

// Endpoint paths. Everything protocol-related lives under /oauth2.
const (
	PathAuthorize  = "/oauth2/authorize"
	PathCallback   = "/oauth2/authorize/callback"
	PathLogin      = "/oauth2/login"
	PathToken      = "/oauth2/token"
	PathUserinfo   = "/oauth2/userinfo"
	PathIntrospect = "/oauth2/introspect"
	PathRevoke     = "/oauth2/revoke"
	PathEndSession = "/oauth2/end_session"
	PathJWKS       = "/oauth2/jwks"
	PathDiscovery  = "/.well-known/openid-configuration"
	PathASMetadata = "/.well-known/oauth-authorization-server"
)

var supportedClaims = []string{
	"iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "amr", "azp", "at_hash", "c_hash", "sid",
	"name", "locale", "updated_at", "email", "email_verified", "line_user_id",
}

// Config for the provider.
type Config struct {
	Issuer *url.URL
	// CryptoKeySeed derives the key that seals authorization codes (the KEK).
	CryptoKeySeed []byte
	// Insecure allows an http issuer (tests only).
	Insecure bool
	// DevMode (non-production) accepts registered loopback http redirect URIs
	// for public clients.
	DevMode bool
}

// Provider is the OpenID Provider plus Central Auth's login integration.
type Provider struct {
	op       *op.Provider
	storage  *Storage
	sessions *session.Manager
	st       *store.Store
	audit    *audit.Writer
	issuer   *url.URL
	logger   *slog.Logger
	stepUp   StepUpper
	// lineExchange: the LIFF token exchange is advertised and accepted.
	lineExchange bool
}

// StepUpper starts a second-factor step for an existing session, for
// applications that require MFA (implemented by identity.Service). It
// returns false if the user has no second factor to step up with.
type StepUpper interface {
	BeginStepUp(ctx context.Context, w http.ResponseWriter, meta httpx.Meta, a *session.Active, returnTo string) (bool, error)
}

type Deps struct {
	Store    *store.Store
	Keys     *KeyManager
	Sessions *session.Manager
	Audit    *audit.Writer
	Logger   *slog.Logger
	StepUp   StepUpper
	// LINE enables the LIFF token exchange when LINEEnabled.
	LINE        LINEExchanger
	LINEEnabled bool
}

func New(cfg Config, d Deps) (*Provider, error) {
	issuer := strings.TrimRight(cfg.Issuer.String(), "/")
	portal := func(path string, q url.Values) string {
		u := *cfg.Issuer
		u.Path = path
		u.RawQuery = q.Encode()
		return u.String()
	}
	storage := &Storage{
		st: d.Store, keys: d.Keys, sessions: d.Sessions, audit: d.Audit, public: cfg.Issuer, logger: d.Logger,
		logoutPage:  func(id string) string { return portal("/logout", url.Values{"request": {id}}) },
		devMode:     cfg.DevMode,
		line:        d.LINE,
		lineEnabled: d.LINEEnabled,
	}

	key, err := hkdf.Key(sha256.New, cfg.CryptoKeySeed, nil, "centralauth oidc code sealing", 32)
	if err != nil {
		return nil, err
	}
	var cryptoKey [32]byte
	copy(cryptoKey[:], key)

	opCfg := &op.Config{
		CryptoKey:                         cryptoKey,
		DefaultLogoutRedirectURI:          portal("/logged-out", nil),
		CodeMethodS256:                    true,
		AuthMethodPost:                    true,
		GrantTypeRefreshToken:             true,
		SupportedUILocales:                []language.Tag{language.Japanese, language.English},
		SupportedScopes:                   supportedScopes,
		SupportedClaims:                   supportedClaims,
		BackChannelLogoutSupported:        true,
		BackChannelLogoutSessionSupported: true,
		// RFC 9207: iss in every authorization response (mix-up defence).
		AuthorizationResponseIssParameterSupported: true,
	}
	opts := []op.Option{
		op.WithCustomEndpoints(
			op.NewEndpoint(PathAuthorize), op.NewEndpoint(PathToken), op.NewEndpoint(PathUserinfo),
			op.NewEndpoint(PathRevoke), op.NewEndpoint(PathEndSession), op.NewEndpoint(PathJWKS),
		),
		op.WithCustomIntrospectionEndpoint(op.NewEndpoint(PathIntrospect)),
		// The library's default CORS policy allows credentials from any origin.
		// These endpoints authenticate with client credentials or bearer
		// tokens, never cookies, so cross-origin calls are allowed WITHOUT
		// credentials (SPAs need the token endpoint; no origin can ride a
		// user's cookies through it).
		op.WithCORSOptions(&cors.Options{
			AllowOriginFunc:  func(string) bool { return true },
			AllowCredentials: false,
			AllowedMethods:   []string{http.MethodGet, http.MethodPost, http.MethodHead},
			AllowedHeaders:   []string{"Authorization", "Content-Type", "Accept", "DPoP"},
			ExposedHeaders:   []string{"WWW-Authenticate"},
			MaxAge:           600,
		}),
	}
	if cfg.Insecure {
		opts = append(opts, op.WithAllowInsecure())
	}
	p, err := op.NewProvider(opCfg, storage, op.StaticIssuer(issuer), opts...)
	if err != nil {
		return nil, err
	}
	return &Provider{op: p, storage: storage, sessions: d.Sessions, st: d.Store, audit: d.Audit, issuer: cfg.Issuer, logger: d.Logger, stepUp: d.StepUp, lineExchange: d.LINEEnabled && d.LINE != nil}, nil
}

// Storage exposes the storage adapter (used by the worker for logout tokens).
func (p *Provider) Storage() *Storage { return p.storage }

// Handler serves /oauth2/* and /.well-known/*.
func (p *Provider) Handler() http.Handler {
	inner := p.op.HttpHandler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(httpx.WithHTTP(r.Context(), w, r))
		switch r.URL.Path {
		case PathDiscovery, PathASMetadata:
			p.discovery(inner, w, r)
		case PathLogin:
			p.handleLogin(w, r)
		case PathCallback:
			if !p.callbackBound(r) {
				p.portalError(w, r, "authorize_session_mismatch")
				return
			}
			inner.ServeHTTP(w, r)
		default:
			inner.ServeHTTP(w, r)
		}
	})
}

// discovery serves the library's metadata corrected to what this provider
// actually permits: the library advertises implicit/hybrid response types,
// form_post/fragment modes and phone/address scopes, none of which we allow.
func (p *Provider) discovery(inner http.Handler, w http.ResponseWriter, r *http.Request) {
	rec := httptest.NewRecorder()
	r2 := r.Clone(r.Context())
	r2.URL.Path = PathDiscovery
	inner.ServeHTTP(rec, r2)
	var doc map[string]any
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &doc) != nil {
		http.Error(w, "discovery unavailable", http.StatusServiceUnavailable)
		return
	}
	doc["response_types_supported"] = []string{"code"}
	doc["response_modes_supported"] = []string{"query"}
	grants := []string{"authorization_code", "refresh_token"}
	if p.lineExchange {
		grants = append(grants, GrantTokenExchange)
	}
	doc["grant_types_supported"] = grants
	doc["scopes_supported"] = supportedScopes
	doc["claims_supported"] = supportedClaims
	doc["code_challenge_methods_supported"] = []string{"S256"}
	doc["token_endpoint_auth_methods_supported"] = []string{"client_secret_basic", "client_secret_post", "none"}
	doc["subject_types_supported"] = []string{"public"}
	doc["prompt_values_supported"] = []string{"none", "login", "consent", "select_account"}
	doc["frontchannel_logout_supported"] = false
	doc["request_parameter_supported"] = false
	doc["request_uri_parameter_supported"] = false
	for _, k := range []string{"request_object_signing_alg_values_supported", "device_authorization_endpoint",
		"check_session_iframe", "token_endpoint_auth_signing_alg_values_supported",
		"introspection_endpoint_auth_signing_alg_values_supported", "revocation_endpoint_auth_signing_alg_values_supported"} {
		delete(doc, k)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(doc)
	w.Header().Set("Content-Type", "application/json")
	// Metadata is public and changes rarely; let RPs cache it briefly.
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(buf.Bytes())
}

// callbackBound: the step that issues the code may only be completed by the
// browser session that authenticated the request. Holding the (random)
// request id alone is not enough.
func (p *Provider) callbackBound(r *http.Request) bool {
	row, err := p.st.Q.GetAuthRequest(r.Context(), r.URL.Query().Get("id"))
	if err != nil || !row.Done || row.SessionID == nil {
		return false
	}
	a, err := p.sessions.Lookup(r.Context(), session.TokenFrom(r), session.KindUser)
	return err == nil && a.Session.ID == *row.SessionID
}

// portalError sends the browser to the portal's error page.
func (p *Provider) portalError(w http.ResponseWriter, r *http.Request, code string) {
	u := *p.issuer
	u.Path = "/error"
	u.RawQuery = url.Values{"code": {code}}.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (p *Provider) portalURL(path, key, value string) string {
	u := *p.issuer
	u.Path = path
	u.RawQuery = url.Values{key: {value}}.Encode()
	return u.String()
}

func (p *Provider) callbackURL(ctx context.Context, id string) string {
	return op.AuthCallbackURL(p.op)(op.ContextWithIssuer(ctx, strings.TrimRight(p.issuer.String(), "/")), id)
}
