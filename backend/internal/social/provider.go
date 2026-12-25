// Package social signs users in with external OpenID Connect providers
// (Google, Microsoft, LINE): authorization code + PKCE + nonce, ID tokens
// verified locally against the provider's keys.
package social

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"
)

const (
	Google    = "google"
	Microsoft = "microsoft"
	LINE      = "line"

	httpTimeout = 10 * time.Second
)

// Names lists providers in display order.
var Names = []string{Google, Microsoft, LINE}

var (
	ErrUnknownProvider = errors.New("social: unknown or unconfigured provider")
	ErrUnavailable     = errors.New("social: provider unavailable")
	ErrInvalidToken    = errors.New("social: invalid ID token")
)

// Config configures one provider. Issuer overrides the real issuer (tests and
// local development only; refused in production by the config package).
type Config struct {
	ClientID     string
	ClientSecret string
	Issuer       string
	Tenant       string // Microsoft: common | organizations | consumers | <tenant id>
}

func (c Config) enabled() bool { return c.ClientID != "" && c.ClientSecret != "" }

// Claims is what a provider asserted about the user.
type Claims struct {
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
}

// Provider is one configured upstream identity provider.
type Provider struct {
	name        string
	cfg         Config
	redirectURL string
	scopes      []string
	algs        []string
	client      *http.Client

	mu       sync.Mutex
	ready    bool
	endpoint oauth2.Endpoint
	verifier *oidc.IDTokenVerifier
	// Microsoft multi-tenant: the discovery issuer is a template with
	// "{tenantid}", checked per token against its tid claim.
	issuerTemplate string
}

func (p *Provider) Name() string { return p.name }

func defaultIssuer(name string, cfg Config) string {
	switch name {
	case Google:
		return "https://accounts.google.com"
	case Microsoft:
		t := cfg.Tenant
		if t == "" {
			t = "common"
		}
		return "https://login.microsoftonline.com/" + t + "/v2.0"
	case LINE:
		return "https://access.line.me"
	}
	return ""
}

func newProvider(name string, cfg Config, publicURL string, client *http.Client) *Provider {
	p := &Provider{
		name: name, cfg: cfg, client: client,
		redirectURL: strings.TrimRight(publicURL, "/") + "/auth/social/" + name + "/callback",
		scopes:      []string{oidc.ScopeOpenID, "email", "profile"},
		algs:        []string{oidc.RS256},
	}
	if p.cfg.Issuer == "" {
		p.cfg.Issuer = defaultIssuer(name, cfg)
	}
	switch name {
	case LINE:
		// Web login ID tokens are HS256 with the channel secret; LIFF and
		// native-app tokens are ES256 with LINE's published keys.
		p.algs = []string{"HS256", oidc.ES256}
	}
	return p
}

type discoveryDoc struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

// init fetches discovery once (retried on the next use after a failure, so a
// provider outage never stops the server from starting).
func (p *Provider) init(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ready {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, httpTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(p.cfg.Issuer, "/")+"/.well-known/openid-configuration", nil)
	if err != nil {
		return err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %s discovery: %v", ErrUnavailable, p.name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: %s discovery: HTTP %d", ErrUnavailable, p.name, resp.StatusCode)
	}
	var d discoveryDoc
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&d); err != nil {
		return fmt.Errorf("%w: %s discovery: %v", ErrUnavailable, p.name, err)
	}
	if d.AuthorizationEndpoint == "" || d.TokenEndpoint == "" || d.JWKSURI == "" {
		return fmt.Errorf("%w: %s discovery incomplete", ErrUnavailable, p.name)
	}

	vcfg := &oidc.Config{ClientID: p.cfg.ClientID, SupportedSigningAlgs: p.algs}
	issuer := d.Issuer
	switch {
	case strings.Contains(d.Issuer, "{tenantid}"):
		if p.name != Microsoft {
			return fmt.Errorf("%w: %s: templated issuer", ErrUnavailable, p.name)
		}
		p.issuerTemplate = d.Issuer
		vcfg.SkipIssuerCheck = true // checked against tid in Exchange
	case p.name == Microsoft:
		// /consumers and /organizations publish a concrete issuer of their own;
		// it comes from Microsoft's discovery document, which we fetched.
	case d.Issuer != strings.TrimRight(p.cfg.Issuer, "/") && d.Issuer != p.cfg.Issuer:
		return fmt.Errorf("%w: %s: discovery issuer %q does not match %q", ErrUnavailable, p.name, d.Issuer, p.cfg.Issuer)
	}

	// The key set fetches with our client (bounded), in the background context
	// it was created with.
	keyCtx := oidc.ClientContext(context.Background(), p.client)
	var keys oidc.KeySet = oidc.NewRemoteKeySet(keyCtx, d.JWKSURI)
	if p.name == LINE {
		keys = &lineKeySet{secret: []byte(p.cfg.ClientSecret), remote: keys}
	}
	p.verifier = oidc.NewVerifier(issuer, keys, vcfg)
	p.endpoint = oauth2.Endpoint{AuthURL: d.AuthorizationEndpoint, TokenURL: d.TokenEndpoint, AuthStyle: oauth2.AuthStyleInParams}
	p.ready = true
	return nil
}

func (p *Provider) oauth() *oauth2.Config {
	return &oauth2.Config{
		ClientID: p.cfg.ClientID, ClientSecret: p.cfg.ClientSecret,
		Endpoint: p.endpoint, RedirectURL: p.redirectURL, Scopes: p.scopes,
	}
}

// AuthURL is where the browser goes to sign in at the provider.
func (p *Provider) AuthURL(ctx context.Context, state, nonce, verifier string) (string, error) {
	if err := p.init(ctx); err != nil {
		return "", err
	}
	opts := []oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	if p.name == Google || p.name == Microsoft {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "select_account"))
	}
	return p.oauth().AuthCodeURL(state, opts...), nil
}

// Exchange redeems the code (with the PKCE verifier) and verifies the ID
// token, including the nonce bound to this browser's attempt.
func (p *Provider) Exchange(ctx context.Context, code, verifier, nonce string) (Claims, error) {
	if err := p.init(ctx); err != nil {
		return Claims{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, httpTimeout)
	defer cancel()
	ctx = context.WithValue(ctx, oauth2.HTTPClient, p.client)
	tok, err := p.oauth().Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return Claims{}, fmt.Errorf("%w: %s token: %v", ErrUnavailable, p.name, err)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return Claims{}, fmt.Errorf("%w: no id_token", ErrInvalidToken)
	}
	c, idt, err := p.verify(ctx, raw)
	if err != nil {
		return Claims{}, err
	}
	if !hmac.Equal([]byte(idt.Nonce), []byte(nonce)) {
		return Claims{}, fmt.Errorf("%w: nonce mismatch", ErrInvalidToken)
	}
	return c, nil
}

// VerifyIDToken checks an ID token obtained elsewhere (LINE LIFF), audience
// pinned to our client id.
func (p *Provider) VerifyIDToken(ctx context.Context, raw string) (Claims, error) {
	if err := p.init(ctx); err != nil {
		return Claims{}, err
	}
	c, _, err := p.verify(oidc.ClientContext(ctx, p.client), raw)
	return c, err
}

type rawClaims struct {
	Email         string `json:"email"`
	EmailVerified any    `json:"email_verified"`
	Name          string `json:"name"`
	OID           string `json:"oid"`
	TID           string `json:"tid"`
	Issuer        string `json:"iss"`
}

func (p *Provider) verify(ctx context.Context, raw string) (Claims, *oidc.IDToken, error) {
	idt, err := p.verifier.Verify(ctx, raw)
	if err != nil {
		return Claims{}, nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	var rc rawClaims
	if err := idt.Claims(&rc); err != nil {
		return Claims{}, nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	c := Claims{Subject: idt.Subject, Email: strings.TrimSpace(rc.Email), Name: strings.TrimSpace(rc.Name)}
	switch p.name {
	case Google:
		// Google asserts ownership of the address only with email_verified.
		c.EmailVerified = rc.EmailVerified == true || rc.EmailVerified == "true"
	case Microsoft:
		if p.issuerTemplate != "" {
			if rc.TID == "" || rc.Issuer != strings.ReplaceAll(p.issuerTemplate, "{tenantid}", rc.TID) {
				return Claims{}, nil, fmt.Errorf("%w: issuer %q does not match tenant %q", ErrInvalidToken, rc.Issuer, rc.TID)
			}
		}
		// The object id is stable across applications; sub is per application.
		if rc.OID == "" {
			return Claims{}, nil, fmt.Errorf("%w: no oid (profile scope missing?)", ErrInvalidToken)
		}
		c.Subject = rc.OID
		// Microsoft's email claim is not verified (any tenant admin can set
		// it), so it is never trusted to identify an account.
		c.EmailVerified = false
	case LINE:
		// LINE does not say whether the address was verified.
		c.EmailVerified = false
	}
	if c.Subject == "" || len(c.Subject) > 255 {
		return Claims{}, nil, fmt.Errorf("%w: bad subject", ErrInvalidToken)
	}
	if len([]rune(c.Name)) > 100 {
		c.Name = string([]rune(c.Name)[:100])
	}
	return c, idt, nil
}

// lineKeySet verifies HS256 tokens with the channel secret and everything
// else with LINE's published keys. (The verifier has already restricted the
// algorithm to HS256 or ES256.)
type lineKeySet struct {
	secret []byte
	remote oidc.KeySet
}

func (k *lineKeySet) VerifySignature(ctx context.Context, raw string) ([]byte, error) {
	jws, err := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.HS256, jose.ES256})
	if err != nil {
		return nil, err
	}
	if len(jws.Signatures) == 1 && jws.Signatures[0].Header.Algorithm == string(jose.HS256) {
		return jws.Verify(k.secret)
	}
	return k.remote.VerifySignature(ctx, raw)
}

// Registry holds the configured providers.
type Registry struct {
	providers map[string]*Provider
}

// NewRegistry builds the providers that have credentials.
func NewRegistry(publicURL string, cfgs map[string]Config, client *http.Client) *Registry {
	if client == nil {
		client = &http.Client{Timeout: httpTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	r := &Registry{providers: map[string]*Provider{}}
	for name, c := range cfgs {
		if slices.Contains(Names, name) && c.enabled() {
			r.providers[name] = newProvider(name, c, publicURL, client)
		}
	}
	return r
}

func (r *Registry) Get(name string) (*Provider, error) {
	if r == nil {
		return nil, ErrUnknownProvider
	}
	p, ok := r.providers[name]
	if !ok {
		return nil, ErrUnknownProvider
	}
	return p, nil
}

// Enabled lists configured providers in display order.
func (r *Registry) Enabled() []string {
	var out []string
	if r == nil {
		return out
	}
	for _, n := range Names {
		if _, ok := r.providers[n]; ok {
			out = append(out, n)
		}
	}
	return out
}
