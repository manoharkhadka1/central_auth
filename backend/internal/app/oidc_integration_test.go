//go:build integration

package app

// OpenID Connect conformance-style tests. The relying party here is
// independent of the provider implementation: coreos/go-oidc verifies
// discovery, JWKS, ID token signatures/claims and at_hash, and
// golang.org/x/oauth2 drives the code + PKCE exchange and refresh. Everything
// runs over real TLS against a real PostgreSQL.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"

	"centralauth/internal/api"
	"centralauth/internal/config"
	"centralauth/internal/mail"
	"centralauth/internal/observability"
	"centralauth/internal/oidcop"
	"centralauth/internal/store"
	"centralauth/internal/testutil/mockidp"
	"centralauth/internal/testutil/pgtest"
	"centralauth/internal/web"
)

const rpRedirect = "https://rp.example.test/callback"
const rpPostLogout = "https://rp.example.test/logged-out"

type oidcEnv struct {
	t        *testing.T
	st       *store.Store
	srv      *httptest.Server
	issuer   string
	svc      *services
	mailer   *capturedMail
	deliver  func()
	bcServer *httptest.Server
	bcMu     sync.Mutex
	bcTokens []string
	bc       *oidcop.Backchannel
	idp      *mockidp.Server
}

func newOIDCEnv(t *testing.T) *oidcEnv {
	t.Helper()
	e := &oidcEnv{t: t, st: pgtest.Start(t, true)}

	var handler http.Handler
	e.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	t.Cleanup(e.srv.Close)
	e.issuer = e.srv.URL
	pub, _ := url.Parse(e.srv.URL)

	cfg := &config.Config{
		Env:                 config.EnvTest,
		PublicURL:           pub,
		AdminURL:            &url.URL{Scheme: "https", Host: "idadmin.localhost"},
		KEK:                 bytes.Repeat([]byte{1}, 32),
		PasswordPepper:      bytes.Repeat([]byte{2}, 32),
		Session:             config.SessionConfig{IdleTTL: time.Hour, AbsoluteTTL: 24 * time.Hour, FlowTTL: 15 * time.Minute},
		Password:            config.PasswordConfig{MinLength: 12, MemoryKiB: 19 * 1024, Iterations: 1, Parallelism: 1},
		Mail:                config.MailConfig{Driver: "log", FromAddr: "noreply@test"},
		RateLimitMultiplier: 50,
		OIDC:                config.OIDCConfig{SigningAlg: "RS256", KeyRotation: 90 * 24 * time.Hour, KeyRetain: 14 * 24 * time.Hour},
	}
	var withIdP func(*config.Config)
	e.idp, withIdP = startMockIdP(t)
	withIdP(cfg)
	svc, err := buildServices(cfg, e.st, pgtest.Quiet())
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.keys.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.svc = svc
	e.mailer = &capturedMail{}
	deliverer := mail.NewDeliverer(e.st.Q, svc.kek, e.mailer, svc.settings.ProductName, pgtest.Quiet())
	e.deliver = func() {
		if err := deliverer.RunOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	d := routerDeps{
		cfg: cfg, logger: pgtest.Quiet(), metrics: observability.NewMetrics(),
		public: &api.Public{Settings: svc.settings, Identity: svc.identity, Flows: svc.flows, Sessions: svc.sessions, OIDC: svc.oidc, MFA: svc.mfa},
		admin:  &api.Admin{Config: cfg, Settings: svc.settings},
		spa:    web.NewSPA(fstest.MapFS{"index.html": {Data: []byte("spa")}}),
		oidc:   svc.oidc.Handler(),
	}
	handler = newPublicRouter(d)

	// A relying party's back-channel logout endpoint.
	e.bcServer = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		e.bcMu.Lock()
		e.bcTokens = append(e.bcTokens, r.PostForm.Get("logout_token"))
		e.bcMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(e.bcServer.Close)
	e.bc = oidcop.NewBackchannel(e.st, svc.keys, e.issuer, e.bcServer.Client(), pgtest.Quiet())
	return e
}

// registerUser creates a verified account through the public API.
func (e *oidcEnv) registerUser(email, password, name string) {
	e.t.Helper()
	b := e.browser()
	if code, body := b.postJSON("/api/auth/registration", map[string]string{"email": email, "password": password, "name": name, "locale": "en"}); code != 202 {
		e.t.Fatalf("register: %d %s", code, body)
	}
	e.deliver()
	var tok string
	for i := len(e.mailer.msgs) - 1; i >= 0; i-- {
		if e.mailer.msgs[i].To == email {
			tok = tokenRe.FindStringSubmatch(e.mailer.msgs[i].Text)[1]
			break
		}
	}
	if code, body := b.postJSON("/api/auth/email-verification", map[string]string{"token": tok}); code != 200 {
		e.t.Fatalf("verify: %d %s", code, body)
	}
}

func (e *oidcEnv) createApp(spec oidcop.AppSpec) (string, string) {
	e.t.Helper()
	if spec.Type == "" {
		spec.Type = "web"
	}
	if spec.Name == "" {
		spec.Name = "Test RP"
	}
	if spec.RedirectURIs == nil {
		spec.RedirectURIs = []string{rpRedirect}
	}
	if spec.PostLogoutRedirectURIs == nil {
		spec.PostLogoutRedirectURIs = []string{rpPostLogout}
	}
	c, secret, err := e.svc.apps.Create(context.Background(), spec)
	if err != nil {
		e.t.Fatal(err)
	}
	return c.ID, secret
}

// --- a browser: cookie jar, manual redirects ---

type tbrowser struct {
	e      *oidcEnv
	client *http.Client
}

func (e *oidcEnv) browser() *tbrowser {
	jar, _ := cookiejar.New(nil)
	return &tbrowser{e: e, client: &http.Client{
		Jar:       jar,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: e.srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
}

func (b *tbrowser) abs(u string) string {
	if strings.HasPrefix(u, "/") {
		return b.e.issuer + u
	}
	return u
}

func (b *tbrowser) get(u string) *http.Response {
	b.e.t.Helper()
	resp, err := b.client.Get(b.abs(u))
	if err != nil {
		b.e.t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp
}

func (b *tbrowser) postJSON(path string, body any) (int, string) {
	b.e.t.Helper()
	buf, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, b.abs(path), bytes.NewReader(buf))
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.client.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

// follow walks redirects on the issuer origin and stops at the first URL that
// leaves it (the RP) or lands on a portal page the user must interact with.
func (b *tbrowser) follow(u string) *url.URL {
	b.e.t.Helper()
	for i := 0; i < 15; i++ {
		resp := b.get(u)
		loc := resp.Header.Get("Location")
		if resp.StatusCode < 300 || resp.StatusCode > 399 || loc == "" {
			b.e.t.Fatalf("expected a redirect from %s, got %d", u, resp.StatusCode)
		}
		next, _ := url.Parse(b.abs(loc))
		if !strings.HasPrefix(next.String(), b.e.issuer) {
			return next
		}
		switch next.Path {
		case "/login", "/consent", "/logout", "/logged-out", "/error", "/account":
			return next
		}
		u = next.String()
	}
	b.e.t.Fatal("redirect loop")
	return nil
}

// signIn performs the portal's API calls for the given authorization request.
func (b *tbrowser) signIn(authReq, email, password string) *url.URL {
	b.e.t.Helper()
	body := map[string]string{"email": email}
	if authReq != "" {
		body["return_to"] = oidcop.ContinueURL(authReq)
	}
	if code, out := b.postJSON("/api/auth/login/identify", body); code != 200 {
		b.e.t.Fatalf("identify: %d %s", code, out)
	}
	code, out := b.postJSON("/api/auth/login/password", map[string]string{"password": password})
	if code != 200 {
		b.e.t.Fatalf("password: %d %s", code, out)
	}
	var res struct {
		RedirectTo string `json:"redirect_to"`
	}
	_ = json.Unmarshal([]byte(out), &res)
	if authReq == "" {
		return nil
	}
	return b.follow(res.RedirectTo)
}

// --- the relying party ---

type rp struct {
	e        *oidcEnv
	provider *oidc.Provider
	conf     oauth2.Config
	verifier *oidc.IDTokenVerifier
	ctx      context.Context
}

func (e *oidcEnv) rp(clientID, secret string, scopes ...string) *rp {
	e.t.Helper()
	ctx := oidc.ClientContext(context.Background(), e.srv.Client())
	ctx = context.WithValue(ctx, oauth2.HTTPClient, e.srv.Client())
	p, err := oidc.NewProvider(ctx, e.issuer)
	if err != nil {
		e.t.Fatalf("discovery: %v", err)
	}
	if len(scopes) == 0 {
		scopes = []string{oidc.ScopeOpenID, "profile", "email"}
	}
	ep := p.Endpoint()
	if secret != "" {
		ep.AuthStyle = oauth2.AuthStyleInHeader
	} else {
		ep.AuthStyle = oauth2.AuthStyleInParams
	}
	return &rp{e: e, provider: p, ctx: ctx, verifier: p.Verifier(&oidc.Config{ClientID: clientID}),
		conf: oauth2.Config{ClientID: clientID, ClientSecret: secret, Endpoint: ep, RedirectURL: rpRedirect, Scopes: scopes}}
}

type authAttempt struct {
	state, nonce, verifier string
	url                    string
}

func (r *rp) authURL(opts ...oauth2.AuthCodeOption) authAttempt {
	a := authAttempt{state: randHex(), nonce: randHex(), verifier: oauth2.GenerateVerifier()}
	all := append([]oauth2.AuthCodeOption{oidc.Nonce(a.nonce), oauth2.S256ChallengeOption(a.verifier)}, opts...)
	a.url = r.conf.AuthCodeURL(a.state, all...)
	return a
}

func randHex() string { return oauth2.GenerateVerifier()[:24] }

type tokens struct {
	oauth *oauth2.Token
	raw   string
	id    *oidc.IDToken
}

func (r *rp) exchange(code string, a authAttempt) (*tokens, error) {
	tok, err := r.conf.Exchange(r.ctx, code, oauth2.VerifierOption(a.verifier))
	if err != nil {
		return nil, err
	}
	raw, _ := tok.Extra("id_token").(string)
	id, err := r.verifier.Verify(r.ctx, raw)
	if err != nil {
		return nil, err
	}
	return &tokens{oauth: tok, raw: raw, id: id}, nil
}

// expectCode asserts the RP received a code with the right state and iss.
func (r *rp) expectCode(t *testing.T, u *url.URL, a authAttempt) string {
	t.Helper()
	q := u.Query()
	if !strings.HasPrefix(u.String(), rpRedirect) || q.Get("code") == "" {
		t.Fatalf("expected a code at the RP, got %s", u)
	}
	if q.Get("state") != a.state {
		t.Fatalf("state mismatch: %q vs %q", q.Get("state"), a.state)
	}
	if q.Get("iss") != r.e.issuer {
		t.Fatalf("RFC 9207 iss missing or wrong: %q", q.Get("iss"))
	}
	return q.Get("code")
}

func expectError(t *testing.T, u *url.URL, code string) {
	t.Helper()
	if !strings.HasPrefix(u.String(), rpRedirect) || u.Query().Get("error") != code {
		t.Fatalf("expected error=%s at the RP, got %s", code, u)
	}
}

func authRequestID(t *testing.T, u *url.URL) string {
	t.Helper()
	id := u.Query().Get("auth_request")
	if id == "" {
		t.Fatalf("expected the portal with auth_request, got %s", u)
	}
	return id
}

func (e *oidcEnv) post(path string, form url.Values, user, pass string) (int, map[string]any) {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.issuer+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if user != "" {
		req.SetBasicAuth(url.QueryEscape(user), url.QueryEscape(pass))
	}
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// ---------------------------------------------------------------------------

func TestOpenIDConnectProvider(t *testing.T) {
	e := newOIDCEnv(t)
	const email, pw = "rp.user@example.jp", "correct horse battery staple"
	e.registerUser(email, pw, "Taro RP")
	webID, webSecret := e.createApp(oidcop.AppSpec{ID: "web-app", AllowRefreshTokens: true, BackchannelLogoutURI: e.bcServer.URL + "/bc"})
	r := e.rp(webID, webSecret, oidc.ScopeOpenID, "profile", "email", oidc.ScopeOfflineAccess)

	t.Run("discovery advertises only what is allowed", func(t *testing.T) {
		resp, err := e.srv.Client().Get(e.issuer + "/.well-known/openid-configuration")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var d map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&d)
		check := func(k string, want any) {
			got, _ := json.Marshal(d[k])
			w, _ := json.Marshal(want)
			if string(got) != string(w) {
				t.Errorf("%s = %s, want %s", k, got, w)
			}
		}
		check("issuer", e.issuer)
		check("response_types_supported", []string{"code"})
		check("response_modes_supported", []string{"query"})
		check("code_challenge_methods_supported", []string{"S256"})
		check("grant_types_supported", []string{"authorization_code", "refresh_token", oidcop.GrantTokenExchange}) // LINE is configured
		check("backchannel_logout_supported", true)
		check("backchannel_logout_session_supported", true)
		check("authorization_response_iss_parameter_supported", true)
		if d["token_endpoint"] != e.issuer+"/oauth2/token" || d["jwks_uri"] != e.issuer+"/oauth2/jwks" {
			t.Errorf("endpoints: %v %v", d["token_endpoint"], d["jwks_uri"])
		}
		if resp.Header.Get("Access-Control-Allow-Credentials") == "true" {
			t.Error("CORS must never allow credentials")
		}
	})

	t.Run("JWKS publishes active and next key", func(t *testing.T) {
		resp, err := e.srv.Client().Get(e.issuer + "/oauth2/jwks")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var ks jose.JSONWebKeySet
		_ = json.NewDecoder(resp.Body).Decode(&ks)
		if len(ks.Keys) != 2 {
			t.Fatalf("want 2 keys (active+next), got %d", len(ks.Keys))
		}
		for _, k := range ks.Keys {
			if !k.IsPublic() || k.Algorithm != "RS256" || k.Use != "sig" || k.KeyID == "" {
				t.Fatalf("bad JWK %+v", k)
			}
		}
	})

	b := e.browser()
	var first *tokens

	t.Run("code flow with PKCE: login, ID token, at_hash, claims", func(t *testing.T) {
		a := r.authURL()
		u := b.follow(a.url)
		if u.Path != "/login" {
			t.Fatalf("no session: expected the login page, got %s", u)
		}
		id := authRequestID(t, u)
		code := r.expectCode(t, b.signIn(id, email, pw), a)
		tk, err := r.exchange(code, a)
		if err != nil {
			t.Fatal(err)
		}
		if tk.id.Nonce != a.nonce {
			t.Fatal("nonce mismatch")
		}
		if err := tk.id.VerifyAccessToken(tk.oauth.AccessToken); err != nil {
			t.Fatalf("at_hash: %v", err)
		}
		var c struct {
			Email    string   `json:"email"`
			Verified bool     `json:"email_verified"`
			Name     string   `json:"name"`
			SID      string   `json:"sid"`
			AMR      []string `json:"amr"`
			AuthTime int64    `json:"auth_time"`
			AZP      string   `json:"azp"`
		}
		_ = tk.id.Claims(&c)
		if c.Email != email || !c.Verified || c.Name != "Taro RP" || c.SID == "" || len(c.AMR) != 1 || c.AMR[0] != "pwd" || c.AuthTime == 0 {
			t.Fatalf("ID token claims: %+v", c)
		}
		if tk.oauth.RefreshToken == "" || !strings.HasPrefix(tk.oauth.RefreshToken, "car_") {
			t.Fatalf("offline_access should yield a refresh token, got %q", tk.oauth.RefreshToken)
		}
		// The access token is a JWT verifiable against the same JWKS.
		at, err := e.verifyJWT(tk.oauth.AccessToken)
		if err != nil {
			t.Fatalf("access token JWT: %v", err)
		}
		if at["client_id"] != webID || at["sub"] != tk.id.Subject || at["jti"] == "" {
			t.Fatalf("access token claims: %v", at)
		}
		first = tk
	})

	t.Run("userinfo", func(t *testing.T) {
		ui, err := r.provider.UserInfo(r.ctx, oauth2.StaticTokenSource(first.oauth))
		if err != nil {
			t.Fatal(err)
		}
		if ui.Email != email || ui.Subject != first.id.Subject || !ui.EmailVerified {
			t.Fatalf("userinfo: %+v", ui)
		}
		if _, err := r.provider.UserInfo(r.ctx, oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "garbage"})); err == nil {
			t.Fatal("garbage token accepted at userinfo")
		}
	})

	t.Run("SSO: an existing session yields a code without login, prompt=none works", func(t *testing.T) {
		a := r.authURL(oauth2.SetAuthURLParam("prompt", "none"))
		r.expectCode(t, b.follow(a.url), a)

		stranger := e.browser()
		a2 := r.authURL(oauth2.SetAuthURLParam("prompt", "none"))
		u := stranger.follow(a2.url)
		expectError(t, u, "login_required")
		if u.Query().Get("state") != a2.state || u.Query().Get("iss") != e.issuer {
			t.Fatalf("error response must carry state and iss: %s", u)
		}
	})

	t.Run("prompt=login and stale max_age force re-authentication", func(t *testing.T) {
		a := r.authURL(oauth2.SetAuthURLParam("prompt", "login"))
		u := b.follow(a.url)
		id := authRequestID(t, u)
		r.expectCode(t, b.signIn(id, email, pw), a)

		time.Sleep(1100 * time.Millisecond)
		a = r.authURL(oauth2.SetAuthURLParam("max_age", "1"))
		if u := b.follow(a.url); u.Path != "/login" {
			t.Fatalf("max_age exceeded must require login, got %s", u)
		}
		a = r.authURL(oauth2.SetAuthURLParam("max_age", "3600"))
		r.expectCode(t, b.follow(a.url), a)
	})

	t.Run("refresh rotation and reuse detection", func(t *testing.T) {
		src := r.conf.TokenSource(r.ctx, &oauth2.Token{RefreshToken: first.oauth.RefreshToken, Expiry: time.Now().Add(-time.Hour)})
		next, err := src.Token()
		if err != nil {
			t.Fatal(err)
		}
		if next.RefreshToken == first.oauth.RefreshToken || next.AccessToken == first.oauth.AccessToken {
			t.Fatal("refresh must rotate both tokens")
		}
		if raw, _ := next.Extra("id_token").(string); raw != "" {
			if _, err := r.verifier.Verify(r.ctx, raw); err != nil {
				t.Fatalf("refreshed ID token: %v", err)
			}
		}
		// Replaying the rotated-out token revokes the whole family...
		_, err = r.conf.TokenSource(r.ctx, &oauth2.Token{RefreshToken: first.oauth.RefreshToken, Expiry: time.Now().Add(-time.Hour)}).Token()
		if !isOAuthError(err, "invalid_grant") {
			t.Fatalf("reuse must be refused with invalid_grant, got %v", err)
		}
		// ...including the legitimate successor and its access token.
		_, err = r.conf.TokenSource(r.ctx, &oauth2.Token{RefreshToken: next.RefreshToken, Expiry: time.Now().Add(-time.Hour)}).Token()
		if !isOAuthError(err, "invalid_grant") {
			t.Fatalf("family must be revoked after reuse, got %v", err)
		}
		if _, err := r.provider.UserInfo(r.ctx, oauth2.StaticTokenSource(next)); err == nil {
			t.Fatal("access tokens of a revoked family must stop working at userinfo")
		}
	})

	t.Run("a code can be redeemed once; a replay revokes what it issued", func(t *testing.T) {
		a := r.authURL()
		code := r.expectCode(t, b.follow(a.url), a)
		tk, err := r.exchange(code, a)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.exchange(code, a); !isOAuthError(err, "invalid_grant") {
			t.Fatalf("code replay: %v", err)
		}
		if _, err := r.provider.UserInfo(r.ctx, oauth2.StaticTokenSource(tk.oauth)); err == nil {
			t.Fatal("tokens from a replayed code must be revoked")
		}
	})

	t.Run("PKCE is enforced", func(t *testing.T) {
		state := randHex()
		u := b.follow(r.conf.AuthCodeURL(state, oidc.Nonce("n")))
		expectError(t, u, "invalid_request")

		u = b.follow(r.conf.AuthCodeURL(state, oidc.Nonce("n"),
			oauth2.SetAuthURLParam("code_challenge", "abc"), oauth2.SetAuthURLParam("code_challenge_method", "plain")))
		expectError(t, u, "invalid_request")

		a := r.authURL()
		code := r.expectCode(t, b.follow(a.url), a)
		a.verifier = oauth2.GenerateVerifier()
		if _, err := r.exchange(code, a); !isOAuthError(err, "invalid_grant") {
			t.Fatalf("wrong code_verifier: %v", err)
		}
	})

	t.Run("unregistered redirect_uri and unknown client never redirect", func(t *testing.T) {
		evil := r.conf
		evil.RedirectURL = "https://evil.example/steal"
		resp := b.get(evil.AuthCodeURL("s", oauth2.S256ChallengeOption(oauth2.GenerateVerifier())))
		if loc := resp.Header.Get("Location"); strings.Contains(loc, "evil.example") {
			t.Fatalf("redirected to an unregistered URI: %s", loc)
		}
		unknown := r.conf
		unknown.ClientID = "nope"
		resp = b.get(unknown.AuthCodeURL("s", oauth2.S256ChallengeOption(oauth2.GenerateVerifier())))
		if loc := resp.Header.Get("Location"); strings.HasPrefix(loc, rpRedirect) {
			t.Fatalf("unknown client must not redirect to the supplied URI: %s", loc)
		}
	})

	t.Run("the code-issuing callback is bound to the authenticating session", func(t *testing.T) {
		a := r.authURL(oauth2.SetAuthURLParam("prompt", "login"))
		u := b.follow(a.url)
		id := authRequestID(t, u)
		b.postJSON("/api/auth/login/identify", map[string]string{"email": email, "return_to": oidcop.ContinueURL(id)})
		b.postJSON("/api/auth/login/password", map[string]string{"password": pw})
		resp := b.get(oidcop.ContinueURL(id))
		cb := resp.Header.Get("Location")
		if !strings.Contains(cb, "/oauth2/authorize/callback") {
			t.Fatalf("expected the callback, got %s", cb)
		}
		thief := e.browser()
		stolen := thief.get(cb)
		if loc := stolen.Header.Get("Location"); strings.HasPrefix(loc, rpRedirect) || !strings.Contains(loc, "/error") {
			t.Fatalf("another browser must not complete the request: %d %s", stolen.StatusCode, loc)
		}
		r.expectCode(t, b.follow(cb), a)
	})

	t.Run("introspection and revocation", func(t *testing.T) {
		a := r.authURL()
		tk, err := r.exchange(r.expectCode(t, b.follow(a.url), a), a)
		if err != nil {
			t.Fatal(err)
		}
		code, out := e.post("/oauth2/introspect", url.Values{"token": {tk.oauth.AccessToken}}, webID, webSecret)
		if code != 200 || out["active"] != true || out["client_id"] != webID || out["sub"] != tk.id.Subject {
			t.Fatalf("introspect own token: %d %v", code, out)
		}
		otherID, otherSecret := e.createApp(oidcop.AppSpec{ID: "other-app"})
		if _, out := e.post("/oauth2/introspect", url.Values{"token": {tk.oauth.AccessToken}}, otherID, otherSecret); out["active"] != false {
			t.Fatalf("another client must not see the token as active: %v", out)
		}
		if code, _ := e.post("/oauth2/introspect", url.Values{"token": {tk.oauth.AccessToken}}, webID, "wrong"); code == 200 {
			t.Fatal("introspection requires client authentication")
		}
		if code, _ := e.post("/oauth2/revoke", url.Values{"token": {tk.oauth.RefreshToken}, "token_type_hint": {"refresh_token"}}, webID, webSecret); code != 200 {
			t.Fatalf("revoke: %d", code)
		}
		_, err = r.conf.TokenSource(r.ctx, &oauth2.Token{RefreshToken: tk.oauth.RefreshToken, Expiry: time.Now().Add(-time.Hour)}).Token()
		if !isOAuthError(err, "invalid_grant") {
			t.Fatalf("revoked refresh token still works: %v", err)
		}
		if _, out := e.post("/oauth2/introspect", url.Values{"token": {tk.oauth.AccessToken}}, webID, webSecret); out["active"] != false {
			t.Fatal("revoking the refresh token must revoke its access tokens")
		}
		if code, _ := e.post("/oauth2/revoke", url.Values{"token": {"car_unknown"}}, webID, webSecret); code != 200 {
			t.Fatal("unknown tokens must revoke silently (RFC 7009)")
		}
	})

	t.Run("consent for third-party applications", func(t *testing.T) {
		tpID, tpSecret := e.createApp(oidcop.AppSpec{ID: "third-party", Name: "Partner App", RequireConsent: true})
		tp := e.rp(tpID, tpSecret)

		a := tp.authURL(oauth2.SetAuthURLParam("prompt", "none"))
		expectError(t, b.follow(a.url), "consent_required")

		a = tp.authURL()
		u := b.follow(a.url)
		if u.Path != "/consent" {
			t.Fatalf("expected the consent page, got %s", u)
		}
		id := authRequestID(t, u)
		resp, err := e.srv.Client().Get(e.issuer + "/api/auth/authorize/" + id)
		if err != nil {
			t.Fatal(err)
		}
		var info map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&info)
		resp.Body.Close()
		if info["client"].(map[string]any)["name"] != "Partner App" {
			t.Fatalf("authorize info: %v", info)
		}
		if code, _ := e.browser().postJSON("/api/auth/authorize/"+id+"/consent", map[string]bool{"approve": true}); code != 401 {
			t.Fatal("consent must require the user's session")
		}
		code, out := b.postJSON("/api/auth/authorize/"+id+"/consent", map[string]bool{"approve": true})
		if code != 200 {
			t.Fatalf("consent: %d %s", code, out)
		}
		var red struct {
			RedirectTo string `json:"redirect_to"`
		}
		_ = json.Unmarshal([]byte(out), &red)
		tp.expectCode(t, b.follow(red.RedirectTo), a)

		// Remembered: no second prompt.
		a = tp.authURL()
		tp.expectCode(t, b.follow(a.url), a)

		// Denial reaches the client as access_denied.
		a = tp.authURL(oauth2.SetAuthURLParam("prompt", "consent"))
		id = authRequestID(t, b.follow(a.url))
		_, out = b.postJSON("/api/auth/authorize/"+id+"/consent", map[string]bool{"approve": false})
		_ = json.Unmarshal([]byte(out), &red)
		expectError(t, b.follow(red.RedirectTo), "access_denied")
	})

	t.Run("public client (SPA): PKCE without a secret", func(t *testing.T) {
		spaID, secret := e.createApp(oidcop.AppSpec{ID: "spa-app", Type: "spa"})
		if secret != "" {
			t.Fatal("public clients get no secret")
		}
		spa := e.rp(spaID, "")
		a := spa.authURL()
		code := spa.expectCode(t, b.follow(a.url), a)
		if _, err := spa.exchange(code, a); err != nil {
			t.Fatalf("SPA exchange: %v", err)
		}
	})

	t.Run("RP-initiated logout with id_token_hint + back-channel logout", func(t *testing.T) {
		a := r.authURL()
		tk, err := r.exchange(r.expectCode(t, b.follow(a.url), a), a)
		if err != nil {
			t.Fatal(err)
		}
		var sid struct {
			SID string `json:"sid"`
		}
		_ = tk.id.Claims(&sid)

		q := url.Values{"id_token_hint": {tk.raw}, "post_logout_redirect_uri": {rpPostLogout}, "state": {"bye"}}
		resp := b.get("/oauth2/end_session?" + q.Encode())
		loc, _ := url.Parse(resp.Header.Get("Location"))
		if !strings.HasPrefix(loc.String(), rpPostLogout) || loc.Query().Get("state") != "bye" {
			t.Fatalf("end_session redirect: %d %s", resp.StatusCode, loc)
		}
		a = r.authURL(oauth2.SetAuthURLParam("prompt", "none"))
		expectError(t, b.follow(a.url), "login_required")

		if _, err := r.provider.UserInfo(r.ctx, oauth2.StaticTokenSource(tk.oauth)); err == nil {
			t.Fatal("logout must revoke the session's tokens")
		}

		if err := e.bc.RunOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		e.bcMu.Lock()
		got := append([]string(nil), e.bcTokens...)
		e.bcMu.Unlock()
		var found bool
		for _, raw := range got {
			claims, err := e.verifyJWT(raw)
			if err != nil {
				t.Fatalf("logout token signature: %v", err)
			}
			if claims["sid"] == sid.SID {
				found = true
				ev, _ := claims["events"].(map[string]any)
				if claims["iss"] != e.issuer || claims["aud"] != webID || claims["sub"] != tk.id.Subject ||
					ev["http://schemas.openid.net/event/backchannel-logout"] == nil || claims["nonce"] != nil {
					t.Fatalf("logout token claims: %v", claims)
				}
				if typ := jwtHeader(t, raw)["typ"]; typ != "logout+jwt" {
					t.Fatalf("logout token typ = %v", typ)
				}
			}
		}
		if !found {
			t.Fatalf("no back-channel logout for sid %s (got %d tokens)", sid.SID, len(got))
		}
	})

	t.Run("logout without id_token_hint needs the user's confirmation", func(t *testing.T) {
		b2 := e.browser()
		b2.signIn("", email, pw)
		resp := b2.get("/oauth2/end_session")
		loc, _ := url.Parse(b2.abs(resp.Header.Get("Location")))
		if loc.Path != "/logout" || loc.Query().Get("request") == "" {
			t.Fatalf("expected the confirmation page, got %s", loc)
		}
		// Not signed out yet: a bare link must not end the session.
		a := r.authURL(oauth2.SetAuthURLParam("prompt", "none"))
		r.expectCode(t, b2.follow(a.url), a)

		code, out := b2.postJSON("/api/auth/logout-requests/"+loc.Query().Get("request"), map[string]any{})
		if code != 200 || !strings.Contains(out, "/logged-out") {
			t.Fatalf("confirm logout: %d %s", code, out)
		}
		a = r.authURL(oauth2.SetAuthURLParam("prompt", "none"))
		expectError(t, b2.follow(a.url), "login_required")
	})

	t.Run("key rotation keeps old tokens verifiable", func(t *testing.T) {
		b3 := e.browser()
		b3.signIn("", email, pw)
		a := r.authURL()
		before, err := r.exchange(r.expectCode(t, b3.follow(a.url), a), a)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.svc.keys.Rotate(context.Background()); err != nil {
			t.Fatal(err)
		}
		a = r.authURL()
		after, err := r.exchange(r.expectCode(t, b3.follow(a.url), a), a)
		if err != nil {
			t.Fatalf("token after rotation: %v", err)
		}
		if jwtHeader(t, before.raw)["kid"] == jwtHeader(t, after.raw)["kid"] {
			t.Fatal("rotation must change the signing key")
		}
		fresh := e.rp(webID, webSecret) // new RP: fetches the JWKS from scratch
		if _, err := fresh.verifier.Verify(fresh.ctx, before.raw); err != nil {
			t.Fatalf("pre-rotation token no longer verifies: %v", err)
		}
	})
	t.Run("an application that requires MFA steps the session up", func(t *testing.T) {
		const mEmail = "mfa.rp@example.jp"
		e.registerUser(mEmail, pw, "Step Up")
		mfaID, mfaSecret := e.createApp(oidcop.AppSpec{ID: "mfa-app", RequireMFA: true})
		mr := e.rp(mfaID, mfaSecret)
		m := e.browser()
		getJSON := func(path string) map[string]any {
			resp, err := m.client.Get(m.abs(path))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			out := map[string]any{}
			_ = json.NewDecoder(resp.Body).Decode(&out)
			return out
		}

		// Password only, no second factor enrolled: sent to set one up.
		a := mr.authURL()
		id := authRequestID(t, m.follow(a.url))
		u := m.signIn(id, mEmail, pw)
		if u.Path != "/account" || u.Query().Get("mfa_required") != id {
			t.Fatalf("expected the account page to set up MFA, got %s", u)
		}
		sid := getJSON("/api/auth/session")["session"].(map[string]any)["id"]
		// Silent requests cannot step up.
		silent := mr.authURL(oauth2.SetAuthURLParam("prompt", "none"))
		expectError(t, m.follow(silent.url), "interaction_required")

		// Enrol an authenticator app, then continue: the session is stepped up.
		_, out := m.postJSON("/api/account/totp", nil)
		var enrol struct{ Secret string }
		_ = json.Unmarshal([]byte(out), &enrol)
		if code, out := m.postJSON("/api/account/totp/confirm", map[string]string{"code": totp(t, enrol.Secret, 0)}); code != 200 {
			t.Fatalf("confirm totp: %d %s", code, out)
		}
		if u := m.follow(oidcop.ContinueURL(id)); u.Path != "/login" || u.Query().Get("auth_request") != id {
			t.Fatalf("expected the second step, got %s", u)
		}
		f := getJSON("/api/auth/flow")
		if f["step"] != "mfa" || f["step_up"] != true {
			t.Fatalf("step-up flow: %v", f)
		}
		code, out := m.postJSON("/api/auth/login/mfa", map[string]string{"method": "totp", "code": totp(t, enrol.Secret, 1)})
		var res struct {
			Done       bool   `json:"done"`
			RedirectTo string `json:"redirect_to"`
		}
		_ = json.Unmarshal([]byte(out), &res)
		if code != 200 || !res.Done {
			t.Fatalf("mfa: %d %s", code, out)
		}
		tk, err := mr.exchange(mr.expectCode(t, m.follow(res.RedirectTo), a), a)
		if err != nil {
			t.Fatal(err)
		}
		var c struct {
			AMR []string `json:"amr"`
			SID string   `json:"sid"`
		}
		_ = tk.id.Claims(&c)
		if !slices.Contains(c.AMR, "mfa") || !slices.Contains(c.AMR, "otp") {
			t.Fatalf("amr after step-up: %v", c.AMR)
		}
		// The same session continued (applications keep their sid).
		if getJSON("/api/auth/session")["session"].(map[string]any)["id"] != sid {
			t.Fatal("step-up must continue the session, not replace it")
		}
		// Now satisfied: SSO without another prompt.
		again := mr.authURL(oauth2.SetAuthURLParam("prompt", "none"))
		mr.expectCode(t, m.follow(again.url), again)
	})
}

// --- helpers ---

func isOAuthError(err error, code string) bool {
	if err == nil {
		return false
	}
	var re *oauth2.RetrieveError
	if ok := asRetrieve(err, &re); ok {
		return re.ErrorCode == code
	}
	return strings.Contains(err.Error(), code)
}

func asRetrieve(err error, target **oauth2.RetrieveError) bool {
	for err != nil {
		if re, ok := err.(*oauth2.RetrieveError); ok {
			*target = re
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

// verifyJWT checks a JWT against the provider's published JWKS.
func (e *oidcEnv) verifyJWT(raw string) (map[string]any, error) {
	resp, err := e.srv.Client().Get(e.issuer + "/oauth2/jwks")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var ks jose.JSONWebKeySet
	if err := json.NewDecoder(resp.Body).Decode(&ks); err != nil {
		return nil, err
	}
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256, jose.ES256})
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	if err := tok.Claims(ks, &out); err != nil {
		return nil, err
	}
	if aud, ok := out["aud"].([]any); ok && len(aud) == 1 {
		out["aud"] = aud[0]
	}
	return out, nil
}

func jwtHeader(t *testing.T, raw string) map[string]any {
	t.Helper()
	tok, err := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256, jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	h := tok.Signatures[0].Header
	out := map[string]any{"kid": h.KeyID}
	for k, v := range h.ExtraHeaders {
		out[string(k)] = v
	}
	return out
}
