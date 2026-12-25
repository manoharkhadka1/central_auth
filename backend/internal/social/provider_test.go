package social

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"centralauth/internal/testutil/mockidp"
)

// signIn drives the mock provider like a browser and returns the claims the
// provider client accepted.
func signIn(t *testing.T, srv *httptest.Server, idp *mockidp.Server, p *Provider, user mockidp.User, tamper func(code, verifier, nonce *string)) (Claims, error) {
	t.Helper()
	ctx := context.Background()
	state, nonce, verifier := "st", "n-123", "verifier-0123456789-0123456789-0123456789"
	authURL, err := p.AuthURL(ctx, state, nonce, verifier)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(authURL)
	q := u.Query()
	sum := sha256.Sum256([]byte(verifier))
	if q.Get("code_challenge") != base64.RawURLEncoding.EncodeToString(sum[:]) || q.Get("nonce") != nonce {
		t.Fatalf("auth URL lacks PKCE/nonce: %s", authURL)
	}
	form := url.Values{"action": {"approve"}, "sub": {user.Sub}, "name": {user.Name}, "email": {user.Email}}
	if user.EmailVerified {
		form.Set("email_verified", "true")
	}
	for _, k := range []string{"client_id", "redirect_uri", "state", "nonce", "code_challenge", "code_challenge_method", "response_type"} {
		form.Set(k, q.Get(k))
	}
	c := srv.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.PostForm(u.Scheme+"://"+u.Host+u.Path, form)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	code := loc.Query().Get("code")
	if tamper != nil {
		tamper(&code, &verifier, &nonce)
	}
	return p.Exchange(ctx, code, verifier, nonce)
}

func setup(t *testing.T) (*httptest.Server, *mockidp.Server, *Registry) {
	idp := mockidp.New("", "", map[string]mockidp.Client{
		"google": {ID: "g-client", Secret: "g-secret"}, "microsoft": {ID: "m-client", Secret: "m-secret"}, "line": {ID: "1650000000", Secret: "0123456789abcdef0123456789abcdef"},
	})
	srv := httptest.NewTLSServer(nil)
	idp.Base, idp.BrowserBase = srv.URL, srv.URL
	srv.Config.Handler = idp.Handler()
	t.Cleanup(srv.Close)
	reg := NewRegistry("https://id.localhost", map[string]Config{
		Google:    {ClientID: "g-client", ClientSecret: "g-secret", Issuer: idp.Issuer("google")},
		Microsoft: {ClientID: "m-client", ClientSecret: "m-secret", Issuer: idp.Issuer("microsoft")},
		LINE:      {ClientID: "1650000000", ClientSecret: "0123456789abcdef0123456789abcdef", Issuer: idp.Issuer("line")},
	}, srv.Client())
	return srv, idp, reg
}

func TestProviders(t *testing.T) {
	srv, idp, reg := setup(t)
	if got := strings.Join(reg.Enabled(), ","); got != "google,microsoft,line" {
		t.Fatal(got)
	}

	t.Run("google: verified email is reported", func(t *testing.T) {
		p, _ := reg.Get(Google)
		c, err := signIn(t, srv, idp, p, mockidp.User{Sub: "g1", Email: "a@example.com", EmailVerified: true, Name: "A"}, nil)
		if err != nil || c.Subject != "g1" || !c.EmailVerified || c.Email != "a@example.com" {
			t.Fatalf("%+v %v", c, err)
		}
	})
	t.Run("microsoft: multi-tenant issuer checked per tid; oid is the subject; email never verified", func(t *testing.T) {
		p, _ := reg.Get(Microsoft)
		c, err := signIn(t, srv, idp, p, mockidp.User{Sub: "oid-1", Email: "b@corp.example", EmailVerified: true}, nil)
		if err != nil || c.Subject != "oid-1" || c.EmailVerified {
			t.Fatalf("%+v %v", c, err)
		}
	})
	t.Run("line: HS256 web token with the channel secret, email unverified", func(t *testing.T) {
		p, _ := reg.Get(LINE)
		c, err := signIn(t, srv, idp, p, mockidp.User{Sub: "U123", Name: "ライン"}, nil)
		if err != nil || c.Subject != "U123" || c.EmailVerified || c.Name != "ライン" {
			t.Fatalf("%+v %v", c, err)
		}
	})
	t.Run("line: ES256 LIFF token verifies, audience pinned", func(t *testing.T) {
		p, _ := reg.Get(LINE)
		tok, _ := idp.MintLIFFToken(mockidp.User{Sub: "U999"})
		if c, err := p.VerifyIDToken(context.Background(), tok); err != nil || c.Subject != "U999" {
			t.Fatalf("%+v %v", c, err)
		}
		other := mockidp.New(idp.Base, "", map[string]mockidp.Client{"line": {ID: "another-channel", Secret: "x"}})
		bad, _ := other.MintLIFFToken(mockidp.User{Sub: "U999"})
		if _, err := p.VerifyIDToken(context.Background(), bad); err == nil {
			t.Fatal("token for another channel (and key) accepted")
		}
	})
	t.Run("a wrong nonce or PKCE verifier is refused", func(t *testing.T) {
		p, _ := reg.Get(Google)
		if _, err := signIn(t, srv, idp, p, mockidp.User{Sub: "g2"}, func(_, _, n *string) { *n = "other" }); err == nil {
			t.Fatal("nonce mismatch accepted")
		}
		if _, err := signIn(t, srv, idp, p, mockidp.User{Sub: "g2"}, func(_, v, _ *string) { *v = "wrong-verifier-0123456789-0123456789-01" }); err == nil {
			t.Fatal("wrong PKCE verifier accepted")
		}
	})
	t.Run("unconfigured provider", func(t *testing.T) {
		r := NewRegistry("https://id.localhost", map[string]Config{Google: {ClientID: "x"}}, nil)
		if _, err := r.Get(Google); err == nil || len(r.Enabled()) != 0 {
			t.Fatal("a provider without a secret must not be enabled")
		}
	})
}
