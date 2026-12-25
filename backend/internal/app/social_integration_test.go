//go:build integration

package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"centralauth/internal/config"
	"centralauth/internal/testutil/mockidp"
)

const lineSecret = "0123456789abcdef0123456789abcdef"

// startMockIdP runs the fake providers and returns the config that points
// Central Auth at them.
func startMockIdP(t *testing.T) (*mockidp.Server, func(*config.Config)) {
	t.Helper()
	idp := mockidp.New("", "", map[string]mockidp.Client{
		"google": {ID: "g-client", Secret: "g-secret"}, "microsoft": {ID: "m-client", Secret: "m-secret"},
		"line": {ID: "1650000000", Secret: lineSecret},
	})
	srv := httptest.NewServer(nil)
	idp.Base, idp.BrowserBase = srv.URL, srv.URL
	srv.Config.Handler = idp.Handler()
	t.Cleanup(srv.Close)
	return idp, func(c *config.Config) {
		c.Social = map[string]config.SocialProvider{
			"google":    {ClientID: "g-client", ClientSecret: "g-secret", Issuer: idp.Issuer("google")},
			"microsoft": {ClientID: "m-client", ClientSecret: "m-secret", Issuer: idp.Issuer("microsoft")},
			"line":      {ClientID: "1650000000", ClientSecret: lineSecret, Issuer: idp.Issuer("line")},
		}
	}
}

var noRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// atProvider follows /auth/social/{p}/start to the mock provider and signs in
// there; it returns the callback path the provider redirects back to.
func (b *browser) atProvider(provider string, u mockidp.User, returnTo string) string {
	t := b.h.t
	t.Helper()
	path := "/auth/social/" + provider + "/start"
	if returnTo != "" {
		path += "?return_to=" + url.QueryEscape(returnTo)
	}
	r := b.do("GET", path, nil)
	authURL, _ := url.Parse(r.hdr.Get("Location"))
	if r.code != http.StatusFound || authURL.Host == "id.localhost" || authURL.Host == "" {
		t.Fatalf("start: %d %s", r.code, r.hdr.Get("Location"))
	}
	q := authURL.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" || q.Get("redirect_uri") != "https://id.localhost/auth/social/"+provider+"/callback" {
		t.Fatalf("authorization request: %s", authURL)
	}
	form := url.Values{"action": {"approve"}, "sub": {u.Sub}, "name": {u.Name}, "email": {u.Email}}
	if u.EmailVerified {
		form.Set("email_verified", "true")
	}
	for k := range q {
		form.Set(k, q.Get(k))
	}
	authURL.RawQuery = ""
	resp, err := noRedirect.PostForm(authURL.String(), form)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	cb, _ := url.Parse(resp.Header.Get("Location"))
	return cb.RequestURI()
}

// social signs in with a provider and returns the final redirect.
func (b *browser) social(provider string, u mockidp.User) string {
	b.h.t.Helper()
	r := b.do("GET", b.atProvider(provider, u, ""), nil)
	if r.code != http.StatusFound {
		b.h.t.Fatalf("callback: %d %v", r.code, r.body)
	}
	return r.hdr.Get("Location")
}

func (b *browser) user() map[string]any {
	r := b.do("GET", "/api/auth/session", nil)
	if r.code != 200 {
		b.h.t.Fatalf("not signed in: %d %v", r.code, r.body)
	}
	return r.body["user"].(map[string]any)
}

func (h *harness) identities(b *browser) []string {
	var out []string
	for _, i := range b.do("GET", "/api/account/security", nil).body["identities"].([]any) {
		out = append(out, i.(map[string]any)["provider"].(string))
	}
	return out
}

func TestSocialSignIn(t *testing.T) {
	idp, withIdP := startMockIdP(t)
	_ = idp
	h := newHarness(t, withIdP)
	const pw = "a long and unique passphrase"

	if r := h.browser("203.0.113.70").do("GET", "/api/meta", nil); !slices.Equal(strs(r.body["features"].(map[string]any)["social_providers"]), []string{"google", "microsoft", "line"}) {
		t.Fatalf("meta: %v", r.body["features"])
	}

	t.Run("google with a verified email: a new account owning that address", func(t *testing.T) {
		b := h.browser("203.0.113.71")
		if loc := b.social("google", mockidp.User{Sub: "g-100", Email: "Hana@Example.jp", EmailVerified: true, Name: "Hana"}); loc != "/account" {
			t.Fatalf("redirect %s", loc)
		}
		u := b.user()
		if u["email"] != "hana@example.jp" || u["email_verified"] != true || u["name"] != "Hana" {
			t.Fatalf("user: %v", u)
		}
		if amr := b.amr(); !slices.Equal(amr, []string{"fed"}) {
			t.Fatalf("amr = %v", amr)
		}
		// The same Google account later (even with a changed email) is the same user.
		c := h.browser("203.0.113.72")
		c.social("google", mockidp.User{Sub: "g-100", Email: "other@example.jp", EmailVerified: true})
		if c.user()["id"] != u["id"] {
			t.Fatal("identity must be matched by subject")
		}
	})

	t.Run("the callback only completes in the browser that started it", func(t *testing.T) {
		a := h.browser("203.0.113.73")
		cb := a.atProvider("google", mockidp.User{Sub: "g-attacker", Email: "attacker@example.jp", EmailVerified: true}, "")
		victim := h.browser("203.0.113.74")
		r := victim.do("GET", cb, nil)
		if !strings.Contains(r.hdr.Get("Location"), "social_error=social_expired") || victim.cookies["__Host-ca_sid"] != "" {
			t.Fatalf("login CSRF: %d %s", r.code, r.hdr.Get("Location"))
		}
		// The state was consumed: the starting browser cannot replay it either.
		if r := a.do("GET", cb, nil); !strings.Contains(r.hdr.Get("Location"), "social_expired") {
			t.Fatalf("state replay: %s", r.hdr.Get("Location"))
		}
		if r := a.do("GET", "/auth/social/google/callback?state=forged&code=x", nil); !strings.Contains(r.hdr.Get("Location"), "social_expired") {
			t.Fatal("forged state accepted")
		}
	})

	t.Run("LINE without an email: choose to create an account", func(t *testing.T) {
		b := h.browser("203.0.113.75")
		if loc := b.social("line", mockidp.User{Sub: "U-line-1", Name: "ライン 太郎"}); loc != "/login" {
			t.Fatalf("redirect %s", loc)
		}
		f := b.do("GET", "/api/auth/flow", nil).body
		link, _ := f["link"].(map[string]any)
		if f["step"] != "social" || link["provider"] != "line" || link["name"] != "ライン 太郎" || link["verified_email"] != false {
			t.Fatalf("flow: %v", f)
		}
		r := b.do("POST", "/api/auth/login/social/create", nil)
		if r.code != 200 || r.body["done"] != true {
			t.Fatalf("create: %d %v", r.code, r.body)
		}
		u := b.user()
		if _, has := u["email"]; has || u["name"] != "ライン 太郎" {
			t.Fatalf("an email-less account expected: %v", u)
		}
		// Not purged as an "unverified registration".
		if _, err := h.st.Q.DeleteStaleUnverifiedUsers(context.Background(), mustFuture()); err != nil {
			t.Fatal(err)
		}
		if b.do("GET", "/api/auth/session", nil).code != 200 {
			t.Fatal("email-less account was purged")
		}
		// It can't be left without a way to sign in.
		id := b.do("GET", "/api/account/security", nil).body["identities"].([]any)[0].(map[string]any)["id"].(string)
		if r := b.do("DELETE", "/api/account/identities/id/"+id, nil); r.code != 409 || r.errCode() != "last_sign_in_method" {
			t.Fatalf("disconnect only method: %d %v", r.code, r.body)
		}
	})

	t.Run("LINE: sign in to an existing account to connect it", func(t *testing.T) {
		const email = "existing.line@example.jp"
		h.signedUp(email, pw, "Existing")
		b := h.browser("203.0.113.76")
		b.social("line", mockidp.User{Sub: "U-line-2", Name: "Existing on LINE"})
		if r := b.do("POST", "/api/auth/login/social/existing", nil); r.body["step"] != "identify" || r.body["link"] == nil {
			t.Fatalf("existing: %v", r.body)
		}
		if r := b.do("POST", "/api/auth/login/identify", map[string]any{"email": email, "continue_link": true}); r.body["link"] == nil {
			t.Fatalf("identify must keep the link: %v", r.body)
		}
		if r := b.do("POST", "/api/auth/login/password", map[string]string{"password": pw}); r.body["done"] != true {
			t.Fatalf("password: %v", r.body)
		}
		if ids := h.identities(b); !slices.Equal(ids, []string{"line"}) {
			t.Fatalf("identities: %v", ids)
		}
		if h.mailCount(email, "Security settings changed") != 1 {
			t.Fatal("connecting a provider must email the owner")
		}
		// Next time LINE signs straight in to that account.
		c := h.browser("203.0.113.77")
		c.social("line", mockidp.User{Sub: "U-line-2"})
		if c.user()["email"] != email {
			t.Fatal("LINE should now open the existing account")
		}
	})

	t.Run("a pending link is dropped unless the page continues it", func(t *testing.T) {
		const email = "shared.computer@example.jp"
		h.signedUp(email, pw, "Next Person")
		b := h.browser("203.0.113.78")
		b.social("line", mockidp.User{Sub: "U-line-3"})
		b.do("POST", "/api/auth/login/social/existing", nil)
		// Someone else uses the browser's login page without the link banner.
		if r := b.do("POST", "/api/auth/login/identify", map[string]any{"email": email}); r.body["link"] != nil {
			t.Fatalf("link must not carry over: %v", r.body)
		}
		b.do("POST", "/api/auth/login/password", map[string]string{"password": pw})
		if ids := h.identities(b); len(ids) != 0 {
			t.Fatalf("someone else's LINE got linked: %v", ids)
		}
	})

	t.Run("google's verified email matches an account: its owner signs in once to connect", func(t *testing.T) {
		const email = "owner.google@example.jp"
		h.signedUp(email, pw, "Owner")
		b := h.browser("203.0.113.79")
		b.social("google", mockidp.User{Sub: "g-200", Email: email, EmailVerified: true})
		f := b.do("GET", "/api/auth/flow", nil).body
		if f["step"] != "password" || f["email"] != email || f["link"].(map[string]any)["verified_email"] != true {
			t.Fatalf("flow: %v", f)
		}
		// Google alone does not open the existing account.
		if b.do("GET", "/api/auth/session", nil).code == 200 {
			t.Fatal("signed in without proving the account")
		}
		if r := b.do("POST", "/api/auth/login/password", map[string]string{"password": pw}); r.body["done"] != true {
			t.Fatalf("password: %v", r.body)
		}
		if ids := h.identities(b); !slices.Equal(ids, []string{"google"}) {
			t.Fatalf("identities: %v", ids)
		}
	})

	t.Run("an unverified registration does not block the verified owner", func(t *testing.T) {
		const email = "squatted@example.jp"
		h.browser("192.0.2.9").do("POST", "/api/auth/registration", map[string]string{"email": email, "password": "the squatter's passphrase", "name": "Squatter"})
		b := h.browser("203.0.113.80")
		if loc := b.social("google", mockidp.User{Sub: "g-300", Email: email, EmailVerified: true}); loc != "/account" {
			t.Fatalf("redirect %s", loc)
		}
		if b.user()["email"] != email {
			t.Fatal("the provider-verified owner should own the address")
		}
		if r := h.browser("192.0.2.9").login(email, "the squatter's passphrase"); r.code == 200 {
			t.Fatal("the squatter's password must not open the account")
		}
	})

	t.Run("microsoft's email is never trusted: same question as for no email", func(t *testing.T) {
		const email = "ms.collide@example.jp"
		h.signedUp(email, pw, "Collide")
		b := h.browser("203.0.113.81")
		b.social("microsoft", mockidp.User{Sub: "oid-1", Email: email, EmailVerified: true})
		f := b.do("GET", "/api/auth/flow", nil).body
		link := f["link"].(map[string]any)
		if f["step"] != "social" || link["verified_email"] != false {
			t.Fatalf("must not reveal or link by an unverified email: %v", f)
		}
		r := b.do("POST", "/api/auth/login/social/create", nil)
		if r.body["done"] != true {
			t.Fatalf("create: %v", r.body)
		}
		if _, has := b.user()["email"]; has {
			t.Fatal("an unverified address must not be stored on the account")
		}
	})

	t.Run("social sign-in is one factor: the second step still applies", func(t *testing.T) {
		b := h.browser("203.0.113.82")
		b.social("google", mockidp.User{Sub: "g-400", Email: "mfa.social@example.jp", EmailVerified: true})
		h.exec("UPDATE users SET email_mfa = true WHERE email = 'mfa.social@example.jp'")
		h.exec(`INSERT INTO recovery_codes (user_id, code_hash) SELECT id, sha256('x'::bytea) FROM users WHERE email = 'mfa.social@example.jp'`)
		c := h.browser("203.0.113.83")
		if loc := c.social("google", mockidp.User{Sub: "g-400"}); loc != "/login" {
			t.Fatalf("redirect %s", loc)
		}
		if f := c.do("GET", "/api/auth/flow", nil).body; f["step"] != "mfa" || !slices.Contains(strs(f["methods"]), "email") {
			t.Fatalf("flow: %v", f)
		}
		if c.do("GET", "/api/auth/session", nil).code == 200 {
			t.Fatal("no session before the second step")
		}
	})

	t.Run("suspended accounts cannot sign in with a provider", func(t *testing.T) {
		b := h.browser("203.0.113.84")
		b.social("google", mockidp.User{Sub: "g-500", Email: "suspend.me@example.jp", EmailVerified: true})
		h.exec("UPDATE users SET status = 'suspended' WHERE email = 'suspend.me@example.jp'")
		if loc := h.browser("203.0.113.85").social("google", mockidp.User{Sub: "g-500"}); !strings.Contains(loc, "social_error=account_disabled") {
			t.Fatalf("redirect %s", loc)
		}
	})

	t.Run("connect and disconnect from the account page", func(t *testing.T) {
		const email = "connector@example.jp"
		h.signedUp(email, pw, "Connector")
		b := h.browser("203.0.113.86")
		b.login(email, pw)
		r := b.do("POST", "/api/account/identities/microsoft", nil)
		target, _ := r.body["redirect_to"].(string)
		if r.code != 200 || !strings.Contains(target, "/microsoft/common/v2.0/authorize") {
			t.Fatalf("connect: %d %v", r.code, r.body)
		}
		// Drive the provider from that URL.
		u, _ := url.Parse(target)
		form := url.Values{"action": {"approve"}, "sub": {"oid-connect"}}
		for k := range u.Query() {
			form.Set(k, u.Query().Get(k))
		}
		u.RawQuery = ""
		resp, _ := noRedirect.PostForm(u.String(), form)
		resp.Body.Close()
		cb, _ := url.Parse(resp.Header.Get("Location"))
		// Only the session that started it can finish it.
		if r := h.browser("203.0.113.87").do("GET", cb.RequestURI(), nil); !strings.Contains(r.hdr.Get("Location"), "social_expired") {
			t.Fatalf("foreign session: %s", r.hdr.Get("Location"))
		}
		// (state is single use; start again)
		r = b.do("POST", "/api/account/identities/microsoft", nil)
		u, _ = url.Parse(r.body["redirect_to"].(string))
		for k := range u.Query() {
			form.Set(k, u.Query().Get(k))
		}
		u.RawQuery = ""
		resp, _ = noRedirect.PostForm(u.String(), form)
		resp.Body.Close()
		cb, _ = url.Parse(resp.Header.Get("Location"))
		if r := b.do("GET", cb.RequestURI(), nil); r.hdr.Get("Location") != "/account?connected=microsoft" {
			t.Fatalf("connected: %s", r.hdr.Get("Location"))
		}
		if r := b.do("POST", "/api/account/identities/microsoft", nil); r.code != 409 || r.errCode() != "provider_already_connected" {
			t.Fatalf("second microsoft: %d %v", r.code, r.body)
		}
		// An identity owned by someone else cannot be connected.
		r = b.do("POST", "/api/account/identities/google", nil)
		u, _ = url.Parse(r.body["redirect_to"].(string))
		form = url.Values{"action": {"approve"}, "sub": {"g-100"}} // Hana's
		for k := range u.Query() {
			form.Set(k, u.Query().Get(k))
		}
		u.RawQuery = ""
		resp, _ = noRedirect.PostForm(u.String(), form)
		resp.Body.Close()
		cb, _ = url.Parse(resp.Header.Get("Location"))
		if r := b.do("GET", cb.RequestURI(), nil); r.hdr.Get("Location") != "/account?social_error=identity_in_use" {
			t.Fatalf("foreign identity: %s", r.hdr.Get("Location"))
		}

		// Disconnect needs a recent confirmation; the password remains, so it's allowed.
		id := b.do("GET", "/api/account/security", nil).body["identities"].([]any)[0].(map[string]any)["id"].(string)
		b.ageSession()
		if r := b.do("DELETE", "/api/account/identities/id/"+id, nil); r.code != 403 {
			t.Fatalf("disconnect without reconfirming: %d", r.code)
		}
		b.do("POST", "/api/account/reauth", map[string]string{"method": "password", "password": pw})
		if r := b.do("DELETE", "/api/account/identities/id/"+id, nil); r.code != 204 {
			t.Fatalf("disconnect: %d %v", r.code, r.body)
		}
		if len(h.identities(b)) != 0 {
			t.Fatal("still connected")
		}
	})
}

func mustFuture() time.Time { return time.Now().Add(365 * 24 * time.Hour) }
