//go:build integration

package app

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"centralauth/internal/oidcop"
	"centralauth/internal/testutil/mockidp"
)

func TestLIFFTokenExchange(t *testing.T) {
	e := newOIDCEnv(t)
	liffID, liffSecret := e.createApp(oidcop.AppSpec{ID: "liff-booking", AllowLINEExchange: true, AllowRefreshTokens: true})
	plainID, plainSecret := e.createApp(oidcop.AppSpec{ID: "no-exchange"})
	mfaID, mfaSecret := e.createApp(oidcop.AppSpec{ID: "liff-mfa", AllowLINEExchange: true, RequireMFA: true})

	exchange := func(clientID, secret, subjectToken string, extra url.Values) (int, map[string]any) {
		form := url.Values{
			"grant_type":         {oidcop.GrantTokenExchange},
			"subject_token":      {subjectToken},
			"subject_token_type": {"urn:ietf:params:oauth:token-type:id_token"},
		}
		for k, v := range extra {
			form[k] = v
		}
		return e.post("/oauth2/token", form, clientID, secret)
	}
	liffToken := func(sub, name string) string {
		tok, err := e.idp.MintLIFFToken(mockidp.User{Sub: sub, Name: name})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	userinfo := func(at string) map[string]any {
		req, _ := http.NewRequest("GET", e.issuer+"/oauth2/userinfo", nil)
		req.Header.Set("Authorization", "Bearer "+at)
		resp, err := e.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = jsonDecode(resp.Body, &out)
		return out
	}

	t.Run("discovery advertises the grant", func(t *testing.T) {
		resp, _ := e.srv.Client().Get(e.issuer + "/.well-known/openid-configuration")
		var d map[string]any
		_ = jsonDecode(resp.Body, &d)
		resp.Body.Close()
		if !slices.Contains(strs(d["grant_types_supported"]), oidcop.GrantTokenExchange) {
			t.Fatalf("grant types: %v", d["grant_types_supported"])
		}
	})

	var firstSub string
	t.Run("a new LINE user gets an account and tokens", func(t *testing.T) {
		code, body := exchange(liffID, liffSecret, liffToken("U-liff-1", "予約 花子"), nil)
		if code != 200 || body["access_token"] == nil || body["refresh_token"] == nil || body["issued_token_type"] != "urn:ietf:params:oauth:token-type:refresh_token" {
			t.Fatalf("exchange: %d %v", code, body)
		}
		ui := userinfo(body["access_token"].(string))
		if ui["sub"] == nil || ui["line_user_id"] != "U-liff-1" || ui["name"] != "予約 花子" || ui["email"] != nil {
			t.Fatalf("userinfo: %v", ui)
		}
		firstSub = ui["sub"].(string)
		// The same LINE user again: the same account.
		_, body = exchange(liffID, liffSecret, liffToken("U-liff-1", "予約 花子"), nil)
		if userinfo(body["access_token"].(string))["sub"] != firstSub {
			t.Fatal("a second exchange must find the same account")
		}
	})

	t.Run("only applications allowed to, with their secret", func(t *testing.T) {
		if code, body := exchange(plainID, plainSecret, liffToken("U-liff-2", ""), nil); code != 400 || body["error"] != "unauthorized_client" {
			t.Fatalf("app without the grant: %d %v", code, body)
		}
		if code, _ := exchange(liffID, "wrong-secret", liffToken("U-liff-2", ""), nil); code != 401 && code != 400 {
			t.Fatalf("wrong secret: %d", code)
		}
		if _, _, err := e.svc.apps.Create(context.Background(), oidcop.AppSpec{ID: "liff-spa", Name: "x", Type: "spa", RedirectURIs: []string{rpRedirect}, AllowLINEExchange: true}); err == nil {
			t.Fatal("a public client must not be allowed the exchange")
		}
	})

	t.Run("only LINE ID tokens for our channel", func(t *testing.T) {
		other := mockidp.New(e.idp.Base, "", map[string]mockidp.Client{"line": {ID: "other-channel", Secret: lineSecret}})
		bad, _ := other.MintLIFFToken(mockidp.User{Sub: "U-liff-3"})
		if code, body := exchange(liffID, liffSecret, bad, nil); code != 400 || body["error"] != "invalid_request" {
			t.Fatalf("foreign token: %d %v", code, body)
		}
		if code, _ := exchange(liffID, liffSecret, "not.a.token", nil); code != 400 {
			t.Fatalf("garbage token: %d", code)
		}
		if code, body := exchange(liffID, liffSecret, liffToken("U-liff-3", ""), url.Values{"scope": {"openid offline_access"}}); code != 400 || body["error"] != "invalid_scope" {
			t.Fatalf("offline_access via exchange: %d %v", code, body)
		}
	})

	t.Run("never enough when a second factor is required", func(t *testing.T) {
		if code, body := exchange(mfaID, mfaSecret, liffToken("U-liff-4", ""), nil); code != 400 || body["error"] != "invalid_grant" || !strings.Contains(body["error_description"].(string), "mfa_required") {
			t.Fatalf("app requiring MFA: %d %v", code, body)
		}
		// An account with two-step verification must sign in in the browser.
		e.st.Pool.Exec(context.Background(), "UPDATE users SET email_mfa = true WHERE id = $1", firstSub)
		if code, body := exchange(liffID, liffSecret, liffToken("U-liff-1", ""), nil); code != 400 || !strings.Contains(body["error_description"].(string), "mfa_required") {
			t.Fatalf("account with MFA: %d %v", code, body)
		}
		e.st.Pool.Exec(context.Background(), "UPDATE users SET email_mfa = false WHERE id = $1", firstSub)
	})

	t.Run("tokens belong to a session: signing out everywhere ends them", func(t *testing.T) {
		_, body := exchange(liffID, liffSecret, liffToken("U-liff-1", ""), nil)
		at := body["access_token"].(string)
		if _, err := e.svc.sessions.RevokeAll(context.Background(), nil, mustUUID(t, firstSub), "test"); err != nil {
			t.Fatal(err)
		}
		if ui := userinfo(at); ui["sub"] != nil {
			t.Fatalf("revoked token still works at userinfo: %v", ui)
		}
		code, rt := e.post("/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {body["refresh_token"].(string)}}, liffID, liffSecret)
		if code == 200 {
			t.Fatalf("refresh after sign-out everywhere: %v", rt)
		}
	})
}

func jsonDecode(r io.Reader, v any) error { return json.NewDecoder(r).Decode(v) }

func mustUUID(t *testing.T, s string) uuid.UUID {
	t.Helper()
	u, err := uuid.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
