//go:build integration

package app

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	vw "github.com/descope/virtualwebauthn"

	"centralauth/internal/mfa"
)

// --- helpers ---

// signedUp registers and verifies an account through the API.
func (h *harness) signedUp(email, pw, name string) {
	h.t.Helper()
	b := h.browser("192.0.2.200")
	if r := b.do("POST", "/api/auth/registration", map[string]string{"email": email, "password": pw, "name": name, "locale": "en"}); r.code != 202 {
		h.t.Fatalf("register: %d %v", r.code, r.body)
	}
	if r := b.do("POST", "/api/auth/email-verification", map[string]string{"token": tokenIn(h.t, h.lastMailTo(email))}); r.code != 200 {
		h.t.Fatalf("verify: %d %v", r.code, r.body)
	}
}

func (h *harness) exec(sql string, args ...any) {
	h.t.Helper()
	if _, err := h.st.Pool.Exec(context.Background(), sql, args...); err != nil {
		h.t.Fatal(err)
	}
}

// ageSession makes the browser's sign-in (and any confirmation) 10 minutes old.
func (b *browser) ageSession() {
	b.h.exec(`UPDATE sessions SET auth_time = now() - interval '10 minutes', reauth_at = NULL
		WHERE token_hash = sha256(convert_to($1, 'UTF8'))`, b.cookies["__Host-ca_sid"])
}

func (r resp) flow() map[string]any {
	if f, ok := r.body["flow"].(map[string]any); ok {
		return f
	}
	return r.body
}

func (r resp) methods() []string {
	var out []string
	raw, _ := r.flow()["methods"].([]any)
	for _, m := range raw {
		out = append(out, m.(string))
	}
	return out
}

func (b *browser) amr() []string {
	r := b.do("GET", "/api/auth/session", nil)
	if r.code != 200 {
		b.h.t.Fatalf("session: %d %v", r.code, r.body)
	}
	var out []string
	for _, a := range r.body["session"].(map[string]any)["amr"].([]any) {
		out = append(out, a.(string))
	}
	return out
}

func strs(v any) []string {
	var out []string
	raw, _ := v.([]any)
	for _, x := range raw {
		out = append(out, x.(string))
	}
	return out
}

var codeRe = regexp.MustCompile(`\b(\d{6})\b`)

// codeMailedTo returns the code from the newest sign-in code email to addr.
// (Mails queued together may be delivered in any order.)
func (h *harness) codeMailedTo(addr string) string {
	h.t.Helper()
	h.deliver()
	h.mailer.mu.Lock()
	defer h.mailer.mu.Unlock()
	for i := len(h.mailer.msgs) - 1; i >= 0; i-- {
		m := h.mailer.msgs[i]
		if m.To != addr || !strings.Contains(m.Subject, "code") {
			continue
		}
		if g := codeRe.FindStringSubmatch(m.Text); g != nil {
			return g[1]
		}
	}
	h.t.Fatalf("no code mailed to %s", addr)
	return ""
}

func (h *harness) mailCount(addr, subjectPart string) int {
	h.deliver()
	h.mailer.mu.Lock()
	defer h.mailer.mu.Unlock()
	n := 0
	for _, m := range h.mailer.msgs {
		if m.To == addr && strings.Contains(m.Subject, subjectPart) {
			n++
		}
	}
	return n
}

func totp(t *testing.T, secret string, offset int64) string {
	t.Helper()
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	return mfa.TOTPCode(raw, mfa.TOTPStep(time.Now())+offset)
}

// passkeyDevice is a virtual authenticator holding one credential.
type passkeyDevice struct {
	rp   vw.RelyingParty
	auth vw.Authenticator
	cred vw.Credential
}

func newPasskeyDevice(origin string) *passkeyDevice {
	return &passkeyDevice{
		rp:   vw.RelyingParty{ID: "id.localhost", Name: "Central Auth", Origin: origin},
		auth: vw.NewAuthenticator(),
		cred: vw.NewCredential(vw.KeyTypeEC2),
	}
}

func publicKeyJSON(t *testing.T, r resp) string {
	t.Helper()
	if r.code != 200 {
		t.Fatalf("options: %d %v", r.code, r.body)
	}
	b, _ := json.Marshal(r.body["public_key"])
	return string(b)
}

func toMap(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func (d *passkeyDevice) register(t *testing.T, b *browser, name string) resp {
	t.Helper()
	opts, err := vw.ParseAttestationOptions(publicKeyJSON(t, b.do("POST", "/api/account/passkeys/options", nil)))
	if err != nil {
		t.Fatal(err)
	}
	d.auth.Options.UserHandle = []byte(opts.UserID)
	att := vw.CreateAttestationResponse(d.rp, d.auth, d.cred, *opts)
	d.auth.AddCredential(d.cred)
	return b.do("POST", "/api/account/passkeys", map[string]any{"name": name, "credential": toMap(t, att)})
}

// assertion answers the options returned by optionsPath.
func (d *passkeyDevice) assertion(t *testing.T, b *browser, optionsPath string, body any) map[string]any {
	t.Helper()
	opts, err := vw.ParseAssertionOptions(publicKeyJSON(t, b.do("POST", optionsPath, body)))
	if err != nil {
		t.Fatal(err)
	}
	return toMap(t, vw.CreateAssertionResponse(d.rp, d.auth, d.cred, *opts))
}

// ---------------------------------------------------------------------------

func TestAuthenticatorAppMFA(t *testing.T) {
	h := newHarness(t)
	const email, pw = "mfa.totp@example.jp", "a long and unique passphrase"
	h.signedUp(email, pw, "Hanako")

	b := h.browser("203.0.113.30")
	if r := b.login(email, pw); r.code != 200 || r.body["done"] != true {
		t.Fatalf("login: %d %v", r.code, r.body)
	}
	if r := b.do("GET", "/api/account/security", nil); r.code != 200 || r.body["mfa_enabled"] != false || r.body["reauth_expires_at"] == nil {
		t.Fatalf("security: %d %v", r.code, r.body)
	}

	// Sensitive changes need a recent sign-in or confirmation.
	b.ageSession()
	if r := b.do("POST", "/api/account/totp", nil); r.code != 403 || r.errCode() != "reauthentication_required" {
		t.Fatalf("stale session must reconfirm: %d %v", r.code, r.body)
	}
	if r := b.do("POST", "/api/account/reauth", map[string]string{"method": "password", "password": "wrong password here"}); r.code != 401 {
		t.Fatalf("reauth wrong password: %d %v", r.code, r.body)
	}
	if r := b.do("POST", "/api/account/reauth", map[string]string{"method": "password", "password": pw}); r.code != 200 || r.body["expires_at"] == nil {
		t.Fatalf("reauth: %d %v", r.code, r.body)
	}

	// Enrol: the secret is only active once a code from the app proves it.
	r := b.do("POST", "/api/account/totp", nil)
	secret, _ := r.body["secret"].(string)
	if r.code != 200 || secret == "" || !strings.HasPrefix(r.body["uri"].(string), "otpauth://totp/") {
		t.Fatalf("begin totp: %d %v", r.code, r.body)
	}
	var sealed []byte
	_ = h.st.Pool.QueryRow(context.Background(), "SELECT secret FROM totp_credentials").Scan(&sealed)
	if raw, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret); strings.Contains(string(sealed), string(raw)) {
		t.Fatal("the TOTP seed must be encrypted at rest")
	}
	if r := b.do("POST", "/api/account/totp/confirm", map[string]string{"code": "000000"}); r.code != 401 || r.errCode() != "invalid_code" {
		t.Fatalf("confirm wrong code: %d %v", r.code, r.body)
	}
	usedCode := totp(t, secret, 0)
	r = b.do("POST", "/api/account/totp/confirm", map[string]string{"code": usedCode})
	recovery := strs(r.body["recovery_codes"])
	if r.code != 200 || len(recovery) != 10 {
		t.Fatalf("confirm: %d %v", r.code, r.body)
	}
	if h.mailCount(email, "Security settings changed") != 1 {
		t.Fatal("enabling 2FA must email the owner")
	}

	// A new browser now needs the second step; the password alone opens nothing.
	c := h.browser("203.0.113.31")
	r = c.login(email, pw)
	if r.code != 200 || r.body["done"] != false || r.flow()["step"] != "mfa" || !slices.Equal(r.methods(), []string{"totp", "recovery"}) {
		t.Fatalf("password with 2FA: %d %v", r.code, r.body)
	}
	if c.cookies["__Host-ca_sid"] != "" || c.do("GET", "/api/auth/session", nil).code != 401 {
		t.Fatal("no session before the second step")
	}
	if r := c.do("POST", "/api/auth/login/password", map[string]string{"password": pw}); r.code != 409 || r.errCode() != "flow_step_mismatch" {
		t.Fatalf("the password step cannot be replayed to skip MFA: %d %v", r.code, r.body)
	}
	if r := c.do("GET", "/api/auth/flow", nil); r.body["step"] != "mfa" || !slices.Equal(r.methods(), []string{"totp", "recovery"}) {
		t.Fatalf("flow resumes at mfa: %v", r.body)
	}
	// The code already used for enrolment cannot be replayed.
	if r := c.do("POST", "/api/auth/login/mfa", map[string]string{"method": "totp", "code": usedCode}); r.code != 401 || r.errCode() != "invalid_code" {
		t.Fatalf("replayed TOTP: %d %v", r.code, r.body)
	}
	// A method the account doesn't have is refused.
	if r := c.do("POST", "/api/auth/login/mfa", map[string]string{"method": "email", "code": "123456"}); r.code != 409 {
		t.Fatalf("unavailable method: %d %v", r.code, r.body)
	}
	r = c.do("POST", "/api/auth/login/mfa", map[string]string{"method": "totp", "code": totp(t, secret, 1)})
	if r.code != 200 || r.body["done"] != true || r.body["redirect_to"] != "/account" {
		t.Fatalf("totp: %d %v", r.code, r.body)
	}
	if amr := c.amr(); !slices.Equal(amr, []string{"pwd", "otp", "mfa"}) {
		t.Fatalf("amr = %v", amr)
	}

	t.Run("recovery codes are single use and announced", func(t *testing.T) {
		d := h.browser("203.0.113.32")
		d.login(email, pw)
		lower := strings.ToLower(strings.ReplaceAll(recovery[0], "-", " ")) // typed loosely
		if r := d.do("POST", "/api/auth/login/mfa", map[string]any{"method": "recovery", "code": lower}); r.code != 200 || r.body["done"] != true {
			t.Fatalf("recovery: %d %v", r.code, r.body)
		}
		if amr := d.amr(); !slices.Contains(amr, "recovery") || !slices.Contains(amr, "mfa") {
			t.Fatalf("amr = %v", amr)
		}
		e := h.browser("203.0.113.33")
		e.login(email, pw)
		if r := e.do("POST", "/api/auth/login/mfa", map[string]any{"method": "recovery", "code": recovery[0]}); r.code != 401 {
			t.Fatalf("reused recovery code: %d %v", r.code, r.body)
		}
		if h.mailCount(email, "Security settings changed") != 2 {
			t.Fatal("using a recovery code must email the owner")
		}
	})

	t.Run("remember this browser, then forget it", func(t *testing.T) {
		d := h.browser("203.0.113.34")
		d.login(email, pw)
		if r := d.do("POST", "/api/auth/login/mfa", map[string]any{"method": "recovery", "code": recovery[1], "remember_device": true}); r.code != 200 {
			t.Fatalf("recovery+remember: %d %v", r.code, r.body)
		}
		if d.cookies["__Host-ca_device"] == "" {
			t.Fatal("device cookie expected")
		}
		d.do("POST", "/api/auth/logout", nil)
		r := d.login(email, pw)
		if r.code != 200 || r.body["done"] != true {
			t.Fatalf("remembered browser skips the second step: %d %v", r.code, r.body)
		}
		// Honest amr: this sign-in used the password only.
		if amr := d.amr(); !slices.Equal(amr, []string{"pwd"}) {
			t.Fatalf("amr = %v", amr)
		}
		// Another browser is not remembered.
		if r := h.browser("203.0.113.35").login(email, pw); r.body["done"] != false {
			t.Fatal("other browsers still need the second step")
		}
		if r := d.do("DELETE", "/api/account/trusted-devices", nil); r.code != 204 {
			t.Fatalf("forget: %d", r.code)
		}
		d.do("POST", "/api/auth/logout", nil)
		if r := d.login(email, pw); r.body["done"] != false {
			t.Fatal("forgotten browser must ask again")
		}
	})

	t.Run("wrong codes end the flow; the account limit alerts the owner", func(t *testing.T) {
		h.exec("DELETE FROM rate_limits")
		d := h.browser("203.0.113.36")
		d.login(email, pw)
		for i := 0; i < 5; i++ {
			d.do("POST", "/api/auth/login/mfa", map[string]string{"method": "totp", "code": "000000"})
		}
		if r := d.do("POST", "/api/auth/login/mfa", map[string]string{"method": "totp", "code": totp(t, secret, 0)}); r.errCode() != "flow_expired" {
			t.Fatalf("flow must end after 5 failures: %d %v", r.code, r.body)
		}
		// Across fresh flows the per-account limit (10 / 15 min) applies.
		e := h.browser("203.0.113.37")
		e.login(email, pw)
		var last resp
		for i := 0; i < 5; i++ {
			last = e.do("POST", "/api/auth/login/mfa", map[string]string{"method": "totp", "code": "000000"})
		}
		f := h.browser("203.0.113.38")
		f.login(email, pw)
		last = f.do("POST", "/api/auth/login/mfa", map[string]string{"method": "totp", "code": "000000"})
		if last.code != 429 {
			t.Fatalf("11th second-step attempt must be limited: %d %v", last.code, last.body)
		}
		if h.mailCount(email, "Security settings changed") != 4 { // enabled, 2 recovery codes used, limit
			t.Fatal("tripping the MFA limit must alert the owner")
		}
		h.exec("DELETE FROM rate_limits")
	})

	t.Run("removing the last factor drops recovery codes", func(t *testing.T) {
		b.ageSession()
		if r := b.do("DELETE", "/api/account/totp", nil); r.code != 403 {
			t.Fatalf("disable without reconfirming: %d", r.code)
		}
		h.exec("UPDATE totp_credentials SET last_used_step = 0")
		if r := b.do("POST", "/api/account/reauth", map[string]string{"method": "totp", "code": totp(t, secret, 0)}); r.code != 200 {
			t.Fatalf("reauth with totp: %d %v", r.code, r.body)
		}
		if r := b.do("DELETE", "/api/account/totp", nil); r.code != 204 {
			t.Fatalf("disable: %d %v", r.code, r.body)
		}
		r := b.do("GET", "/api/account/security", nil)
		if r.body["mfa_enabled"] != false || r.body["recovery_codes_remaining"].(float64) != 0 {
			t.Fatalf("after disabling: %v", r.body)
		}
		if r := h.browser("203.0.113.39").login(email, pw); r.body["done"] != true {
			t.Fatalf("single step again: %v", r.body)
		}
	})
}

func TestPasskeys(t *testing.T) {
	h := newHarness(t)
	const email, pw = "passkey.user@example.jp", "a long and unique passphrase"
	h.signedUp(email, pw, "Ken")
	b := h.browser("203.0.113.40")
	b.login(email, pw)

	dev := newPasskeyDevice("https://id.localhost")
	r := dev.register(t, b, "Test laptop")
	if r.code != 200 || len(strs(r.body["recovery_codes"])) != 10 {
		t.Fatalf("register passkey: %d %v", r.code, r.body)
	}
	if r := b.do("GET", "/api/account/security", nil); len(r.body["passkeys"].([]any)) != 1 || r.body["mfa_enabled"] != true {
		t.Fatalf("security: %v", r.body)
	}
	// The same authenticator is excluded from a second registration.
	opts := publicKeyJSON(t, b.do("POST", "/api/account/passkeys/options", nil))
	if !strings.Contains(opts, "excludeCredentials") {
		t.Fatal("existing credentials must be excluded")
	}
	var handle []byte
	_ = h.st.Pool.QueryRow(context.Background(), "SELECT webauthn_handle FROM users WHERE email = $1", email).Scan(&handle)
	if len(handle) != 32 || strings.Contains(string(dev.auth.Options.UserHandle), email) {
		t.Fatal("the user handle must be 32 random bytes, not an identifier")
	}

	t.Run("username-less sign-in is complete on its own", func(t *testing.T) {
		c := h.browser("203.0.113.41")
		cred := dev.assertion(t, c, "/api/auth/login/passkey/options", map[string]string{"return_to": "/account?x=1"})
		r := c.do("POST", "/api/auth/login/passkey", map[string]any{"credential": cred})
		if r.code != 200 || r.body["done"] != true || r.body["redirect_to"] != "/account?x=1" {
			t.Fatalf("passkey login: %d %v", r.code, r.body)
		}
		if amr := c.amr(); !slices.Equal(amr, []string{"hwk", "mfa"}) {
			t.Fatalf("amr = %v", amr)
		}
		// The challenge was single use.
		c.do("POST", "/api/auth/logout", nil)
		if r := c.do("POST", "/api/auth/login/passkey", map[string]any{"credential": cred}); r.code == 200 {
			t.Fatal("assertion replay accepted")
		}
	})

	t.Run("a phishing origin or unknown key is refused", func(t *testing.T) {
		phish := newPasskeyDevice("https://id-localhost.example")
		phish.auth, phish.cred = dev.auth, dev.cred
		c := h.browser("203.0.113.42")
		cred := phish.assertion(t, c, "/api/auth/login/passkey/options", map[string]string{})
		if r := c.do("POST", "/api/auth/login/passkey", map[string]any{"credential": cred}); r.code != 401 || r.errCode() != "passkey_failed" {
			t.Fatalf("wrong origin: %d %v", r.code, r.body)
		}
		stranger := newPasskeyDevice("https://id.localhost")
		stranger.auth.Options.UserHandle = dev.auth.Options.UserHandle // claims to be the user
		stranger.auth.AddCredential(stranger.cred)
		cred = stranger.assertion(t, c, "/api/auth/login/passkey/options", map[string]string{})
		if r := c.do("POST", "/api/auth/login/passkey", map[string]any{"credential": cred}); r.code != 401 {
			t.Fatalf("unregistered key: %d %v", r.code, r.body)
		}
	})

	t.Run("the passkey is also the second step after a password", func(t *testing.T) {
		c := h.browser("203.0.113.43")
		r := c.login(email, pw)
		if r.body["done"] != false || !slices.Equal(r.methods(), []string{"passkey", "recovery"}) {
			t.Fatalf("password with passkey: %v", r.body)
		}
		cred := dev.assertion(t, c, "/api/auth/login/mfa/passkey/options", nil)
		r = c.do("POST", "/api/auth/login/mfa/passkey", map[string]any{"credential": cred})
		if r.code != 200 || r.body["done"] != true {
			t.Fatalf("mfa passkey: %d %v", r.code, r.body)
		}
		if amr := c.amr(); !slices.Equal(amr, []string{"pwd", "hwk", "mfa"}) {
			t.Fatalf("amr = %v", amr)
		}
	})

	t.Run("confirm identity with a passkey, rename, remove", func(t *testing.T) {
		b.ageSession()
		var id string
		for _, k := range b.do("GET", "/api/account/security", nil).body["passkeys"].([]any) {
			id = k.(map[string]any)["id"].(string)
		}
		if r := b.do("PATCH", "/api/account/passkeys/"+id, map[string]string{"name": "仕事用 MacBook"}); r.code != 204 {
			t.Fatalf("rename: %d %v", r.code, r.body)
		}
		if r := b.do("DELETE", "/api/account/passkeys/"+id, nil); r.code != 403 {
			t.Fatalf("delete without reconfirming: %d", r.code)
		}
		cred := dev.assertion(t, b, "/api/account/reauth/passkey/options", nil)
		if r := b.do("POST", "/api/account/reauth/passkey", map[string]any{"credential": cred}); r.code != 200 {
			t.Fatalf("reauth passkey: %d %v", r.code, r.body)
		}
		// Another user's session cannot delete this passkey.
		const other = "someone.else@example.jp"
		h.signedUp(other, pw, "Other")
		o := h.browser("203.0.113.44")
		o.login(other, pw)
		if r := o.do("DELETE", "/api/account/passkeys/"+id, nil); r.code != 404 {
			t.Fatalf("foreign delete: %d", r.code)
		}
		if r := b.do("DELETE", "/api/account/passkeys/"+id, nil); r.code != 204 {
			t.Fatalf("delete: %d %v", r.code, r.body)
		}
		if h.mailCount(email, "Security settings changed") != 2 {
			t.Fatal("adding and removing a passkey must each email the owner")
		}
		c := h.browser("203.0.113.45")
		cred = dev.assertion(t, c, "/api/auth/login/passkey/options", map[string]string{})
		if r := c.do("POST", "/api/auth/login/passkey", map[string]any{"credential": cred}); r.code != 401 {
			t.Fatalf("removed passkey still signs in: %d", r.code)
		}
	})
}

func TestEmailCodes(t *testing.T) {
	h := newHarness(t)
	const email, pw = "code.user@example.jp", "a long and unique passphrase"
	h.signedUp(email, pw, "Yui")

	identify := func(b *browser, addr string) {
		t.Helper()
		if r := b.do("POST", "/api/auth/login/identify", map[string]string{"email": addr}); r.code != 200 {
			t.Fatalf("identify: %d %v", r.code, r.body)
		}
	}

	t.Run("sign in with an emailed code instead of the password", func(t *testing.T) {
		b := h.browser("203.0.113.50")
		identify(b, email)
		r := b.do("POST", "/api/auth/login/code/send", nil)
		if r.code != 200 || r.body["step"] != "email_code" || r.body["code_sent_at"] == nil {
			t.Fatalf("send: %d %v", r.code, r.body)
		}
		if r := b.do("POST", "/api/auth/login/code/send", nil); r.code != 429 || r.errCode() != "code_resend_too_soon" {
			t.Fatalf("immediate resend: %d %v", r.code, r.body)
		}
		code := h.codeMailedTo(email)
		if r := b.do("POST", "/api/auth/login/code", map[string]string{"code": "000000"}); r.code != 401 || r.errCode() != "invalid_code" {
			t.Fatalf("wrong code: %d %v", r.code, r.body)
		}
		// Full-width digits (Japanese IME) are accepted.
		fw := strings.Map(func(r rune) rune { return '０' + (r - '0') }, code)
		r = b.do("POST", "/api/auth/login/code", map[string]string{"code": fw})
		if r.code != 200 || r.body["done"] != true {
			t.Fatalf("code: %d %v", r.code, r.body)
		}
		if amr := b.amr(); !slices.Equal(amr, []string{"email"}) {
			t.Fatalf("amr = %v", amr)
		}
	})

	t.Run("unknown addresses look identical and cannot complete", func(t *testing.T) {
		b := h.browser("203.0.113.51")
		identify(b, "nobody.here@example.jp")
		r := b.do("POST", "/api/auth/login/code/send", nil)
		if r.code != 200 || r.body["step"] != "email_code" {
			t.Fatalf("send to unknown: %d %v", r.code, r.body)
		}
		if h.mailCount("nobody.here@example.jp", "") != 0 {
			t.Fatal("nothing may be sent to an unknown address")
		}
		for _, guess := range []string{"", "000000", "123456"} {
			if r := b.do("POST", "/api/auth/login/code", map[string]string{"code": guess}); r.code != 401 {
				t.Fatalf("guess %q on unknown account: %d %v", guess, r.code, r.body)
			}
		}
	})

	t.Run("a code allows five guesses", func(t *testing.T) {
		h.exec("DELETE FROM rate_limits")
		b := h.browser("203.0.113.52")
		identify(b, email)
		b.do("POST", "/api/auth/login/code/send", nil)
		code := h.codeMailedTo(email)
		for i := 0; i < 5; i++ {
			b.do("POST", "/api/auth/login/code", map[string]string{"code": "999999"})
		}
		// The code is spent (and so is the flow).
		if r := b.do("POST", "/api/auth/login/code", map[string]string{"code": code}); r.code == 200 || (r.errCode() != "code_expired" && r.errCode() != "flow_expired") {
			t.Fatalf("right code after 5 wrong guesses: %d %v", r.code, r.body)
		}
	})

	t.Run("email as the second step, and password after an emailed code", func(t *testing.T) {
		h.exec("DELETE FROM rate_limits")
		b := h.browser("203.0.113.53")
		b.login(email, pw)
		if r := b.do("PUT", "/api/account/email-mfa", map[string]bool{"enabled": true}); r.code != 200 || len(strs(r.body["recovery_codes"])) != 10 {
			t.Fatalf("enable email mfa: %d %v", r.code, r.body)
		}

		c := h.browser("203.0.113.54")
		r := c.login(email, pw)
		if r.body["done"] != false || !slices.Equal(r.methods(), []string{"email", "recovery"}) {
			t.Fatalf("password with email 2FA: %v", r.body)
		}
		if r := c.do("POST", "/api/auth/login/code/send", nil); r.code != 200 || r.body["step"] != "mfa" {
			t.Fatalf("send at mfa: %d %v", r.code, r.body)
		}
		r = c.do("POST", "/api/auth/login/mfa", map[string]string{"method": "email", "code": h.codeMailedTo(email)})
		if r.code != 200 || r.body["done"] != true {
			t.Fatalf("email mfa: %d %v", r.code, r.body)
		}
		if amr := c.amr(); !slices.Equal(amr, []string{"pwd", "email", "mfa"}) {
			t.Fatalf("amr = %v", amr)
		}

		// Signed in with an emailed code: email cannot count twice, so the
		// password is the second step.
		h.exec("DELETE FROM rate_limits")
		d := h.browser("203.0.113.55")
		identify(d, email)
		d.do("POST", "/api/auth/login/code/send", nil)
		r = d.do("POST", "/api/auth/login/code", map[string]string{"code": h.codeMailedTo(email)})
		if r.body["done"] != false || !slices.Equal(r.methods(), []string{"password"}) {
			t.Fatalf("email code with email 2FA: %v", r.body)
		}
		if r := d.do("POST", "/api/auth/login/mfa", map[string]string{"method": "password", "password": "wrong password value"}); r.code != 401 {
			t.Fatalf("wrong password at mfa: %d", r.code)
		}
		r = d.do("POST", "/api/auth/login/mfa", map[string]string{"method": "password", "password": pw})
		if r.code != 200 || r.body["done"] != true {
			t.Fatalf("password as second step: %d %v", r.code, r.body)
		}
		if amr := d.amr(); !slices.Equal(amr, []string{"email", "pwd", "mfa"}) {
			t.Fatalf("amr = %v", amr)
		}
	})

	t.Run("new-device alerts skip the first device only", func(t *testing.T) {
		const fresh = "devices.user@example.jp"
		h.signedUp(fresh, pw, "Dev")
		h.browser("203.0.113.60").login(fresh, pw)
		if h.mailCount(fresh, "New sign-in") != 0 {
			t.Fatal("the first device is the user signing up: no alert")
		}
		x := h.browser("203.0.113.61")
		x.login(fresh, pw)
		if h.mailCount(fresh, "New sign-in") != 1 {
			t.Fatal("a second device must be announced")
		}
		x.do("POST", "/api/auth/logout", nil)
		x.login(fresh, pw)
		if h.mailCount(fresh, "New sign-in") != 1 {
			t.Fatal("a known device must not be announced again")
		}
	})
}
