//go:build integration

package app

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"centralauth/internal/api"
	"centralauth/internal/config"
	"centralauth/internal/jobs"
	"centralauth/internal/mail"
	"centralauth/internal/observability"
	"centralauth/internal/store"
	"centralauth/internal/testutil/pgtest"
	"centralauth/internal/web"
	"testing/fstest"
)

// --- harness ---

type capturedMail struct {
	mu   sync.Mutex
	msgs []mail.Message
}

func (c *capturedMail) Send(_ context.Context, m mail.Message) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.msgs = append(c.msgs, m)
	return nil
}

type harness struct {
	t       *testing.T
	st      *store.Store
	handler http.Handler
	mailer  *capturedMail
	deliver func()
}

func newHarness(t *testing.T, opts ...func(*config.Config)) *harness {
	t.Helper()
	st := pgtest.Start(t, true)
	cfg := &config.Config{
		Env:            config.EnvTest,
		PublicURL:      &url.URL{Scheme: "https", Host: "id.localhost"},
		AdminURL:       &url.URL{Scheme: "https", Host: "idadmin.localhost"},
		KEK:            bytes.Repeat([]byte{1}, 32),
		PasswordPepper: bytes.Repeat([]byte{2}, 32),
		Session:        config.SessionConfig{IdleTTL: time.Hour, AbsoluteTTL: 24 * time.Hour, FlowTTL: 15 * time.Minute},
		Password:       config.PasswordConfig{MinLength: 12, MemoryKiB: 19 * 1024, Iterations: 1, Parallelism: 1},
		Mail:           config.MailConfig{Driver: "log", FromAddr: "noreply@id.localhost"},
		// Real production limits: the rate-limit tests depend on them.
		RateLimitMultiplier: 1,
		OIDC:                config.OIDCConfig{SigningAlg: "RS256", KeyRotation: 90 * 24 * time.Hour, KeyRetain: 14 * 24 * time.Hour},
	}
	for _, o := range opts {
		o(cfg)
	}
	svc, err := buildServices(cfg, st, pgtest.Quiet())
	if err != nil {
		t.Fatal(err)
	}
	captured := &capturedMail{}
	deliverer := mail.NewDeliverer(st.Q, svc.kek, captured, svc.settings.ProductName, pgtest.Quiet())
	d := routerDeps{
		cfg: cfg, logger: pgtest.Quiet(), metrics: observability.NewMetrics(),
		public: &api.Public{Settings: svc.settings, Identity: svc.identity, Flows: svc.flows, Sessions: svc.sessions, MFA: svc.mfa},
		admin:  &api.Admin{Config: cfg, Settings: svc.settings},
		spa:    web.NewSPA(fstest.MapFS{"index.html": {Data: []byte("spa")}}),
	}
	// The worker's job list must at least construct against the real store.
	registerJobs(jobs.NewRunner(st, pgtest.Quiet(), nil), cfg, st, svc, pgtest.Quiet())
	return &harness{
		t: t, st: st, handler: newPublicRouter(d), mailer: captured,
		deliver: func() {
			if err := deliverer.RunOnce(context.Background()); err != nil {
				t.Fatal(err)
			}
		},
	}
}

// browser is a minimal cookie-keeping client talking to the router directly.
type browser struct {
	h       *harness
	ip      string
	cookies map[string]string
}

func (h *harness) browser(ip string) *browser {
	return &browser{h: h, ip: ip, cookies: map[string]string{}}
}

type resp struct {
	code int
	body map[string]any
	hdr  http.Header
}

func (b *browser) do(method, path string, body any) resp {
	b.h.t.Helper()
	var rd *bytes.Reader
	if body != nil {
		buf, _ := json.Marshal(body)
		rd = bytes.NewReader(buf)
	} else {
		rd = bytes.NewReader(nil)
	}
	r := httptest.NewRequest(method, "https://id.localhost"+path, rd)
	r.RemoteAddr = b.ip + ":40000"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("User-Agent", "integration-test")
	for k, v := range b.cookies {
		r.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	rec := httptest.NewRecorder()
	b.h.handler.ServeHTTP(rec, r)
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" {
				b.h.t.Fatalf("cookie %s lacks hardening: %+v", c.Name, c)
			}
			b.cookies[c.Name] = c.Value
		}
	}
	out := resp{code: rec.Code, hdr: rec.Header(), body: map[string]any{}}
	_ = json.Unmarshal(rec.Body.Bytes(), &out.body)
	return out
}

func (r resp) errCode() string { s, _ := r.body["code"].(string); return s }

func (b *browser) login(email, password string) resp {
	b.h.t.Helper()
	if r := b.do("POST", "/api/auth/login/identify", map[string]string{"email": email}); r.code != 200 {
		b.h.t.Fatalf("identify: %d %v", r.code, r.body)
	}
	return b.do("POST", "/api/auth/login/password", map[string]string{"password": password})
}

var tokenRe = regexp.MustCompile(`#token=([A-Za-z0-9_\-]+)`)

// lastMailTo delivers the outbox and returns the newest message to addr.
func (h *harness) lastMailTo(addr string) mail.Message {
	h.t.Helper()
	h.deliver()
	h.mailer.mu.Lock()
	defer h.mailer.mu.Unlock()
	for i := len(h.mailer.msgs) - 1; i >= 0; i-- {
		if h.mailer.msgs[i].To == addr {
			return h.mailer.msgs[i]
		}
	}
	h.t.Fatalf("no mail to %s", addr)
	return mail.Message{}
}

func tokenIn(t *testing.T, m mail.Message) string {
	t.Helper()
	g := tokenRe.FindStringSubmatch(m.Text)
	if g == nil {
		t.Fatalf("no token link in mail %q", m.Subject)
	}
	return g[1]
}

func (h *harness) auditCount(action string) int {
	var n int
	if err := h.st.Pool.QueryRow(context.Background(), "SELECT count(*) FROM audit_events WHERE action = $1", action).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

// --- the lifecycle ---

func TestIdentityLifecycle(t *testing.T) {
	h := newHarness(t)
	b := h.browser("203.0.113.10")
	const email = "taro@example.jp"
	const pw = "a long and unique passphrase"

	// Register.
	r := b.do("POST", "/api/auth/registration", map[string]string{"email": "Taro@Example.JP", "password": pw, "name": "山田 太郎", "locale": "ja"})
	if r.code != 202 || r.body["status"] != "accepted" {
		t.Fatalf("register: %d %v", r.code, r.body)
	}
	verifyMail := h.lastMailTo(email)
	if !strings.Contains(verifyMail.Subject, "メールアドレスの確認") {
		t.Fatalf("verification mail should be Japanese, got %q", verifyMail.Subject)
	}
	verifyToken := tokenIn(t, verifyMail)

	// The outbox payload is wiped once sent.
	var payloadLeft int
	_ = h.st.Pool.QueryRow(context.Background(), "SELECT count(*) FROM email_outbox WHERE payload IS NOT NULL AND status='sent'").Scan(&payloadLeft)
	if payloadLeft != 0 {
		t.Fatal("sent email payloads must be wiped")
	}

	// Correct password but unverified: told so (password proven first).
	if r := b.login(email, pw); r.code != 403 || r.errCode() != "email_not_verified" {
		t.Fatalf("unverified login: %d %v", r.code, r.body)
	}

	// Verify; the token is single use.
	if r := b.do("POST", "/api/auth/email-verification", map[string]string{"token": verifyToken}); r.code != 200 || r.body["email"] != email {
		t.Fatalf("verify: %d %v", r.code, r.body)
	}
	if r := b.do("POST", "/api/auth/email-verification", map[string]string{"token": verifyToken}); r.code != 400 || r.errCode() != "invalid_token" {
		t.Fatalf("token reuse: %d %v", r.code, r.body)
	}

	// Wrong password and unknown account are indistinguishable.
	wrong := b.login(email, "not the right password at all")
	unknown := b.login("nobody@example.jp", pw)
	if wrong.code != 401 || unknown.code != 401 || wrong.errCode() != unknown.errCode() || wrong.errCode() != "invalid_credentials" {
		t.Fatalf("wrong=%d %v unknown=%d %v", wrong.code, wrong.body, unknown.code, unknown.body)
	}

	// Sign in.
	r = b.login(email, pw)
	if r.code != 200 || r.body["redirect_to"] != "/account" {
		t.Fatalf("login: %d %v", r.code, r.body)
	}
	if b.cookies["__Host-ca_sid"] == "" || b.cookies["__Host-ca_flow"] != "" {
		t.Fatalf("session cookie set and flow cookie cleared expected, got %v", b.cookies)
	}
	var stored int
	_ = h.st.Pool.QueryRow(context.Background(), "SELECT count(*) FROM sessions WHERE token_hash = sha256(convert_to($1, 'UTF8'))", b.cookies["__Host-ca_sid"]).Scan(&stored)
	if stored != 1 {
		t.Fatal("session must be stored as the sha256 of the cookie")
	}
	r = b.do("GET", "/api/auth/session", nil)
	user, _ := r.body["user"].(map[string]any)
	if r.code != 200 || user["email"] != email || user["email_verified"] != true || user["name"] != "山田 太郎" {
		t.Fatalf("session: %d %v", r.code, r.body)
	}

	// A second browser for the same account (to observe the reset revoking it).
	other := h.browser("198.51.100.20")
	if r := other.login(email, pw); r.code != 200 {
		t.Fatalf("second login: %d", r.code)
	}

	// Registering the same address again: same 202, owner gets a notice.
	if r := h.browser("192.0.2.5").do("POST", "/api/auth/registration", map[string]string{"email": email, "password": "another long passphrase", "name": "Attacker"}); r.code != 202 {
		t.Fatalf("duplicate register: %d", r.code)
	}
	if h.mailCount(email, "アカウント登録のリクエスト") != 1 {
		t.Fatal("expected an account-exists notice")
	}

	// Password reset: request, weak password rejected without burning the token, then success.
	if r := b.do("POST", "/api/auth/password-reset/request", map[string]string{"email": email}); r.code != 202 {
		t.Fatalf("reset request: %d", r.code)
	}
	if r := b.do("POST", "/api/auth/password-reset/request", map[string]string{"email": "ghost@example.jp"}); r.code != 202 {
		t.Fatalf("reset request for unknown address must look identical: %d", r.code)
	}
	resetToken := tokenIn(t, h.lastMailTo(email))
	if r := b.do("POST", "/api/auth/password-reset", map[string]string{"token": resetToken, "password": "short"}); r.code != 400 || r.errCode() != "password_too_short" {
		t.Fatalf("weak reset: %d %v", r.code, r.body)
	}
	const newPW = "an even longer brand new passphrase"
	if r := b.do("POST", "/api/auth/password-reset", map[string]string{"token": resetToken, "password": newPW}); r.code != 204 {
		t.Fatalf("reset: %d %v", r.code, r.body)
	}
	if r := b.do("POST", "/api/auth/password-reset", map[string]string{"token": resetToken, "password": newPW}); r.errCode() != "invalid_token" {
		t.Fatalf("reset token reuse: %v", r.body)
	}
	if m := h.lastMailTo(email); !strings.Contains(m.Subject, "パスワードが変更されました") {
		t.Fatalf("expected password-changed notice, got %q", m.Subject)
	}
	// Every existing session ended.
	if r := other.do("GET", "/api/auth/session", nil); r.code != 401 {
		t.Fatalf("reset must revoke other sessions: %d", r.code)
	}
	if r := b.login(email, pw); r.code != 401 {
		t.Fatal("old password must stop working")
	}
	if r := b.login(email, newPW); r.code != 200 {
		t.Fatalf("new password: %d %v", r.code, r.body)
	}

	// Logout.
	if r := b.do("POST", "/api/auth/logout", nil); r.code != 204 {
		t.Fatalf("logout: %d", r.code)
	}
	if r := b.do("GET", "/api/auth/session", nil); r.code != 401 || r.errCode() != "unauthenticated" {
		t.Fatalf("after logout: %d %v", r.code, r.body)
	}

	for _, a := range []string{"user.registered", "user.email_verified", "auth.login.succeeded", "auth.login.failed", "auth.password_reset.completed", "auth.logout"} {
		if h.auditCount(a) == 0 {
			t.Errorf("no audit event %s", a)
		}
	}
	var reasons []string
	rows, _ := h.st.Pool.Query(context.Background(), "SELECT details->>'reason' FROM audit_events WHERE action='auth.login.failed' ORDER BY id")
	for rows.Next() {
		var s *string
		_ = rows.Scan(&s)
		if s != nil {
			reasons = append(reasons, *s)
		}
	}
	rows.Close()
	if !strings.Contains(strings.Join(reasons, ","), "unknown_user") || !strings.Contains(strings.Join(reasons, ","), "bad_password") {
		t.Errorf("audit must keep the real failure reasons the API hides: %v", reasons)
	}
}

func TestLoginFlowProtections(t *testing.T) {
	h := newHarness(t)
	const email = "hanako@example.jp"
	const pw = "cherry blossoms in april rain"
	setup := h.browser("203.0.113.1")
	setup.do("POST", "/api/auth/registration", map[string]string{"email": email, "password": pw, "name": "Hanako", "locale": "en"})
	setup.do("POST", "/api/auth/email-verification", map[string]string{"token": tokenIn(t, h.lastMailTo(email))})

	t.Run("password step requires a flow bound to this browser", func(t *testing.T) {
		stranger := h.browser("203.0.113.2")
		if r := stranger.do("POST", "/api/auth/login/password", map[string]string{"password": pw}); r.code != 410 || r.errCode() != "flow_expired" {
			t.Fatalf("no flow: %d %v", r.code, r.body)
		}
	})

	t.Run("return_to is confined to our origin", func(t *testing.T) {
		b := h.browser("203.0.113.3")
		r := b.do("POST", "/api/auth/login/identify", map[string]string{"email": email, "return_to": "//evil.example/steal"})
		if r.body["return_to"] != "/account" {
			t.Fatalf("return_to = %v", r.body["return_to"])
		}
		r = b.do("POST", "/api/auth/login/identify", map[string]string{"email": email, "return_to": "/account/security"})
		if r.body["return_to"] != "/account/security" {
			t.Fatalf("return_to = %v", r.body["return_to"])
		}
	})

	t.Run("flow ends after five failures", func(t *testing.T) {
		b := h.browser("203.0.113.4")
		b.do("POST", "/api/auth/login/identify", map[string]string{"email": email})
		for i := 0; i < 5; i++ {
			if r := b.do("POST", "/api/auth/login/password", map[string]string{"password": "wrong guess number x"}); r.code != 401 {
				t.Fatalf("attempt %d: %d", i, r.code)
			}
		}
		if r := b.do("POST", "/api/auth/login/password", map[string]string{"password": pw}); r.errCode() != "flow_expired" {
			t.Fatalf("exhausted flow must not accept even the right password: %v", r.body)
		}
	})

	t.Run("per IP+account rate limit with Retry-After", func(t *testing.T) {
		b := h.browser("203.0.113.5")
		var last resp
		for i := 0; i < 9; i++ {
			last = b.login(email, "still the wrong password")
		}
		if last.code != 429 || last.errCode() != "rate_limited" || last.hdr.Get("Retry-After") == "" {
			t.Fatalf("expected 429 with Retry-After, got %d %v", last.code, last.body)
		}
		// The legitimate user on another IP is unaffected.
		if r := h.browser("198.51.100.9").login(email, pw); r.code != 200 {
			t.Fatalf("victim locked out from another IP: %d %v", r.code, r.body)
		}
	})

	t.Run("new login replaces the browser's previous session", func(t *testing.T) {
		b := h.browser("198.51.100.30")
		b.login(email, pw)
		first := b.cookies["__Host-ca_sid"]
		b.login(email, pw)
		if b.cookies["__Host-ca_sid"] == first {
			t.Fatal("session id must rotate on login")
		}
		old := h.browser("198.51.100.30")
		old.cookies["__Host-ca_sid"] = first
		if r := old.do("GET", "/api/auth/session", nil); r.code != 401 {
			t.Fatal("replaced session must be revoked")
		}
	})

	t.Run("validation and malformed input", func(t *testing.T) {
		b := h.browser("203.0.113.6")
		if r := b.do("POST", "/api/auth/login/identify", map[string]string{"email": "not-an-email"}); r.code != 400 || r.errCode() != "validation_failed" {
			t.Fatalf("bad email: %d %v", r.code, r.body)
		}
		r := b.do("POST", "/api/auth/registration", map[string]string{"email": "x@example.jp", "password": "hanako@example.jp is mine", "name": ""})
		if r.code != 400 || r.errCode() != "validation_failed" {
			t.Fatalf("missing name: %d %v", r.code, r.body)
		}
		if r := b.do("POST", "/api/auth/registration", map[string]string{"email": "x@example.jp", "password": "contains-xavier-name!", "name": "Xavier"}); r.errCode() != "password_contains_identifier" {
			t.Fatalf("identifier in password: %v", r.body)
		}
		raw := httptest.NewRequest("POST", "https://id.localhost/api/auth/login/identify", strings.NewReader("{not json"))
		raw.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.handler.ServeHTTP(rec, raw)
		if rec.Code != 400 || strings.Contains(rec.Body.String(), "invalid character") {
			t.Fatalf("malformed JSON must be a generic 400, got %d %s", rec.Code, rec.Body)
		}
	})

	t.Run("unverified accounts can be re-sent a link, quietly", func(t *testing.T) {
		h.deliver() // flush earlier mail (e.g. new-device alerts)
		b := h.browser("203.0.113.7")
		before := len(h.mailer.msgs)
		b.do("POST", "/api/auth/registration", map[string]string{"email": "late@example.jp", "password": "slow riser waiting patiently", "name": "Late"})
		h.deliver()
		if r := b.do("POST", "/api/auth/email-verification/resend", map[string]string{"email": "late@example.jp"}); r.code != 202 {
			t.Fatalf("resend: %d", r.code)
		}
		if r := b.do("POST", "/api/auth/email-verification/resend", map[string]string{"email": email}); r.code != 202 {
			t.Fatalf("resend for verified account must look identical: %d", r.code)
		}
		h.deliver()
		if len(h.mailer.msgs) != before+2 { // the original + one resend; nothing for the verified account
			t.Fatalf("mails: before=%d after=%d", before, len(h.mailer.msgs))
		}
	})
}
