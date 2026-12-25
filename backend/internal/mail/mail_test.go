package mail

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"centralauth/internal/crypto/envelope"
	"centralauth/internal/store/dbgen"
)

func TestRenderAllTemplatesBothLocales(t *testing.T) {
	data := Data{
		"name": "Taro", "link": "https://id.localhost/verify-email#token=abc",
		"expires_hours": "24", "expires_minutes": "30", "time": "2026-12-25 10:00 UTC",
		"reset_link": "https://id.localhost/forgot-password", "login_link": "https://id.localhost/login", "minutes": "15",
		"code": "123456", "device": "Chrome on macOS", "ip": "203.0.113.7", "account_link": "https://id.localhost/account",
		"event": "passkey_added", "detail": "MacBook",
	}
	for _, tpl := range []string{TplVerifyEmail, TplPasswordReset, TplPasswordChanged, TplAccountExists, TplAccountLocked, TplLoginCode, TplNewDevice, TplSecurityAlert} {
		for _, loc := range []string{"ja", "en"} {
			r, err := Render(tpl, loc, "Acme ID", data)
			if err != nil {
				t.Fatalf("%s/%s: %v", tpl, loc, err)
			}
			if r.Subject == "" || !strings.Contains(r.HTML, "Acme ID") || !strings.Contains(r.Text, "Acme ID") {
				t.Errorf("%s/%s: incomplete render", tpl, loc)
			}
			if loc == "ja" && !strings.Contains(r.HTML, `lang="ja"`) {
				t.Errorf("%s/ja: lang attribute missing", tpl)
			}
		}
	}
	if _, err := Render("nope", "en", "x", nil); err == nil {
		t.Fatal("unknown template must error")
	}
}

func TestRenderEscapesAndSanitizes(t *testing.T) {
	r, err := Render(TplVerifyEmail, "en", "Acme", Data{
		"name": `<script>alert(1)</script>`,
		"link": "javascript:alert(1)",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(r.HTML, "<script>alert") {
		t.Fatal("name not escaped in HTML")
	}
	if strings.Contains(r.HTML, `href="javascript:`) {
		t.Fatal("javascript: URL not sanitized")
	}
}

type fakeQ struct {
	rows   []dbgen.EmailOutbox
	sent   []uuid.UUID
	retry  []dbgen.MarkEmailRetryParams
	failed []dbgen.MarkEmailFailedParams
	queued []dbgen.EnqueueEmailParams
}

func (f *fakeQ) EnqueueEmail(_ context.Context, a dbgen.EnqueueEmailParams) error {
	f.queued = append(f.queued, a)
	f.rows = append(f.rows, dbgen.EmailOutbox{ID: a.ID, Template: a.Template, ToAddress: a.ToAddress, Locale: a.Locale, Payload: a.Payload, Attempts: 1})
	return nil
}
func (f *fakeQ) ClaimDueEmails(context.Context, int32) ([]dbgen.EmailOutbox, error) {
	r := f.rows
	f.rows = nil
	return r, nil
}
func (f *fakeQ) MarkEmailSent(_ context.Context, id uuid.UUID) error {
	f.sent = append(f.sent, id)
	return nil
}
func (f *fakeQ) MarkEmailRetry(_ context.Context, a dbgen.MarkEmailRetryParams) error {
	f.retry = append(f.retry, a)
	return nil
}
func (f *fakeQ) MarkEmailFailed(_ context.Context, a dbgen.MarkEmailFailedParams) error {
	f.failed = append(f.failed, a)
	return nil
}

type recSender struct {
	got []Message
	err error
}

func (s *recSender) Send(_ context.Context, m Message) error {
	s.got = append(s.got, m)
	return s.err
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func keys(t *testing.T) *envelope.Keyring {
	k, err := envelope.NewKeyring(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestOutboxRoundTripEncryptsPayload(t *testing.T) {
	k := keys(t)
	q := &fakeQ{}
	link := "https://id.localhost/reset-password#token=cpr_SECRET"
	if err := NewOutbox(k).Enqueue(context.Background(), q, Email{Template: TplPasswordReset, To: "a@b.jp", Locale: "en", Data: Data{"link": link, "expires_minutes": "30"}}); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(q.queued[0].Payload, []byte("cpr_SECRET")) {
		t.Fatal("payload stored in plaintext")
	}
	s := &recSender{}
	d := NewDeliverer(q, k, s, func(context.Context) string { return "Acme" }, quiet())
	if err := d.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(s.got) != 1 || !strings.Contains(s.got[0].Text, link) || len(q.sent) != 1 {
		t.Fatalf("not delivered: %+v", s.got)
	}
}

func TestDeliveryRetriesThenFails(t *testing.T) {
	k := keys(t)
	q := &fakeQ{}
	_ = NewOutbox(k).Enqueue(context.Background(), q, Email{Template: TplVerifyEmail, To: "a@b.jp", Data: Data{}})
	d := NewDeliverer(q, k, &recSender{err: errors.New("connection refused")}, func(context.Context) string { return "x" }, quiet())
	_ = d.RunOnce(context.Background())
	if len(q.retry) != 1 || len(q.failed) != 0 {
		t.Fatalf("transient error should retry: retry=%d failed=%d", len(q.retry), len(q.failed))
	}

	_ = NewOutbox(k).Enqueue(context.Background(), q, Email{Template: TplVerifyEmail, To: "a@b.jp", Data: Data{}})
	d.sender = &recSender{err: &PermanentError{errors.New("550 no such user")}}
	_ = d.RunOnce(context.Background())
	if len(q.failed) != 1 {
		t.Fatal("permanent error should fail immediately")
	}
}

func TestUndecryptablePayloadFails(t *testing.T) {
	q := &fakeQ{}
	_ = NewOutbox(keys(t)).Enqueue(context.Background(), q, Email{Template: TplVerifyEmail, To: "a@b.jp", Data: Data{}})
	other, _ := envelope.NewKeyring(bytes.Repeat([]byte{9}, 32))
	d := NewDeliverer(q, other, &recSender{}, func(context.Context) string { return "x" }, quiet())
	_ = d.RunOnce(context.Background())
	if len(q.failed) != 1 {
		t.Fatal("payload under unknown key must be abandoned")
	}
}

func TestBackoff(t *testing.T) {
	if Backoff(1) != 30*time.Second || Backoff(2) != time.Minute || Backoff(20) != time.Hour {
		t.Fatalf("backoff: %v %v %v", Backoff(1), Backoff(2), Backoff(20))
	}
}

func TestHTTPSender(t *testing.T) {
	var got map[string]string
	var key string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key = r.Header.Get("X-API-Key")
		_ = json.NewDecoder(r.Body).Decode(&got)
		if got["to"] == "bad@x" {
			w.WriteHeader(422)
		}
	}))
	defer srv.Close()
	s := NewHTTP(srv.URL, "k1", From{Address: "noreply@x"})
	if err := s.Send(context.Background(), Message{To: "a@b", Subject: "S", HTML: "<p>h</p>", Text: "t"}); err != nil {
		t.Fatal(err)
	}
	if key != "k1" || got["subject"] != "S" || got["body_text"] != "t" {
		t.Fatalf("payload %v key %s", got, key)
	}
	if err := s.Send(context.Background(), Message{To: "bad@x"}); !IsPermanent(err) {
		t.Fatalf("4xx should be permanent: %v", err)
	}
}

func TestSecurityAlertEvents(t *testing.T) {
	for ev := range alertText {
		for _, loc := range []string{"ja", "en"} {
			r, err := Render(TplSecurityAlert, loc, "X", Data{"event": ev, "detail": "D", "time": "t", "device": "d", "account_link": "https://x/account"})
			if err != nil || strings.Contains(r.Text, "%!") {
				t.Fatalf("%s/%s: %v %q", ev, loc, err, r.Text)
			}
		}
	}
	if _, err := Render(TplSecurityAlert, "en", "X", Data{"event": "nope"}); err == nil {
		t.Fatal("unknown event must fail")
	}
}
