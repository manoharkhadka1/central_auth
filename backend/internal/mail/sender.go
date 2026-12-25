// Package mail renders and delivers transactional email through a
// transactional outbox (see outbox.go).
package mail

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	gomail "github.com/wneessen/go-mail"
)

// Message is a rendered email ready for a transport.
type Message struct {
	To      string
	Subject string
	HTML    string
	Text    string
}

// Sender delivers one message. A *PermanentError means retrying is pointless.
type Sender interface {
	Send(ctx context.Context, m Message) error
}

type PermanentError struct{ Err error }

func (e *PermanentError) Error() string { return "permanent: " + e.Err.Error() }
func (e *PermanentError) Unwrap() error { return e.Err }

// From is the envelope sender.
type From struct {
	Name    string
	Address string
}

// --- SMTP ---

type SMTPConfig struct {
	Host     string
	Port     int
	Username string
	Password string
	TLS      string // none | starttls | tls
}

type SMTPSender struct {
	cfg  SMTPConfig
	from From
}

func NewSMTP(cfg SMTPConfig, from From) *SMTPSender { return &SMTPSender{cfg: cfg, from: from} }

func (s *SMTPSender) Send(ctx context.Context, m Message) error {
	opts := []gomail.Option{gomail.WithPort(s.cfg.Port), gomail.WithTimeout(15 * time.Second)}
	switch s.cfg.TLS {
	case "tls":
		opts = append(opts, gomail.WithSSL())
	case "starttls":
		opts = append(opts, gomail.WithTLSPolicy(gomail.TLSMandatory))
	default:
		opts = append(opts, gomail.WithTLSPolicy(gomail.NoTLS))
	}
	if s.cfg.Username != "" {
		opts = append(opts, gomail.WithSMTPAuth(gomail.SMTPAuthPlain),
			gomail.WithUsername(s.cfg.Username), gomail.WithPassword(s.cfg.Password))
	}
	client, err := gomail.NewClient(s.cfg.Host, opts...)
	if err != nil {
		return &PermanentError{err}
	}
	msg := gomail.NewMsg()
	if err := msg.FromFormat(s.from.Name, s.from.Address); err != nil {
		return &PermanentError{err}
	}
	if err := msg.To(m.To); err != nil {
		return &PermanentError{err}
	}
	msg.Subject(m.Subject)
	msg.SetMessageID()
	msg.SetDate()
	msg.SetBodyString(gomail.TypeTextPlain, m.Text)
	msg.AddAlternativeString(gomail.TypeTextHTML, m.HTML)
	return client.DialAndSendWithContext(ctx, msg)
}

// --- legacy HTTP email API (the one auth_service uses) ---

type HTTPSender struct {
	url    string
	apiKey string
	from   From
	client *http.Client
}

func NewHTTP(baseURL, apiKey string, from From) *HTTPSender {
	return &HTTPSender{url: strings.TrimRight(baseURL, "/") + "/api/send", apiKey: apiKey, from: from,
		client: &http.Client{Timeout: 15 * time.Second}}
}

func (s *HTTPSender) Send(ctx context.Context, m Message) error {
	body, _ := json.Marshal(map[string]string{
		"to": m.To, "from": s.from.Address, "subject": m.Subject,
		"body_html": m.HTML, "body_text": m.Text, "priority": "high",
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return &PermanentError{err}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", s.apiKey)
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	err = fmt.Errorf("email API status %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
		return &PermanentError{err}
	}
	return err
}

// --- log (tests and local runs without a mail server) ---

// LogSender records that a message would be sent, WITHOUT its body: bodies
// carry live reset/verification links, and logs are not a safe place for them.
// Configuration refuses this driver in production.
type LogSender struct{ Logger *slog.Logger }

func (s LogSender) Send(_ context.Context, m Message) error {
	s.Logger.Info("email (log driver; body withheld)", "to", m.To, "subject", m.Subject)
	return nil
}

// IsPermanent reports whether err should not be retried.
func IsPermanent(err error) bool {
	var p *PermanentError
	return errors.As(err, &p)
}
