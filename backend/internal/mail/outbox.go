package mail

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"time"

	"github.com/google/uuid"

	"centralauth/internal/crypto/envelope"
	"centralauth/internal/store/dbgen"
)

// Email is a message to be queued: template + recipient + data.
type Email struct {
	Template string
	To       string
	Locale   string
	Data     Data
}

type enqueuer interface {
	EnqueueEmail(ctx context.Context, arg dbgen.EnqueueEmailParams) error
}

// Outbox writes emails into email_outbox, normally inside the same
// transaction as the change that triggered them — so an email is sent if and
// only if that change committed.
type Outbox struct {
	keys *envelope.Keyring
}

func NewOutbox(keys *envelope.Keyring) *Outbox { return &Outbox{keys: keys} }

func aad(id uuid.UUID) []byte { return []byte("email_outbox:" + id.String()) }

func (o *Outbox) Enqueue(ctx context.Context, q enqueuer, e Email) error {
	if e.To == "" {
		return nil // an account without an email address: nothing to send
	}
	id, err := uuid.NewV7()
	if err != nil {
		return err
	}
	plain, err := json.Marshal(e.Data)
	if err != nil {
		return err
	}
	sealed, err := o.keys.Seal(plain, aad(id))
	if err != nil {
		return err
	}
	locale := e.Locale
	if locale != "en" {
		locale = "ja"
	}
	return q.EnqueueEmail(ctx, dbgen.EnqueueEmailParams{
		ID: id, Template: e.Template, ToAddress: e.To, Locale: locale, Payload: sealed,
	})
}

type deliveryQuerier interface {
	ClaimDueEmails(ctx context.Context, limit int32) ([]dbgen.EmailOutbox, error)
	MarkEmailSent(ctx context.Context, id uuid.UUID) error
	MarkEmailRetry(ctx context.Context, arg dbgen.MarkEmailRetryParams) error
	MarkEmailFailed(ctx context.Context, arg dbgen.MarkEmailFailedParams) error
}

// Deliverer drains the outbox. It runs in the worker.
type Deliverer struct {
	q           deliveryQuerier
	keys        *envelope.Keyring
	sender      Sender
	product     func(context.Context) string
	logger      *slog.Logger
	maxAttempts int32
	batch       int32
}

func NewDeliverer(q deliveryQuerier, keys *envelope.Keyring, sender Sender, product func(context.Context) string, logger *slog.Logger) *Deliverer {
	return &Deliverer{q: q, keys: keys, sender: sender, product: product, logger: logger, maxAttempts: 8, batch: 20}
}

// Backoff after the n-th failed attempt: 30s, 1m, 2m … capped at 1h.
func Backoff(attempt int32) time.Duration {
	d := time.Duration(30*math.Pow(2, float64(max(attempt-1, 0)))) * time.Second
	return min(d, time.Hour)
}

// RunOnce delivers one batch of due emails.
func (d *Deliverer) RunOnce(ctx context.Context) error {
	rows, err := d.q.ClaimDueEmails(ctx, d.batch)
	if err != nil {
		return err
	}
	for _, row := range rows {
		d.deliver(ctx, row)
	}
	return nil
}

func (d *Deliverer) deliver(ctx context.Context, row dbgen.EmailOutbox) {
	log := d.logger.With("email_id", row.ID, "template", row.Template, "attempt", row.Attempts)
	fail := func(reason string) {
		if err := d.q.MarkEmailFailed(ctx, dbgen.MarkEmailFailedParams{ID: row.ID, LastError: &reason}); err != nil {
			log.Error("mark email failed", "error", err)
		}
		log.Error("email abandoned", "reason", reason)
	}

	plain, err := d.keys.Open(row.Payload, aad(row.ID))
	if err != nil {
		fail("payload cannot be decrypted (KEK changed?)")
		return
	}
	var data Data
	if err := json.Unmarshal(plain, &data); err != nil {
		fail("payload is not valid JSON")
		return
	}
	r, err := Render(row.Template, row.Locale, d.product(ctx), data)
	if err != nil {
		fail(err.Error())
		return
	}

	sendCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	err = d.sender.Send(sendCtx, Message{To: row.ToAddress, Subject: r.Subject, HTML: r.HTML, Text: r.Text})
	cancel()
	switch {
	case err == nil:
		if err := d.q.MarkEmailSent(ctx, row.ID); err != nil {
			log.Error("mark email sent", "error", err)
		}
		log.Info("email sent")
	case IsPermanent(err) || row.Attempts >= d.maxAttempts:
		fail(truncate(err.Error(), 500))
	default:
		msg := truncate(err.Error(), 500)
		next := time.Now().Add(Backoff(row.Attempts))
		if err := d.q.MarkEmailRetry(ctx, dbgen.MarkEmailRetryParams{ID: row.ID, NextAttemptAt: next, LastError: &msg}); err != nil {
			log.Error("mark email retry", "error", err)
		}
		log.Warn("email send failed; will retry", "error", msg, "next_attempt_at", next.UTC().Format(time.RFC3339))
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return fmt.Sprintf("%s…", s[:n])
}

// Addr is an account's email address, or "" if it has none.
func Addr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
