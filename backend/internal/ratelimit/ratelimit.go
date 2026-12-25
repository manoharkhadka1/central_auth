// Package ratelimit provides fixed-window counters shared by every replica
// through PostgreSQL (an UNLOGGED table; see ADR-0002).
package ratelimit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"centralauth/internal/store/dbgen"
)

// Rule is a named limit: at most Limit hits per Window for one key.
type Rule struct {
	Name   string
	Limit  int
	Window time.Duration
}

// The limits that protect the authentication surface. Several rules apply to
// one request (per IP, per account, per IP+account): per-account limits stop
// distributed guessing against one victim, per-IP limits stop one source
// spraying many accounts, and the tighter IP+account limit means an attacker
// exhausts their own budget long before they can lock the victim out.
var (
	LoginIP          = Rule{"login.ip", 60, 15 * time.Minute}
	LoginAccount     = Rule{"login.account", 20, 15 * time.Minute}
	LoginIPAccount   = Rule{"login.ip_account", 8, 15 * time.Minute}
	IdentifyIP       = Rule{"identify.ip", 60, 15 * time.Minute}
	RegisterIP       = Rule{"register.ip", 10, time.Hour}
	EmailSendIP      = Rule{"email_send.ip", 10, time.Hour}
	EmailSendAccount = Rule{"email_send.account", 3, time.Hour}
	TokenIP          = Rule{"token.ip", 30, 15 * time.Minute}
	// Second-step attempts per account: a 6-digit code has 10^6 values, so
	// this keeps a guesser at well under 1% per day even across many IPs.
	MFAAccount    = Rule{"mfa.account", 10, 15 * time.Minute}
	ReauthAccount = Rule{"reauth.account", 10, 15 * time.Minute}
	PasskeyIP     = Rule{"passkey.ip", 60, 15 * time.Minute}
)

type Result struct {
	Allowed    bool
	Count      int
	RetryAfter time.Duration
	// JustTripped is true on the first hit over the limit in a window, so a
	// side effect (e.g. notifying the account owner) happens once, not on
	// every rejected attempt.
	JustTripped bool
}

type querier interface {
	HitRateLimit(ctx context.Context, arg dbgen.HitRateLimitParams) (dbgen.HitRateLimitRow, error)
}

type Limiter struct {
	q          querier
	multiplier int
	now        func() time.Time
}

// New returns a limiter. multiplier scales every rule's limit (development and
// end-to-end tests use a higher value; production must use 1).
func New(q querier, multiplier int) *Limiter {
	return &Limiter{q: q, multiplier: max(1, multiplier), now: time.Now}
}

// Hit counts one event for key under rule. Keys (emails, IPs) are hashed
// before storage so the table never holds raw personal data.
func (l *Limiter) Hit(ctx context.Context, rule Rule, key string) (Result, error) {
	sum := sha256.Sum256([]byte(key))
	row, err := l.q.HitRateLimit(ctx, dbgen.HitRateLimitParams{
		Key:           rule.Name + ":" + hex.EncodeToString(sum[:16]),
		WindowSeconds: rule.Window.Seconds(),
	})
	if err != nil {
		return Result{}, err
	}
	count := int(row.Count)
	limit := rule.Limit * l.multiplier
	res := Result{Allowed: count <= limit, Count: count, JustTripped: count == limit+1}
	if !res.Allowed {
		res.RetryAfter = max(time.Second, row.ExpiresAt.Sub(l.now()).Round(time.Second))
	}
	return res, nil
}
