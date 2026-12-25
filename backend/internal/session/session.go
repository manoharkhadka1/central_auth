// Package session implements server-side sessions.
//
// The browser holds an opaque 256-bit token in a __Host- cookie (Secure,
// HttpOnly, SameSite=Lax, Path=/, no Domain: it can never be set or read by a
// sibling subdomain). The database stores only the token's SHA-256, so
// sessions can be listed and revoked individually, and a dump of the table is
// useless to an attacker.
//
// Expiry is two-fold: an idle timeout that slides on activity and an absolute
// lifetime that never moves. Sliding is written at most once a minute so that
// busy pages do not turn every request into a database write.
package session

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"centralauth/internal/crypto/token"
	"centralauth/internal/httpx"
	"centralauth/internal/store/dbgen"
)

const (
	KindUser  = "user"
	KindAdmin = "admin"

	// UserCookie is the portal session cookie on the public host.
	UserCookie  = "__Host-ca_sid"
	tokenPrefix = "cas_"

	touchEvery = time.Minute
)

var ErrNoSession = errors.New("session: none")

type Config struct {
	IdleTTL     time.Duration
	AbsoluteTTL time.Duration
}

type querier interface {
	CreateSession(ctx context.Context, arg dbgen.CreateSessionParams) (dbgen.Session, error)
	GetActiveSession(ctx context.Context, arg dbgen.GetActiveSessionParams) (dbgen.GetActiveSessionRow, error)
	TouchSession(ctx context.Context, arg dbgen.TouchSessionParams) error
	RevokeSession(ctx context.Context, arg dbgen.RevokeSessionParams) ([]uuid.UUID, error)
	RevokeUserSessions(ctx context.Context, arg dbgen.RevokeUserSessionsParams) ([]uuid.UUID, error)
	EndOIDCSessions(ctx context.Context, sessionIDs []uuid.UUID) error
	ReauthenticateSession(ctx context.Context, arg dbgen.ReauthenticateSessionParams) (dbgen.Session, error)
}

// TxFunc runs fn in a database transaction (store.Store.InTx).
type TxFunc func(ctx context.Context, fn func(q *dbgen.Queries) error) error

type Manager struct {
	q    querier
	inTx TxFunc
	cfg  Config
	now  func() time.Time
}

func NewManager(q querier, inTx TxFunc, cfg Config) *Manager {
	return &Manager{q: q, inTx: inTx, cfg: cfg, now: time.Now}
}

// end applies everything that must happen when sessions end, in the caller's
// transaction: OIDC tokens issued in them are revoked and back-channel logout
// notifications are queued for the applications they signed in to.
func end(ctx context.Context, q querier, ids []uuid.UUID) error {
	if len(ids) == 0 {
		return nil
	}
	return q.EndOIDCSessions(ctx, ids)
}

// Active is a validated session with its user.
type Active struct {
	Session dbgen.Session
	User    dbgen.User
}

// Create starts a session and returns the bearer token for the cookie.
func (m *Manager) Create(ctx context.Context, q querier, userID uuid.UUID, kind string, amr []string, meta httpx.Meta) (string, dbgen.Session, error) {
	if q == nil {
		q = m.q
	}
	now := m.now()
	tok := token.New(tokenPrefix)
	s, err := q.CreateSession(ctx, dbgen.CreateSessionParams{
		TokenHash:         token.Hash(tok),
		UserID:            userID,
		Kind:              kind,
		Amr:               amr,
		AuthTime:          now,
		Ip:                meta.IPPtr(),
		UserAgent:         meta.UserAgent,
		IdleExpiresAt:     now.Add(min(m.cfg.IdleTTL, m.cfg.AbsoluteTTL)),
		AbsoluteExpiresAt: now.Add(m.cfg.AbsoluteTTL),
	})
	return tok, s, err
}

// Reauthenticate records a fresh authentication on an existing session of the
// same user: a new bearer token (the old one stops working) and a new
// auth_time, while the session id — the "sid" applications know — continues.
func (m *Manager) Reauthenticate(ctx context.Context, sessionID uuid.UUID, amr []string, meta httpx.Meta) (string, dbgen.Session, error) {
	now := m.now()
	tok := token.New(tokenPrefix)
	s, err := m.q.ReauthenticateSession(ctx, dbgen.ReauthenticateSessionParams{
		ID: sessionID, TokenHash: token.Hash(tok), Amr: amr, Ip: meta.IPPtr(), UserAgent: meta.UserAgent,
		IdleExpiresAt:     now.Add(min(m.cfg.IdleTTL, m.cfg.AbsoluteTTL)),
		AbsoluteExpiresAt: now.Add(m.cfg.AbsoluteTTL),
	})
	return tok, s, err
}

// Lookup validates a token: it must exist, be unrevoked, within both expiries,
// of the expected kind, and belong to an active user.
func (m *Manager) Lookup(ctx context.Context, tok, kind string) (*Active, error) {
	if !token.HasPrefix(tok, tokenPrefix) || len(tok) > 128 {
		return nil, ErrNoSession
	}
	row, err := m.q.GetActiveSession(ctx, dbgen.GetActiveSessionParams{TokenHash: token.Hash(tok), Kind: kind})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNoSession
	}
	if err != nil {
		return nil, err
	}
	if row.User.Status != "active" {
		return nil, ErrNoSession
	}
	if m.now().Sub(row.Session.LastSeenAt) > touchEvery {
		// Best effort: failing to slide the expiry must not fail the request.
		_ = m.q.TouchSession(context.WithoutCancel(ctx), dbgen.TouchSessionParams{
			ID: row.Session.ID, IdleExpiresAt: m.now().Add(m.cfg.IdleTTL),
		})
	}
	return &Active{Session: row.Session, User: row.User}, nil
}

// Revoke ends one session (and its OIDC consequences) atomically.
func (m *Manager) Revoke(ctx context.Context, id uuid.UUID, reason string) error {
	return m.inTx(ctx, func(q *dbgen.Queries) error {
		ids, err := q.RevokeSession(ctx, dbgen.RevokeSessionParams{ID: id, RevokeReason: &reason})
		if err != nil {
			return err
		}
		return end(ctx, q, ids)
	})
}

// RevokeAll ends every session of a user (password reset, account suspension).
// With q non-nil it runs in the caller's transaction.
func (m *Manager) RevokeAll(ctx context.Context, q *dbgen.Queries, userID uuid.UUID, reason string) (int64, error) {
	var n int64
	run := func(q *dbgen.Queries) error {
		ids, err := q.RevokeUserSessions(ctx, dbgen.RevokeUserSessionsParams{UserID: userID, RevokeReason: &reason})
		if err != nil {
			return err
		}
		n = int64(len(ids))
		return end(ctx, q, ids)
	}
	if q != nil {
		return n, run(q)
	}
	return n, m.inTx(ctx, run)
}

// --- cookies ---

// SetCookie writes the session cookie. Max-Age tracks the absolute lifetime;
// the server enforces the idle timeout regardless of what the browser keeps.
func (m *Manager) SetCookie(w http.ResponseWriter, tok string) {
	http.SetCookie(w, &http.Cookie{
		Name:     UserCookie,
		Value:    tok,
		Path:     "/",
		MaxAge:   int(m.cfg.AbsoluteTTL.Seconds()),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func ClearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: UserCookie, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

// TokenFrom returns the session token presented by the request, if any.
func TokenFrom(r *http.Request) string {
	c, err := r.Cookie(UserCookie)
	if err != nil {
		return ""
	}
	return c.Value
}
