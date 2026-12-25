package oidcop

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"

	"centralauth/internal/mail"
	"centralauth/internal/store"
	"centralauth/internal/store/dbgen"
)

const backchannelEvent = "http://schemas.openid.net/event/backchannel-logout"

// Backchannel delivers OpenID Connect Back-Channel Logout notifications: a
// signed logout token POSTed to each application that a now-ended session
// had signed in to, so it can end its own session for that user.
type Backchannel struct {
	st          *store.Store
	keys        *KeyManager
	issuer      string
	client      *http.Client
	logger      *slog.Logger
	maxAttempts int32
}

func NewBackchannel(st *store.Store, keys *KeyManager, issuer string, client *http.Client, logger *slog.Logger) *Backchannel {
	if client == nil {
		client = &http.Client{
			Timeout: 10 * time.Second,
			// Never follow redirects: the registered URI is the only target.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return &Backchannel{st: st, keys: keys, issuer: strings.TrimRight(issuer, "/"), client: client, logger: logger, maxAttempts: 6}
}

type logoutClaims struct {
	jwt.Claims
	SID    string                    `json:"sid"`
	Events map[string]map[string]any `json:"events"`
}

// LogoutToken builds a signed logout token (typ logout+jwt) for one session.
func (b *Backchannel) LogoutToken(ctx context.Context, clientID string, userID, sessionID uuid.UUID) (string, error) {
	key, err := b.keys.Active(ctx)
	if err != nil {
		return "", err
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: key.alg, Key: jose.JSONWebKey{Key: key.priv, KeyID: key.kid}},
		(&jose.SignerOptions{}).WithType("logout+jwt"),
	)
	if err != nil {
		return "", err
	}
	now := time.Now()
	c := logoutClaims{
		Claims: jwt.Claims{
			Issuer:   b.issuer,
			Subject:  userID.String(),
			Audience: jwt.Audience{clientID},
			IssuedAt: jwt.NewNumericDate(now),
			Expiry:   jwt.NewNumericDate(now.Add(2 * time.Minute)),
			ID:       uuid.NewString(),
		},
		SID:    sessionID.String(),
		Events: map[string]map[string]any{backchannelEvent: {}},
	}
	return jwt.Signed(signer).Claims(c).Serialize()
}

// RunOnce delivers one batch (worker job).
func (b *Backchannel) RunOnce(ctx context.Context) error {
	rows, err := b.st.Q.ClaimDueBackchannelLogouts(ctx, 20)
	if err != nil {
		return err
	}
	for _, row := range rows {
		b.deliver(ctx, row)
	}
	return nil
}

func (b *Backchannel) deliver(ctx context.Context, row dbgen.BackchannelLogout) {
	log := b.logger.With("backchannel_id", row.ID, "client_id", row.ClientID, "attempt", row.Attempts)
	fail := func(reason string) {
		_ = b.st.Q.MarkBackchannelFailed(ctx, dbgen.MarkBackchannelFailedParams{ID: row.ID, LastError: &reason})
		log.Warn("back-channel logout abandoned", "reason", reason)
	}
	c, err := b.st.Q.GetClient(ctx, row.ClientID)
	if err != nil || c.BackchannelLogoutUri == nil || c.Status != "active" {
		fail("client gone, disabled, or no back-channel URI")
		return
	}
	tok, err := b.LogoutToken(ctx, row.ClientID, row.UserID, row.SessionID)
	if err != nil {
		log.Error("build logout token", "error", err)
		return // retried after the claim lease expires
	}
	err = b.post(ctx, *c.BackchannelLogoutUri, tok)
	switch {
	case err == nil:
		_ = b.st.Q.MarkBackchannelSent(ctx, row.ID)
		log.Info("back-channel logout delivered")
	case row.Attempts >= b.maxAttempts:
		fail(err.Error())
	default:
		msg := err.Error()
		next := time.Now().Add(mail.Backoff(row.Attempts))
		_ = b.st.Q.MarkBackchannelRetry(ctx, dbgen.MarkBackchannelRetryParams{ID: row.ID, NextAttemptAt: next, LastError: &msg})
		log.Warn("back-channel logout failed; will retry", "error", msg)
	}
}

func (b *Backchannel) post(ctx context.Context, uri, tok string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uri, strings.NewReader(url.Values{"logout_token": {tok}}.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := b.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return fmt.Errorf("status %d", resp.StatusCode)
}
