package app

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"centralauth/internal/audit"
	"centralauth/internal/config"
	"centralauth/internal/crypto/envelope"
	"centralauth/internal/flow"
	"centralauth/internal/identity"
	"centralauth/internal/jobs"
	"centralauth/internal/mail"
	"centralauth/internal/mfa"
	"centralauth/internal/oidcop"
	"centralauth/internal/password"
	"centralauth/internal/ratelimit"
	"centralauth/internal/session"
	"centralauth/internal/settings"
	"centralauth/internal/social"
	"centralauth/internal/store"
)

// services is the dependency graph shared by serve and worker.
type services struct {
	kek      *envelope.Keyring
	settings *settings.Service
	sessions *session.Manager
	flows    *flow.Service
	mfa      *mfa.Service
	identity *identity.Service
	audit    *audit.Writer
	keys     *oidcop.KeyManager
	oidc     *oidcop.Provider
	apps     *oidcop.Apps
}

func buildServices(cfg *config.Config, st *store.Store, logger *slog.Logger) (*services, error) {
	keys, err := envelope.NewKeyring(cfg.KEK)
	if err != nil {
		return nil, fmt.Errorf("keyring: %w", err)
	}
	hasher, err := password.NewHasher(password.Params{
		MemoryKiB: uint32(cfg.Password.MemoryKiB),
		Time:      uint32(cfg.Password.Iterations),
		Threads:   uint8(cfg.Password.Parallelism),
	}, cfg.PasswordPepper, 1)
	if err != nil {
		return nil, fmt.Errorf("password hasher: %w", err)
	}
	policy := password.Policy{MinLength: cfg.Password.MinLength, MaxLength: 128, Logger: logger}
	if cfg.Password.HIBPURL != "" {
		policy.Breach = password.NewHIBP(cfg.Password.HIBPURL)
	}

	auditW := audit.NewWriter(st.Q, logger)
	s := &services{
		kek:      keys,
		audit:    auditW,
		settings: settings.New(st.Q, 15*time.Second, logger),
		sessions: session.NewManager(st.Q, st.InTx, session.Config{IdleTTL: cfg.Session.IdleTTL, AbsoluteTTL: cfg.Session.AbsoluteTTL}),
		flows:    flow.NewService(st.Q, cfg.Session.FlowTTL),
	}
	outbox := mail.NewOutbox(keys)
	s.mfa, err = mfa.New(mfa.Deps{
		Store: st, KEK: keys, Pepper: cfg.PasswordPepper, Outbox: outbox, Audit: auditW,
		PublicURL: cfg.PublicURL, Product: s.settings.ProductName, Logger: logger,
	})
	if err != nil {
		return nil, fmt.Errorf("mfa: %w", err)
	}
	socialCfgs := map[string]social.Config{}
	for name, p := range cfg.Social {
		socialCfgs[name] = social.Config{ClientID: p.ClientID, ClientSecret: p.ClientSecret, Issuer: p.Issuer, Tenant: p.Tenant}
	}
	s.identity = identity.New(identity.Deps{
		Store:     st,
		Hasher:    hasher,
		Policy:    policy,
		Sessions:  s.sessions,
		Flows:     s.flows,
		Outbox:    outbox,
		Limiter:   ratelimit.New(st.Q, cfg.RateLimitMultiplier),
		Audit:     auditW,
		Settings:  s.settings,
		MFA:       s.mfa,
		Social:    social.NewRegistry(cfg.PublicURL.String(), socialCfgs, nil),
		PublicURL: cfg.PublicURL,
		Logger:    logger,
	})

	s.keys = oidcop.NewKeyManager(st, keys, oidcop.KeyConfig{
		Algorithm: cfg.OIDC.SigningAlg, RotateEvery: cfg.OIDC.KeyRotation, Retain: cfg.OIDC.KeyRetain,
	}, logger)
	s.apps = oidcop.NewApps(st, !cfg.IsProduction())
	s.oidc, err = oidcop.New(oidcop.Config{
		Issuer:        cfg.PublicURL,
		CryptoKeySeed: cfg.KEK,
		Insecure:      cfg.PublicURL.Scheme == "http",
		DevMode:       !cfg.IsProduction(),
	}, oidcop.Deps{Store: st, Keys: s.keys, Sessions: s.sessions, Audit: auditW, Logger: logger, StepUp: s.identity,
		LINE: s.identity, LINEEnabled: slices.Contains(s.identity.SocialProviders(), "line")})
	if err != nil {
		return nil, fmt.Errorf("oidc provider: %w", err)
	}
	return s, nil
}

func newSender(cfg config.MailConfig, logger *slog.Logger) mail.Sender {
	from := mail.From{Name: cfg.FromName, Address: cfg.FromAddr}
	switch cfg.Driver {
	case "smtp":
		return mail.NewSMTP(mail.SMTPConfig{
			Host: cfg.SMTPHost, Port: cfg.SMTPPort, Username: cfg.SMTPUsername,
			Password: cfg.SMTPPassword, TLS: cfg.SMTPTLS,
		}, from)
	case "http":
		return mail.NewHTTP(cfg.HTTPURL, cfg.HTTPKey, from)
	default:
		return mail.LogSender{Logger: logger}
	}
}

// Retention windows. Expired rows stay a little while for support and
// forensics, then go: data that is not kept cannot leak.
const (
	flowGrace        = time.Hour
	sessionGrace     = 7 * 24 * time.Hour
	tokenGrace       = 7 * 24 * time.Hour
	emailRetention   = 30 * 24 * time.Hour
	unverifiedGrace  = 7 * 24 * time.Hour
	auditIPRetention = 90 * 24 * time.Hour
)

// registerJobs is the single list of background jobs.
func registerJobs(r *jobs.Runner, cfg *config.Config, st *store.Store, svc *services, logger *slog.Logger) {
	deliverer := mail.NewDeliverer(st.Q, svc.kek, newSender(cfg.Mail, logger), svc.settings.ProductName, logger)
	r.Register(jobs.Job{Name: "email.deliver", Interval: 2 * time.Second, Timeout: time.Minute, Run: deliverer.RunOnce})

	bc := oidcop.NewBackchannel(st, svc.keys, cfg.PublicURL.String(), nil, logger)
	r.Register(jobs.Job{Name: "oidc.backchannel_logout", Interval: 3 * time.Second, Timeout: time.Minute, Run: bc.RunOnce})
	r.Register(jobs.Job{Name: "oidc.signing_keys", Interval: time.Hour, Timeout: time.Minute, Run: svc.keys.Maintain})

	purge := func(name string, fn func(ctx context.Context) (int64, error)) {
		r.Register(jobs.Job{Name: "purge." + name, Interval: 15 * time.Minute, Run: func(ctx context.Context) error {
			n, err := fn(ctx)
			if n > 0 {
				logger.Info("purged", "what", name, "rows", n)
			}
			return err
		}})
	}
	q := st.Q
	purge("login_flows", func(ctx context.Context) (int64, error) {
		return q.DeleteExpiredLoginFlows(ctx, time.Now().Add(-flowGrace))
	})
	purge("sessions", func(ctx context.Context) (int64, error) {
		return q.DeleteDeadSessions(ctx, time.Now().Add(-sessionGrace))
	})
	purge("one_time_tokens", func(ctx context.Context) (int64, error) {
		return q.DeleteOldOneTimeTokens(ctx, time.Now().Add(-tokenGrace))
	})
	purge("email_outbox", func(ctx context.Context) (int64, error) {
		return q.DeleteOldEmails(ctx, time.Now().Add(-emailRetention))
	})
	purge("rate_limits", q.DeleteExpiredRateLimits)
	purge("unverified_users", func(ctx context.Context) (int64, error) {
		return q.DeleteStaleUnverifiedUsers(ctx, time.Now().Add(-unverifiedGrace))
	})
	purge("social_states", func(ctx context.Context) (int64, error) {
		return q.DeleteExpiredSocialStates(ctx, time.Now())
	})
	purge("webauthn_ceremonies", func(ctx context.Context) (int64, error) {
		return q.DeleteExpiredWebAuthnCeremonies(ctx, time.Now())
	})
	purge("oidc_auth_requests", func(ctx context.Context) (int64, error) {
		return q.DeleteExpiredAuthRequests(ctx, time.Now().Add(-time.Hour))
	})
	purge("oidc_access_tokens", func(ctx context.Context) (int64, error) {
		return q.DeleteExpiredAccessTokens(ctx, time.Now().Add(-time.Hour))
	})
	purge("oidc_refresh_tokens", func(ctx context.Context) (int64, error) {
		return q.DeleteExpiredRefreshTokens(ctx, time.Now().Add(-tokenGrace))
	})
	purge("oidc_logout_requests", func(ctx context.Context) (int64, error) {
		return q.DeleteExpiredLogoutRequests(ctx, time.Now().Add(-time.Hour))
	})
	purge("backchannel_logouts", func(ctx context.Context) (int64, error) {
		return q.DeleteOldBackchannelLogouts(ctx, time.Now().Add(-emailRetention))
	})
	purge("audit_ips", func(ctx context.Context) (int64, error) {
		return q.ForgetAuditIPs(ctx, time.Now().Add(-auditIPRetention))
	})
}
