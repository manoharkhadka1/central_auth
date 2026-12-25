// Package config loads and validates process configuration from the environment.
//
// Every variable can alternatively be supplied as a file by appending _FILE to
// its name (AUTH_KEK_FILE=/run/secrets/kek). That is how Docker secrets are
// wired, and it keeps secret values out of `docker inspect` and process listings.
// Setting both forms of the same variable is an error rather than a silent
// precedence rule.
//
// Configuration is validated in full at boot and all problems are reported
// together, so a misconfigured deploy fails once with a complete list.
package config

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Env is the deployment environment. It gates safety checks, never features.
type Env string

const (
	EnvDevelopment Env = "development"
	EnvProduction  Env = "production"
	EnvTest        Env = "test"
)

const (
	kekLen       = 32 // AES-256
	minPepperLen = 32
)

type Config struct {
	Env Env

	// PublicURL is the issuer and the origin of the login portal (https://id.localhost).
	PublicURL *url.URL
	// AdminURL is the origin of the admin console (https://idadmin.localhost).
	AdminURL *url.URL

	PublicAddr   string
	AdminAddr    string
	InternalAddr string

	Database Database

	// MigrateOnStart runs pending migrations when `authd serve` boots. Off in the
	// production compose file, where a one-shot `authctl migrate up` service runs
	// first instead, so N replicas never race a schema change.
	MigrateOnStart bool

	LogLevel  slog.Level
	LogFormat string // json | text

	// TrustedProxies are the peers whose X-Forwarded-For is believed. Empty means
	// trust nobody and use the TCP peer address.
	TrustedProxies []netip.Prefix

	// KEK is the key-encryption key for envelope encryption of secrets at rest
	// (TOTP seeds, signing keys). Losing it makes those rows unreadable.
	KEK []byte
	// PasswordPepper keys the password hash (NIST SP 800-63B-4 §3.1.1.2). Stored
	// apart from the database so a dump alone cannot be cracked offline.
	PasswordPepper []byte

	ShutdownTimeout time.Duration

	Session  SessionConfig
	Password PasswordConfig
	Mail     MailConfig

	// RateLimitMultiplier scales every rate limit. Must be 1 in production.
	RateLimitMultiplier int

	OIDC OIDCConfig

	// Social sign-in providers, keyed google | microsoft | line. A provider
	// is enabled when it has a client id and secret.
	Social map[string]SocialProvider

	// EphemeralSecrets is true when development defaults were generated for KEK or
	// pepper. Anything encrypted or hashed in this process will not survive a restart.
	EphemeralSecrets bool
}

type SessionConfig struct {
	IdleTTL     time.Duration
	AbsoluteTTL time.Duration
	FlowTTL     time.Duration
}

type PasswordConfig struct {
	MinLength   int
	MemoryKiB   int
	Iterations  int
	Parallelism int
	// HIBPURL is the Pwned Passwords range API; empty disables the breach check.
	HIBPURL string
}

type MailConfig struct {
	Driver   string // smtp | http | log
	FromName string
	FromAddr string

	SMTPHost     string
	SMTPPort     int
	SMTPUsername string
	SMTPPassword string
	SMTPTLS      string // none | starttls | tls

	HTTPURL string // legacy email API base URL (POST {url}/api/send)
	HTTPKey string
}

type OIDCConfig struct {
	SigningAlg  string        // RS256 | ES256
	KeyRotation time.Duration // how long a signing key is active
	KeyRetain   time.Duration // how long a retired key stays in the JWKS
}

type SocialProvider struct {
	ClientID     string
	ClientSecret string // *_FILE supported
	Issuer       string // override for tests / local mock providers; refused in production
	Tenant       string // Microsoft only
}

type Database struct {
	URL      string
	MaxConns int32
	MinConns int32
}

func (c *Config) IsProduction() bool { return c.Env == EnvProduction }

// Load reads configuration from the process environment.
func Load() (*Config, error) {
	return load(osSource{})
}

// source abstracts the environment so tests do not mutate process state.
type source interface {
	Lookup(key string) (string, bool)
	ReadFile(path string) ([]byte, error)
}

type osSource struct{}

func (osSource) Lookup(k string) (string, bool)    { return os.LookupEnv(k) }
func (osSource) ReadFile(p string) ([]byte, error) { return os.ReadFile(p) }

type loader struct {
	src  source
	errs []error
}

func (l *loader) fail(format string, args ...any) {
	l.errs = append(l.errs, fmt.Errorf(format, args...))
}

// get returns KEY, or the contents of the file named by KEY_FILE.
func (l *loader) get(key string) (string, bool) {
	v, ok := l.src.Lookup(key)
	path, fok := l.src.Lookup(key + "_FILE")
	switch {
	case ok && fok:
		l.fail("%s and %s_FILE are both set; set exactly one", key, key)
		return "", false
	case fok:
		b, err := l.src.ReadFile(path)
		if err != nil {
			l.fail("%s_FILE: %v", key, err)
			return "", false
		}
		// Secret files are usually written with a trailing newline.
		return strings.TrimRight(string(b), "\r\n"), true
	case ok:
		return v, true
	}
	return "", false
}

func (l *loader) str(key, def string) string {
	if v, ok := l.get(key); ok && v != "" {
		return v
	}
	return def
}

func (l *loader) boolean(key string, def bool) bool {
	v, ok := l.get(key)
	if !ok || v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		l.fail("%s: %q is not a boolean", key, v)
		return def
	}
	return b
}

func (l *loader) integer(key string, def int) int {
	v, ok := l.get(key)
	if !ok || v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		l.fail("%s: %q is not an integer", key, v)
		return def
	}
	return n
}

func (l *loader) duration(key string, def time.Duration) time.Duration {
	v, ok := l.get(key)
	if !ok || v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		l.fail("%s: %q is not a duration", key, v)
		return def
	}
	return d
}

func (l *loader) originURL(key, def string) *url.URL {
	raw := l.str(key, def)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		l.fail("%s: %q must be an absolute http(s) URL", key, raw)
		return &url.URL{}
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		l.fail("%s: %q must be a bare origin (no path, query or fragment)", key, raw)
	}
	u.Path = ""
	return u
}

// secretBytes decodes a base64 (standard or URL, padded or not) secret.
func (l *loader) secretBytes(key string) ([]byte, bool) {
	v, ok := l.get(key)
	if !ok || v == "" {
		return nil, false
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(v); err == nil {
			return b, true
		}
	}
	l.fail("%s: not valid base64", key)
	return nil, false
}

func load(src source) (*Config, error) {
	l := &loader{src: src}
	c := &Config{}

	switch env := Env(l.str("AUTH_ENV", string(EnvDevelopment))); env {
	case EnvDevelopment, EnvProduction, EnvTest:
		c.Env = env
	default:
		l.fail("AUTH_ENV: %q must be development, production or test", env)
		c.Env = EnvProduction // fail safe: apply the strictest checks below
	}

	c.PublicURL = l.originURL("AUTH_PUBLIC_URL", "https://id.localhost")
	c.AdminURL = l.originURL("AUTH_ADMIN_URL", "https://idadmin.localhost")
	if c.PublicURL.Host != "" && c.PublicURL.Host == c.AdminURL.Host {
		l.fail("AUTH_PUBLIC_URL and AUTH_ADMIN_URL must use different hostnames; the admin console is isolated on its own origin")
	}

	c.PublicAddr = l.str("AUTH_PUBLIC_ADDR", ":8080")
	c.AdminAddr = l.str("AUTH_ADMIN_ADDR", ":8081")
	c.InternalAddr = l.str("AUTH_INTERNAL_ADDR", ":9090")

	c.Database = Database{
		URL:      l.databaseURL(),
		MaxConns: int32(l.integer("AUTH_DB_MAX_CONNS", 20)),
		MinConns: int32(l.integer("AUTH_DB_MIN_CONNS", 2)),
	}
	if c.Database.MaxConns < 1 || c.Database.MinConns < 0 || c.Database.MinConns > c.Database.MaxConns {
		l.fail("AUTH_DB_MIN_CONNS/AUTH_DB_MAX_CONNS: need 0 <= min <= max and max >= 1")
	}

	c.MigrateOnStart = l.boolean("AUTH_MIGRATE_ON_START", c.Env != EnvProduction)

	if err := c.LogLevel.UnmarshalText([]byte(l.str("AUTH_LOG_LEVEL", "info"))); err != nil {
		l.fail("AUTH_LOG_LEVEL: %v", err)
	}
	c.LogFormat = l.str("AUTH_LOG_FORMAT", "json")
	if c.LogFormat != "json" && c.LogFormat != "text" {
		l.fail("AUTH_LOG_FORMAT: %q must be json or text", c.LogFormat)
	}

	c.TrustedProxies = l.prefixes("AUTH_TRUSTED_PROXIES")
	c.ShutdownTimeout = l.duration("AUTH_SHUTDOWN_TIMEOUT", 20*time.Second)

	c.loadSecrets(l)
	c.loadIdentity(l)

	if c.IsProduction() {
		for _, u := range []struct {
			key string
			u   *url.URL
		}{{"AUTH_PUBLIC_URL", c.PublicURL}, {"AUTH_ADMIN_URL", c.AdminURL}} {
			if u.u.Scheme != "https" {
				l.fail("%s must be https in production", u.key)
			}
		}
	}

	if len(l.errs) > 0 {
		return nil, fmt.Errorf("invalid configuration:\n  %w", joinIndented(l.errs))
	}
	return c, nil
}

func (c *Config) loadSecrets(l *loader) {
	kek, ok := l.secretBytes("AUTH_KEK")
	switch {
	case ok && len(kek) != kekLen:
		l.fail("AUTH_KEK: decoded length is %d bytes, want %d", len(kek), kekLen)
	case ok:
		c.KEK = kek
	case c.Env == EnvDevelopment || c.Env == EnvTest:
		c.KEK = mustRandom(kekLen)
		c.EphemeralSecrets = true
	default:
		l.fail("AUTH_KEK (or AUTH_KEK_FILE) is required in %s", c.Env)
	}

	pepper, ok := l.secretBytes("AUTH_PASSWORD_PEPPER")
	switch {
	case ok && len(pepper) < minPepperLen:
		l.fail("AUTH_PASSWORD_PEPPER: decoded length is %d bytes, want at least %d", len(pepper), minPepperLen)
	case ok:
		c.PasswordPepper = pepper
	case c.Env == EnvDevelopment || c.Env == EnvTest:
		c.PasswordPepper = mustRandom(minPepperLen)
		c.EphemeralSecrets = true
	default:
		l.fail("AUTH_PASSWORD_PEPPER (or AUTH_PASSWORD_PEPPER_FILE) is required in %s", c.Env)
	}
}

func (c *Config) loadIdentity(l *loader) {
	c.Session = SessionConfig{
		IdleTTL:     l.duration("AUTH_SESSION_IDLE_TTL", 7*24*time.Hour),
		AbsoluteTTL: l.duration("AUTH_SESSION_ABSOLUTE_TTL", 30*24*time.Hour),
		FlowTTL:     l.duration("AUTH_LOGIN_FLOW_TTL", 15*time.Minute),
	}
	if c.Session.IdleTTL <= 0 || c.Session.AbsoluteTTL < c.Session.IdleTTL {
		l.fail("AUTH_SESSION_IDLE_TTL must be positive and not exceed AUTH_SESSION_ABSOLUTE_TTL")
	}

	c.Password = PasswordConfig{
		MinLength:   l.integer("AUTH_PASSWORD_MIN_LENGTH", 12),
		MemoryKiB:   l.integer("AUTH_ARGON2_MEMORY_KIB", 64*1024),
		Iterations:  l.integer("AUTH_ARGON2_ITERATIONS", 2),
		Parallelism: l.integer("AUTH_ARGON2_PARALLELISM", 1),
		HIBPURL:     l.str("AUTH_HIBP_URL", "https://api.pwnedpasswords.com"),
	}
	if v, ok := l.get("AUTH_HIBP_URL"); ok && v == "" {
		c.Password.HIBPURL = "" // explicitly disabled
	}
	if c.Password.MinLength < 8 || c.Password.MinLength > 64 {
		l.fail("AUTH_PASSWORD_MIN_LENGTH must be between 8 and 64 (NIST floor is 8)")
	}
	if c.Password.MemoryKiB < 19*1024 || c.Password.Iterations < 1 || c.Password.Parallelism < 1 || c.Password.Parallelism > 16 {
		l.fail("AUTH_ARGON2_*: below the OWASP minimum (19 MiB memory, 1+ iterations, 1–16 lanes)")
	}

	c.RateLimitMultiplier = l.integer("AUTH_RATE_LIMIT_MULTIPLIER", 1)
	if c.RateLimitMultiplier < 1 || (c.IsProduction() && c.RateLimitMultiplier != 1) {
		l.fail("AUTH_RATE_LIMIT_MULTIPLIER must be >= 1, and exactly 1 in production")
	}

	c.OIDC = OIDCConfig{
		SigningAlg:  l.str("AUTH_SIGNING_ALG", "RS256"),
		KeyRotation: l.duration("AUTH_SIGNING_KEY_ROTATION", 90*24*time.Hour),
		KeyRetain:   l.duration("AUTH_SIGNING_KEY_RETENTION", 14*24*time.Hour),
	}
	if c.OIDC.SigningAlg != "RS256" && c.OIDC.SigningAlg != "ES256" {
		l.fail("AUTH_SIGNING_ALG: %q must be RS256 or ES256", c.OIDC.SigningAlg)
	}
	if c.OIDC.KeyRotation < 24*time.Hour {
		l.fail("AUTH_SIGNING_KEY_ROTATION must be at least 24h")
	}
	// A retired key must outlive every token it signed (ID tokens live at
	// most 24h; id_token_hint accepts expired tokens, so keep a margin).
	if c.OIDC.KeyRetain < 48*time.Hour {
		l.fail("AUTH_SIGNING_KEY_RETENTION must be at least 48h")
	}

	c.Social = map[string]SocialProvider{}
	for _, p := range []struct{ name, prefix, idKey, secretKey string }{
		{"google", "AUTH_GOOGLE", "AUTH_GOOGLE_CLIENT_ID", "AUTH_GOOGLE_CLIENT_SECRET"},
		{"microsoft", "AUTH_MICROSOFT", "AUTH_MICROSOFT_CLIENT_ID", "AUTH_MICROSOFT_CLIENT_SECRET"},
		{"line", "AUTH_LINE", "AUTH_LINE_CHANNEL_ID", "AUTH_LINE_CHANNEL_SECRET"},
	} {
		sp := SocialProvider{
			ClientID: l.str(p.idKey, ""), ClientSecret: l.str(p.secretKey, ""),
			Issuer: l.str(p.prefix+"_ISSUER", ""), Tenant: l.str(p.prefix+"_TENANT", ""),
		}
		if (sp.ClientID == "") != (sp.ClientSecret == "") {
			l.fail("%s and %s must be set together", p.idKey, p.secretKey)
		}
		if sp.Issuer != "" && c.IsProduction() {
			l.fail("%s_ISSUER: overriding a provider's issuer is for tests and local development only", p.prefix)
		}
		if p.name == "line" && sp.ClientSecret != "" && len(sp.ClientSecret) < 32 {
			l.fail("AUTH_LINE_CHANNEL_SECRET: too short (LINE channel secrets are 32 characters)")
		}
		if sp.ClientID != "" {
			c.Social[p.name] = sp
		}
	}

	c.Mail = MailConfig{
		Driver:       l.str("AUTH_MAIL_DRIVER", "log"),
		FromName:     l.str("AUTH_MAIL_FROM_NAME", "Central Auth"),
		FromAddr:     l.str("AUTH_MAIL_FROM", "noreply@"+strings.Split(c.PublicURL.Host, ":")[0]),
		SMTPHost:     l.str("AUTH_SMTP_HOST", ""),
		SMTPPort:     l.integer("AUTH_SMTP_PORT", 587),
		SMTPUsername: l.str("AUTH_SMTP_USERNAME", ""),
		SMTPPassword: l.str("AUTH_SMTP_PASSWORD", ""),
		SMTPTLS:      l.str("AUTH_SMTP_TLS", "starttls"),
		HTTPURL:      l.str("AUTH_MAIL_HTTP_URL", ""),
		HTTPKey:      l.str("AUTH_MAIL_HTTP_KEY", ""),
	}
	switch c.Mail.Driver {
	case "smtp":
		if c.Mail.SMTPHost == "" {
			l.fail("AUTH_SMTP_HOST is required when AUTH_MAIL_DRIVER=smtp")
		}
		if c.Mail.SMTPTLS != "none" && c.Mail.SMTPTLS != "starttls" && c.Mail.SMTPTLS != "tls" {
			l.fail("AUTH_SMTP_TLS: %q must be none, starttls or tls", c.Mail.SMTPTLS)
		}
		if c.IsProduction() && c.Mail.SMTPTLS == "none" {
			l.fail("AUTH_SMTP_TLS=none is not allowed in production: emails carry account links")
		}
	case "http":
		if c.Mail.HTTPURL == "" || c.Mail.HTTPKey == "" {
			l.fail("AUTH_MAIL_HTTP_URL and AUTH_MAIL_HTTP_KEY are required when AUTH_MAIL_DRIVER=http")
		}
	case "log":
		if c.IsProduction() {
			l.fail("AUTH_MAIL_DRIVER=log is not allowed in production: no email would ever be delivered")
		}
	default:
		l.fail("AUTH_MAIL_DRIVER: %q must be smtp, http or log", c.Mail.Driver)
	}
}

// databaseURL takes AUTH_DATABASE_URL verbatim, or assembles one from parts so
// the password can come from a Docker secret file on its own.
func (l *loader) databaseURL() string {
	if v, ok := l.get("AUTH_DATABASE_URL"); ok && v != "" {
		return v
	}
	password, ok := l.get("AUTH_DB_PASSWORD")
	if !ok || password == "" {
		l.fail("database: set AUTH_DATABASE_URL, or AUTH_DB_PASSWORD (or AUTH_DB_PASSWORD_FILE) with the AUTH_DB_* parts")
		return ""
	}
	u := url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(l.str("AUTH_DB_USER", "centralauth"), password),
		Host:   l.str("AUTH_DB_HOST", "postgres") + ":" + l.str("AUTH_DB_PORT", "5432"),
		Path:   "/" + l.str("AUTH_DB_NAME", "centralauth"),
	}
	q := url.Values{}
	q.Set("sslmode", l.str("AUTH_DB_SSLMODE", "disable"))
	q.Set("application_name", "centralauth")
	u.RawQuery = q.Encode()
	return u.String()
}

func (l *loader) prefixes(key string) []netip.Prefix {
	raw := l.str(key, "")
	if raw == "" {
		return nil
	}
	var out []netip.Prefix
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if p, err := netip.ParsePrefix(part); err == nil {
			out = append(out, p.Masked())
			continue
		}
		if a, err := netip.ParseAddr(part); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		l.fail("%s: %q is not an IP or CIDR", key, part)
	}
	return out
}

func mustRandom(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("crypto/rand: %v", err))
	}
	return b
}

func joinIndented(errs []error) error {
	msgs := make([]string, len(errs))
	for i, e := range errs {
		msgs[i] = e.Error()
	}
	return errors.New(strings.Join(msgs, "\n  "))
}
