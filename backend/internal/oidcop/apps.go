package oidcop

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"centralauth/internal/crypto/token"
	"centralauth/internal/store"
	"centralauth/internal/store/dbgen"
)

// Apps manages application registrations. Used by authctl now and by the
// admin API in Phase 6, so validation lives here, not in either caller.
type Apps struct {
	st                *store.Store
	allowHTTPLoopback bool // development only
}

func NewApps(st *store.Store, allowHTTPLoopback bool) *Apps {
	return &Apps{st: st, allowHTTPLoopback: allowHTTPLoopback}
}

const secretPrefix = "cs_"

var (
	clientIDRe        = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,62}$`)
	supportedScopes   = []string{"openid", "profile", "email", "offline_access"}
	ErrClientExists   = errors.New("an application with that id already exists")
	ErrClientNotFound = errors.New("application not found")
)

// AppSpec describes a new application.
type AppSpec struct {
	ID                     string
	Name                   string
	Description            string
	LogoURL                string
	HomepageURL            string
	Type                   string // web | spa | native
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
	BackchannelLogoutURI   string
	RequireConsent         bool
	// DisablePKCE opts a confidential client out of PKCE. Secure by default:
	// the zero value requires it (OAuth 2.1). Ignored for public clients.
	DisablePKCE        bool
	AllowRefreshTokens bool
	// RequireMFA: users must have completed a second factor (amr "mfa") in
	// their session; a session without one is stepped up first.
	RequireMFA bool
	// AllowLINEExchange lets the application's backend exchange LINE LIFF ID
	// tokens for tokens (RFC 8693). Confidential (web) applications only.
	AllowLINEExchange bool
}

func (a *Apps) validateURIs(appType string, redirects, postLogout []string, backchannel string) error {
	if len(redirects) == 0 {
		return errors.New("at least one redirect URI is required")
	}
	for _, u := range append(slices.Clone(redirects), postLogout...) {
		if err := ValidateRedirectURI(u, appType, a.allowHTTPLoopback); err != nil {
			return err
		}
	}
	if backchannel != "" {
		if err := ValidateBackchannelURI(backchannel, a.allowHTTPLoopback); err != nil {
			return err
		}
	}
	return nil
}

// Create registers an application. For confidential (web) applications it
// returns the client secret — the only time it is ever available.
func (a *Apps) Create(ctx context.Context, s AppSpec) (dbgen.OauthClient, string, error) {
	if s.ID == "" {
		s.ID = "app_" + token.Random(9)
		s.ID = sanitizeID(s.ID)
	}
	if !clientIDRe.MatchString(s.ID) {
		return dbgen.OauthClient{}, "", fmt.Errorf("invalid id %q: use 2–63 chars of a-z 0-9 _ -", s.ID)
	}
	if s.Name == "" || len(s.Name) > 100 {
		return dbgen.OauthClient{}, "", errors.New("name is required (max 100 characters)")
	}
	authMethod := "client_secret_basic"
	requirePKCE := !s.DisablePKCE
	switch s.Type {
	case "web":
	case "spa", "native":
		authMethod = "none"
		requirePKCE = true // a public client without PKCE is unprotected
	default:
		return dbgen.OauthClient{}, "", fmt.Errorf("invalid type %q: web, spa or native", s.Type)
	}
	if err := a.validateURIs(s.Type, s.RedirectURIs, s.PostLogoutRedirectURIs, s.BackchannelLogoutURI); err != nil {
		return dbgen.OauthClient{}, "", err
	}
	grants := []string{"authorization_code"}
	if s.AllowRefreshTokens {
		grants = append(grants, "refresh_token")
	}
	if s.AllowLINEExchange {
		if authMethod == "none" {
			return dbgen.OauthClient{}, "", errors.New("LINE token exchange needs a confidential (web) application: it authenticates with its secret")
		}
		grants = append(grants, GrantTokenExchange)
	}
	var backchannel *string
	if s.BackchannelLogoutURI != "" {
		backchannel = &s.BackchannelLogoutURI
	}

	var client dbgen.OauthClient
	var secret string
	err := a.st.InTx(ctx, func(q *dbgen.Queries) error {
		var err error
		client, err = q.CreateClient(ctx, dbgen.CreateClientParams{
			ID: s.ID, Name: s.Name, Description: s.Description, LogoUrl: s.LogoURL, HomepageUrl: s.HomepageURL,
			AppType: s.Type, AuthMethod: authMethod,
			RedirectUris: s.RedirectURIs, PostLogoutRedirectUris: nonNil(s.PostLogoutRedirectURIs),
			BackchannelLogoutUri: backchannel, GrantTypes: grants, AllowedScopes: supportedScopes,
			RequireConsent: s.RequireConsent, RequirePkce: requirePKCE,
			AccessTokenTtlSeconds: 900, IDTokenTtlSeconds: 3600, RefreshTokenTtlSeconds: 30 * 24 * 3600,
		})
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return ErrClientExists
			}
			return err
		}
		if s.RequireMFA {
			if err := q.SetClientRequireMFA(ctx, dbgen.SetClientRequireMFAParams{ID: client.ID, RequireMfa: true}); err != nil {
				return err
			}
			client.RequireMfa = true
		}
		if authMethod != "none" {
			secret, err = addSecret(ctx, q, client.ID, "initial")
		}
		return err
	})
	return client, secret, err
}

func addSecret(ctx context.Context, q *dbgen.Queries, clientID, label string) (string, error) {
	secret := token.New(secretPrefix)
	_, err := q.AddClientSecret(ctx, dbgen.AddClientSecretParams{ClientID: clientID, SecretHash: token.Hash(secret), Label: label})
	return secret, err
}

// AddSecret mints an additional secret (zero-downtime rotation: deploy the
// new one, then revoke the old).
func (a *Apps) AddSecret(ctx context.Context, clientID, label string) (string, error) {
	c, err := a.Get(ctx, clientID)
	if err != nil {
		return "", err
	}
	if c.AuthMethod == "none" {
		return "", errors.New("public applications have no secret")
	}
	return addSecret(ctx, a.st.Q, clientID, label)
}

func (a *Apps) RevokeSecret(ctx context.Context, clientID string, secretID uuid.UUID) error {
	n, err := a.st.Q.RevokeClientSecret(ctx, dbgen.RevokeClientSecretParams{ID: secretID, ClientID: clientID})
	if err == nil && n == 0 {
		return errors.New("no such active secret")
	}
	return err
}

func (a *Apps) Get(ctx context.Context, id string) (dbgen.OauthClient, error) {
	c, err := a.st.Q.GetClient(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, ErrClientNotFound
	}
	return c, err
}

func (a *Apps) List(ctx context.Context) ([]dbgen.OauthClient, error) { return a.st.Q.ListClients(ctx) }

func (a *Apps) Secrets(ctx context.Context, id string) ([]dbgen.ListClientSecretsRow, error) {
	return a.st.Q.ListClientSecrets(ctx, id)
}

// SetURIs replaces the redirect, post-logout and back-channel URIs.
func (a *Apps) SetURIs(ctx context.Context, id string, redirects, postLogout []string, backchannel string) error {
	c, err := a.Get(ctx, id)
	if err != nil {
		return err
	}
	if err := a.validateURIs(c.AppType, redirects, postLogout, backchannel); err != nil {
		return err
	}
	var bc *string
	if backchannel != "" {
		bc = &backchannel
	}
	_, err = a.st.Q.UpdateClientURIs(ctx, dbgen.UpdateClientURIsParams{
		ID: id, RedirectUris: redirects, PostLogoutRedirectUris: nonNil(postLogout), BackchannelLogoutUri: bc,
	})
	return err
}

func (a *Apps) SetActive(ctx context.Context, id string, active bool) error {
	if _, err := a.Get(ctx, id); err != nil {
		return err
	}
	status := "disabled"
	if active {
		status = "active"
	}
	return a.st.Q.SetClientStatus(ctx, dbgen.SetClientStatusParams{ID: id, Status: status})
}

// SetRequirePKCE toggles PKCE for confidential clients (public ones always need it).
func (a *Apps) SetRequirePKCE(ctx context.Context, id string, require bool) error {
	c, err := a.Get(ctx, id)
	if err != nil {
		return err
	}
	if c.AuthMethod == "none" && !require {
		return errors.New("public applications always require PKCE")
	}
	return a.st.Q.SetClientRequirePKCE(ctx, dbgen.SetClientRequirePKCEParams{ID: id, RequirePkce: require})
}

// SetRequireMFA toggles the second-factor requirement for an application.
func (a *Apps) SetRequireMFA(ctx context.Context, id string, require bool) error {
	if _, err := a.Get(ctx, id); err != nil {
		return err
	}
	return a.st.Q.SetClientRequireMFA(ctx, dbgen.SetClientRequireMFAParams{ID: id, RequireMfa: require})
}

func (a *Apps) Delete(ctx context.Context, id string) error {
	n, err := a.st.Q.DeleteClient(ctx, id)
	if err == nil && n == 0 {
		return ErrClientNotFound
	}
	return err
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func sanitizeID(s string) string {
	out := []byte{}
	for _, c := range []byte(s) {
		switch {
		case c >= 'A' && c <= 'Z':
			out = append(out, c+32)
		case (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_':
			out = append(out, c)
		default:
			out = append(out, '_')
		}
	}
	return string(out)
}

// SecretRotationHint is printed by tools after minting a secret.
const SecretRotationHint = "Store this secret now — it cannot be shown again."
