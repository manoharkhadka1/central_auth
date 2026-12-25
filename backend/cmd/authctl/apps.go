package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/google/uuid"

	"centralauth/internal/config"
	"centralauth/internal/crypto/envelope"
	"centralauth/internal/logging"
	"centralauth/internal/oidcop"
	"centralauth/internal/store"
	"centralauth/internal/store/dbgen"
)

// multi collects a repeatable string flag.
type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

type env struct {
	cfg   *config.Config
	st    *store.Store
	apps  *oidcop.Apps
	keys  *oidcop.KeyManager
	close func()
}

func openEnv(ctx context.Context) (*env, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, err
	}
	logger := logging.New("text", cfg.LogLevel)
	st, err := store.Open(ctx, cfg.Database, 30*time.Second, logger)
	if err != nil {
		return nil, err
	}
	if err := st.CheckSchema(ctx); err != nil {
		st.Close()
		return nil, err
	}
	kek, err := envelope.NewKeyring(cfg.KEK)
	if err != nil {
		st.Close()
		return nil, err
	}
	return &env{
		cfg:  cfg,
		st:   st,
		apps: oidcop.NewApps(st, !cfg.IsProduction()),
		keys: oidcop.NewKeyManager(st, kek, oidcop.KeyConfig{
			Algorithm: cfg.OIDC.SigningAlg, RotateEvery: cfg.OIDC.KeyRotation, Retain: cfg.OIDC.KeyRetain,
		}, logger),
		close: st.Close,
	}, nil
}

const appsUsage = `usage: authctl apps <command>

  create --name N --type web|spa|native --redirect-uri U [--redirect-uri U...]
         [--id ID] [--post-logout-uri U...] [--backchannel-uri U] [--logo-url U]
         [--homepage-url U] [--consent] [--no-pkce] [--refresh-tokens] [--json]
  list
  show <id>
  set-uris <id> --redirect-uri U... [--post-logout-uri U...] [--backchannel-uri U]
  add-secret <id> [--label L]            mint an additional secret (rotation)
  revoke-secret <id> <secret-id> --confirm
  set-pkce <id> on|off
  set-mfa <id> on|off       require a second factor (sessions without one are stepped up)
  disable <id> | enable <id>
  delete <id> --confirm [--i-know-this-is-prod]
`

func apps(ctx context.Context, args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, appsUsage)
		return errors.New("missing apps command")
	}
	e, err := openEnv(ctx)
	if err != nil {
		return err
	}
	defer e.close()
	sub, rest := args[0], args[1:]

	switch sub {
	case "create":
		fs := flag.NewFlagSet("apps create", flag.ContinueOnError)
		var spec oidcop.AppSpec
		var redirects, postLogout multi
		var noPKCE, asJSON bool
		fs.StringVar(&spec.ID, "id", "", "client id (default: generated)")
		fs.StringVar(&spec.Name, "name", "", "display name shown on the login and consent pages")
		fs.StringVar(&spec.Type, "type", "web", "web (confidential) | spa | native (public, PKCE)")
		fs.Var(&redirects, "redirect-uri", "allowed redirect URI (repeatable, exact match)")
		fs.Var(&postLogout, "post-logout-uri", "allowed post-logout redirect URI (repeatable)")
		fs.StringVar(&spec.BackchannelLogoutURI, "backchannel-uri", "", "OIDC back-channel logout endpoint")
		fs.StringVar(&spec.LogoURL, "logo-url", "", "logo shown to users")
		fs.StringVar(&spec.HomepageURL, "homepage-url", "", "homepage")
		fs.StringVar(&spec.Description, "description", "", "description")
		fs.BoolVar(&spec.RequireConsent, "consent", false, "ask users to consent (third-party apps)")
		fs.BoolVar(&spec.RequireMFA, "require-mfa", false, "require a second factor (two-step verification or a passkey)")
		fs.BoolVar(&spec.AllowLINEExchange, "line-exchange", false, "allow exchanging LINE LIFF ID tokens for tokens (RFC 8693; web apps only)")
		fs.BoolVar(&noPKCE, "no-pkce", false, "do not require PKCE (confidential apps only; discouraged)")
		fs.BoolVar(&spec.AllowRefreshTokens, "refresh-tokens", false, "allow the refresh_token grant (offline_access)")
		fs.BoolVar(&asJSON, "json", false, "print machine-readable JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		spec.RedirectURIs, spec.PostLogoutRedirectURIs, spec.DisablePKCE = redirects, postLogout, noPKCE
		c, secret, err := e.apps.Create(ctx, spec)
		if err != nil {
			return err
		}
		if asJSON {
			return json.NewEncoder(os.Stdout).Encode(map[string]any{"client_id": c.ID, "client_secret": secret, "type": c.AppType})
		}
		fmt.Printf("client_id:     %s\n", c.ID)
		if secret != "" {
			fmt.Printf("client_secret: %s\n\n%s\n", secret, oidcop.SecretRotationHint)
		} else {
			fmt.Println("(public client: no secret — use PKCE)")
		}
		fmt.Printf("\nissuer:        %s\n", e.cfg.PublicURL)
		return nil

	case "list":
		rows, err := e.apps.List(ctx)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tNAME\tTYPE\tSTATUS\tCONSENT\tPKCE\tREDIRECT URIS")
		for _, c := range rows {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%v\t%v\t%s\n", c.ID, c.Name, c.AppType, c.Status, c.RequireConsent, c.RequirePkce, strings.Join(c.RedirectUris, " "))
		}
		return tw.Flush()

	case "show":
		if len(rest) != 1 {
			return errors.New("usage: apps show <id>")
		}
		c, err := e.apps.Get(ctx, rest[0])
		if err != nil {
			return err
		}
		secrets, err := e.apps.Secrets(ctx, c.ID)
		if err != nil {
			return err
		}
		return printApp(c, secrets)

	case "set-uris":
		if len(rest) < 1 {
			return errors.New("usage: apps set-uris <id> --redirect-uri U...")
		}
		fs := flag.NewFlagSet("apps set-uris", flag.ContinueOnError)
		var redirects, postLogout multi
		var bc string
		fs.Var(&redirects, "redirect-uri", "")
		fs.Var(&postLogout, "post-logout-uri", "")
		fs.StringVar(&bc, "backchannel-uri", "", "")
		if err := fs.Parse(rest[1:]); err != nil {
			return err
		}
		return e.apps.SetURIs(ctx, rest[0], redirects, postLogout, bc)

	case "add-secret":
		if len(rest) < 1 {
			return errors.New("usage: apps add-secret <id> [--label L]")
		}
		fs := flag.NewFlagSet("apps add-secret", flag.ContinueOnError)
		label := fs.String("label", "rotated "+time.Now().UTC().Format("2006-01-02"), "")
		if err := fs.Parse(rest[1:]); err != nil {
			return err
		}
		secret, err := e.apps.AddSecret(ctx, rest[0], *label)
		if err != nil {
			return err
		}
		fmt.Printf("client_secret: %s\n\n%s\nThe previous secret stays valid until you revoke it.\n", secret, oidcop.SecretRotationHint)
		return nil

	case "revoke-secret":
		fs := flag.NewFlagSet("apps revoke-secret", flag.ContinueOnError)
		var g guard
		g.bind(fs)
		if len(rest) < 2 {
			return errors.New("usage: apps revoke-secret <id> <secret-id> --confirm")
		}
		if err := fs.Parse(rest[2:]); err != nil {
			return err
		}
		if err := g.check(e.cfg, "revoke a client secret"); err != nil {
			return err
		}
		id, err := uuid.Parse(rest[1])
		if err != nil {
			return fmt.Errorf("secret id: %w", err)
		}
		return e.apps.RevokeSecret(ctx, rest[0], id)

	case "set-pkce":
		if len(rest) != 2 || (rest[1] != "on" && rest[1] != "off") {
			return errors.New("usage: apps set-pkce <id> on|off")
		}
		return e.apps.SetRequirePKCE(ctx, rest[0], rest[1] == "on")

	case "set-mfa":
		if len(rest) != 2 || (rest[1] != "on" && rest[1] != "off") {
			return errors.New("usage: apps set-mfa <id> on|off")
		}
		return e.apps.SetRequireMFA(ctx, rest[0], rest[1] == "on")

	case "disable", "enable":
		if len(rest) != 1 {
			return fmt.Errorf("usage: apps %s <id>", sub)
		}
		return e.apps.SetActive(ctx, rest[0], sub == "enable")

	case "delete":
		fs := flag.NewFlagSet("apps delete", flag.ContinueOnError)
		var g guard
		g.bind(fs)
		if len(rest) < 1 {
			return errors.New("usage: apps delete <id> --confirm")
		}
		if err := fs.Parse(rest[1:]); err != nil {
			return err
		}
		if err := g.check(e.cfg, "delete an application and every token it holds"); err != nil {
			return err
		}
		return e.apps.Delete(ctx, rest[0])
	}
	fmt.Fprint(os.Stderr, appsUsage)
	return fmt.Errorf("unknown apps command %q", sub)
}

func printApp(c dbgen.OauthClient, secrets []dbgen.ListClientSecretsRow) error {
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	bc := ""
	if c.BackchannelLogoutUri != nil {
		bc = *c.BackchannelLogoutUri
	}
	for _, kv := range [][2]string{
		{"id", c.ID}, {"name", c.Name}, {"type", c.AppType}, {"auth method", c.AuthMethod}, {"status", c.Status},
		{"redirect URIs", strings.Join(c.RedirectUris, "\n\t")},
		{"post-logout URIs", strings.Join(c.PostLogoutRedirectUris, "\n\t")},
		{"back-channel URI", bc}, {"grant types", strings.Join(c.GrantTypes, " ")},
		{"scopes", strings.Join(c.AllowedScopes, " ")},
		{"require consent", fmt.Sprint(c.RequireConsent)}, {"require PKCE", fmt.Sprint(c.RequirePkce)},
		{"require MFA", fmt.Sprint(c.RequireMfa)},
		{"token TTLs", fmt.Sprintf("access %ds, id %ds, refresh %ds", c.AccessTokenTtlSeconds, c.IDTokenTtlSeconds, c.RefreshTokenTtlSeconds)},
	} {
		fmt.Fprintf(tw, "%s\t%s\n", kv[0], kv[1])
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if len(secrets) > 0 {
		fmt.Println("\nsecrets:")
		tw = tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "  ID\tLABEL\tCREATED\tLAST USED\tSTATE")
		for _, s := range secrets {
			last, state := "never", "active"
			if s.LastUsedAt != nil {
				last = s.LastUsedAt.UTC().Format(time.RFC3339)
			}
			if s.RevokedAt != nil {
				state = "revoked"
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n", s.ID, s.Label, s.CreatedAt.UTC().Format(time.RFC3339), last, state)
		}
		return tw.Flush()
	}
	return nil
}

func keys(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: authctl keys list | keys rotate --confirm")
	}
	e, err := openEnv(ctx)
	if err != nil {
		return err
	}
	defer e.close()
	switch args[0] {
	case "list":
		rows, err := e.st.Q.ListSigningKeys(ctx)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "KID\tALG\tSTATE\tCREATED\tACTIVATED\tRETIRED")
		ts := func(t *time.Time) string {
			if t == nil {
				return "-"
			}
			return t.UTC().Format(time.RFC3339)
		}
		for _, k := range rows {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", k.Kid, k.Alg, k.State, k.CreatedAt.UTC().Format(time.RFC3339), ts(k.ActivatedAt), ts(k.RetiredAt))
		}
		return tw.Flush()
	case "rotate":
		fs := flag.NewFlagSet("keys rotate", flag.ContinueOnError)
		var g guard
		g.bind(fs)
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if err := g.check(e.cfg, "rotate signing keys now"); err != nil {
			return err
		}
		if err := e.keys.Ensure(ctx); err != nil {
			return err
		}
		if err := e.keys.Rotate(ctx); err != nil {
			return err
		}
		fmt.Println("rotated: the previous next key is now active; a new next key is published. Servers pick it up within a minute.")
		return nil
	}
	return fmt.Errorf("unknown keys command %q", args[0])
}
