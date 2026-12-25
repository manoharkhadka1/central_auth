package api

import (
	"context"

	"centralauth/internal/api/adminapi"
	"centralauth/internal/api/publicapi"
	"centralauth/internal/config"
	"centralauth/internal/flow"
	"centralauth/internal/identity"
	"centralauth/internal/mfa"
	"centralauth/internal/oidcop"
	"centralauth/internal/session"
	"centralauth/internal/settings"
	"centralauth/internal/version"
)

// Public implements publicapi.StrictServerInterface.
type Public struct {
	Settings *settings.Service
	Identity *identity.Service
	Flows    *flow.Service
	Sessions *session.Manager
	OIDC     *oidcop.Provider
	MFA      *mfa.Service
}

var _ publicapi.StrictServerInterface = (*Public)(nil)

func (p *Public) GetMeta(ctx context.Context, _ publicapi.GetMetaRequestObject) (publicapi.GetMetaResponseObject, error) {
	locales := make([]publicapi.Locale, 0, len(settings.SupportedLocales))
	for _, l := range settings.SupportedLocales {
		locales = append(locales, publicapi.Locale(l))
	}
	policy := publicapi.PasswordPolicy{MinLength: 12, MaxLength: 128}
	if p.Identity != nil {
		pol := p.Identity.Policy()
		policy = publicapi.PasswordPolicy{MinLength: pol.MinLength, MaxLength: pol.MaxLength, BreachCheck: pol.Breach != nil}
	}
	return publicapi.GetMeta200JSONResponse{
		ProductName:   p.Settings.ProductName(ctx),
		Version:       version.Version,
		DefaultLocale: publicapi.Locale(p.Settings.DefaultLocale(ctx)),
		Locales:       locales,
		Features: publicapi.Features{
			Registration: p.Settings.RegistrationEnabled(ctx),
			// Social providers arrive in Phase 4.
			Passkeys:        p.MFA != nil && p.MFA.PasskeysAvailable(),
			SocialProviders: p.socialProviders(),
		},
		PasswordPolicy: policy,
	}, nil
}

func (p *Public) socialProviders() []publicapi.SocialProvider {
	out := []publicapi.SocialProvider{}
	if p.Identity != nil {
		for _, n := range p.Identity.SocialProviders() {
			out = append(out, publicapi.SocialProvider(n))
		}
	}
	return out
}

// Admin implements adminapi.StrictServerInterface.
type Admin struct {
	Config   *config.Config
	Settings *settings.Service
}

var _ adminapi.StrictServerInterface = (*Admin)(nil)

func (a *Admin) GetAdminMeta(ctx context.Context, _ adminapi.GetAdminMetaRequestObject) (adminapi.GetAdminMetaResponseObject, error) {
	return adminapi.GetAdminMeta200JSONResponse{
		ProductName: a.Settings.ProductName(ctx),
		Version:     version.Version,
		Environment: adminapi.AdminMetaEnvironment(a.Config.Env),
		PublicUrl:   a.Config.PublicURL.String(),
	}, nil
}
