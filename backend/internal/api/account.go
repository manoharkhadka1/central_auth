package api

import (
	"context"
	"errors"

	"centralauth/internal/api/publicapi"
	"centralauth/internal/apperr"
	"centralauth/internal/identity"
	"centralauth/internal/mfa"
	"centralauth/internal/session"
)

// signedIn resolves the browser's session or fails with 401.
func (p *Public) signedIn(ctx context.Context) (*session.Active, error) {
	_, r, _ := httpOf(ctx)
	a, err := p.Identity.CurrentSession(ctx, session.TokenFrom(r))
	if errors.Is(err, identity.ErrNotSignedIn) {
		return nil, apperr.ErrUnauthenticated
	}
	return a, err
}

// recent resolves the session and requires a recent sign-in or confirmation
// (sensitive changes: a stolen session cookie alone must not be enough).
func (p *Public) recent(ctx context.Context) (*session.Active, error) {
	a, err := p.signedIn(ctx)
	if err != nil {
		return nil, err
	}
	return a, identity.RequireRecent(a)
}

func codesPtr(c []string) *[]string {
	if len(c) == 0 {
		return nil
	}
	return &c
}

func (p *Public) GetSecurity(ctx context.Context, _ publicapi.GetSecurityRequestObject) (publicapi.GetSecurityResponseObject, error) {
	a, err := p.signedIn(ctx)
	if err != nil {
		return nil, err
	}
	o, err := p.MFA.Overview(ctx, a.User)
	if err != nil {
		return nil, err
	}
	out := publicapi.GetSecurity200JSONResponse{
		MfaEnabled:             o.MFAEnabled(),
		HasPassword:            p.Identity.HasPassword(ctx, a.User.ID),
		Totp:                   publicapi.TOTPStatus{Enabled: o.TOTP, Since: o.TOTPSince},
		Passkeys:               []publicapi.Passkey{},
		EmailMfa:               o.EmailMFA,
		RecoveryCodesRemaining: int(o.RecoveryRemaining),
		TrustedDevices:         int(o.TrustedDevices),
	}
	for _, k := range o.Passkeys {
		out.Passkeys = append(out.Passkeys, toPasskey(k))
	}
	ids, err := p.Identity.Identities(ctx, a.User.ID)
	if err != nil {
		return nil, err
	}
	out.Identities = []publicapi.Identity{}
	for _, i := range ids {
		out.Identities = append(out.Identities, publicapi.Identity{
			Id: i.ID, Provider: publicapi.SocialProvider(i.Provider), Name: i.Name, Email: i.Email, CreatedAt: i.CreatedAt, LastUsedAt: i.LastUsedAt,
		})
	}
	out.Providers = p.socialProviders()
	if until, ok := identity.RecentlyAuthenticated(a); ok {
		out.ReauthExpiresAt = &until
	}
	return out, nil
}

func toPasskey(k mfa.Passkey) publicapi.Passkey {
	return publicapi.Passkey{Id: k.ID, Name: k.Name, CreatedAt: k.CreatedAt, LastUsedAt: k.LastUsedAt, Synced: k.Synced}
}

func (p *Public) Reauthenticate(ctx context.Context, req publicapi.ReauthenticateRequestObject) (publicapi.ReauthenticateResponseObject, error) {
	if req.Body == nil {
		return nil, errBody
	}
	a, err := p.signedIn(ctx)
	if err != nil {
		return nil, err
	}
	_, _, meta := httpOf(ctx)
	until, err := p.Identity.Reauthenticate(ctx, meta, a, string(req.Body.Method), deref(req.Body.Password), deref(req.Body.Code))
	if err != nil {
		return nil, err
	}
	return publicapi.Reauthenticate200JSONResponse{ExpiresAt: until}, nil
}

func (p *Public) ReauthPasskeyOptions(ctx context.Context, _ publicapi.ReauthPasskeyOptionsRequestObject) (publicapi.ReauthPasskeyOptionsResponseObject, error) {
	a, err := p.signedIn(ctx)
	if err != nil {
		return nil, err
	}
	opts, err := p.Identity.ReauthPasskeyOptions(ctx, a)
	if err != nil {
		return nil, err
	}
	return publicapi.ReauthPasskeyOptions200JSONResponse{PublicKey: opts}, nil
}

func (p *Public) ReauthPasskey(ctx context.Context, req publicapi.ReauthPasskeyRequestObject) (publicapi.ReauthPasskeyResponseObject, error) {
	if req.Body == nil {
		return nil, errBody
	}
	cred, err := credentialBytes(req.Body.Credential)
	if err != nil {
		return nil, err
	}
	a, err := p.signedIn(ctx)
	if err != nil {
		return nil, err
	}
	_, _, meta := httpOf(ctx)
	until, err := p.Identity.ReauthPasskey(ctx, meta, a, cred)
	if err != nil {
		return nil, err
	}
	return publicapi.ReauthPasskey200JSONResponse{ExpiresAt: until}, nil
}

func (p *Public) BeginTOTP(ctx context.Context, _ publicapi.BeginTOTPRequestObject) (publicapi.BeginTOTPResponseObject, error) {
	a, err := p.recent(ctx)
	if err != nil {
		return nil, err
	}
	secret, uri, err := p.MFA.BeginTOTP(ctx, a.User)
	if err != nil {
		return nil, err
	}
	return publicapi.BeginTOTP200JSONResponse{Secret: secret, Uri: uri}, nil
}

// ConfirmTOTP needs no fresh confirmation: it can only activate the pending
// secret that BeginTOTP (which did) created.
func (p *Public) ConfirmTOTP(ctx context.Context, req publicapi.ConfirmTOTPRequestObject) (publicapi.ConfirmTOTPResponseObject, error) {
	if req.Body == nil {
		return nil, errBody
	}
	a, err := p.signedIn(ctx)
	if err != nil {
		return nil, err
	}
	_, _, meta := httpOf(ctx)
	codes, err := p.MFA.ConfirmTOTP(ctx, meta, a.User, req.Body.Code)
	if err != nil {
		return nil, err
	}
	return publicapi.ConfirmTOTP200JSONResponse{RecoveryCodes: codesPtr(codes)}, nil
}

func (p *Public) DisableTOTP(ctx context.Context, _ publicapi.DisableTOTPRequestObject) (publicapi.DisableTOTPResponseObject, error) {
	a, err := p.recent(ctx)
	if err != nil {
		return nil, err
	}
	_, _, meta := httpOf(ctx)
	if err := p.MFA.DisableTOTP(ctx, meta, a.User); err != nil {
		return nil, err
	}
	return publicapi.DisableTOTP204Response{}, nil
}

func (p *Public) PasskeyRegistrationOptions(ctx context.Context, _ publicapi.PasskeyRegistrationOptionsRequestObject) (publicapi.PasskeyRegistrationOptionsResponseObject, error) {
	a, err := p.recent(ctx)
	if err != nil {
		return nil, err
	}
	opts, err := p.MFA.BeginPasskeyRegistration(ctx, a.Session.ID, a.User)
	if err != nil {
		return nil, err
	}
	return publicapi.PasskeyRegistrationOptions200JSONResponse{PublicKey: opts}, nil
}

// AddPasskey finishes a ceremony that PasskeyRegistrationOptions (recent
// confirmation required) bound to this session.
func (p *Public) AddPasskey(ctx context.Context, req publicapi.AddPasskeyRequestObject) (publicapi.AddPasskeyResponseObject, error) {
	if req.Body == nil {
		return nil, errBody
	}
	cred, err := credentialBytes(req.Body.Credential)
	if err != nil {
		return nil, err
	}
	a, err := p.signedIn(ctx)
	if err != nil {
		return nil, err
	}
	_, r, meta := httpOf(ctx)
	name := deref(req.Body.Name)
	if name == "" {
		name = mfa.DeviceSummary(r.UserAgent())
	}
	k, codes, err := p.MFA.FinishPasskeyRegistration(ctx, meta, a.Session.ID, a.User, name, cred)
	if err != nil {
		return nil, err
	}
	return publicapi.AddPasskey200JSONResponse{Passkey: toPasskey(k), RecoveryCodes: codesPtr(codes)}, nil
}

func (p *Public) RenamePasskey(ctx context.Context, req publicapi.RenamePasskeyRequestObject) (publicapi.RenamePasskeyResponseObject, error) {
	if req.Body == nil {
		return nil, errBody
	}
	a, err := p.signedIn(ctx)
	if err != nil {
		return nil, err
	}
	if err := p.MFA.RenamePasskey(ctx, a.User, req.PasskeyId, req.Body.Name); err != nil {
		return nil, err
	}
	return publicapi.RenamePasskey204Response{}, nil
}

func (p *Public) DeletePasskey(ctx context.Context, req publicapi.DeletePasskeyRequestObject) (publicapi.DeletePasskeyResponseObject, error) {
	a, err := p.recent(ctx)
	if err != nil {
		return nil, err
	}
	_, _, meta := httpOf(ctx)
	if err := p.MFA.DeletePasskey(ctx, meta, a.User, req.PasskeyId); err != nil {
		return nil, err
	}
	return publicapi.DeletePasskey204Response{}, nil
}

func (p *Public) SetEmailMFA(ctx context.Context, req publicapi.SetEmailMFARequestObject) (publicapi.SetEmailMFAResponseObject, error) {
	if req.Body == nil {
		return nil, errBody
	}
	a, err := p.recent(ctx)
	if err != nil {
		return nil, err
	}
	_, _, meta := httpOf(ctx)
	codes, err := p.MFA.SetEmailMFA(ctx, meta, a.User, req.Body.Enabled)
	if err != nil {
		return nil, err
	}
	return publicapi.SetEmailMFA200JSONResponse{RecoveryCodes: codesPtr(codes)}, nil
}

func (p *Public) RegenerateRecoveryCodes(ctx context.Context, _ publicapi.RegenerateRecoveryCodesRequestObject) (publicapi.RegenerateRecoveryCodesResponseObject, error) {
	a, err := p.recent(ctx)
	if err != nil {
		return nil, err
	}
	o, err := p.MFA.Overview(ctx, a.User)
	if err != nil {
		return nil, err
	}
	if !o.MFAEnabled() {
		return nil, mfa.ErrNotEnrolled
	}
	_, _, meta := httpOf(ctx)
	codes, err := p.MFA.RegenerateRecoveryCodes(ctx, meta, a.User)
	if err != nil {
		return nil, err
	}
	return publicapi.RegenerateRecoveryCodes200JSONResponse{RecoveryCodes: codes}, nil
}

func (p *Public) ForgetTrustedDevices(ctx context.Context, _ publicapi.ForgetTrustedDevicesRequestObject) (publicapi.ForgetTrustedDevicesResponseObject, error) {
	a, err := p.signedIn(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := p.MFA.ForgetTrustedDevices(ctx, a.User); err != nil {
		return nil, err
	}
	return publicapi.ForgetTrustedDevices204Response{}, nil
}

func (p *Public) ConnectIdentity(ctx context.Context, req publicapi.ConnectIdentityRequestObject) (publicapi.ConnectIdentityResponseObject, error) {
	a, err := p.recent(ctx)
	if err != nil {
		return nil, err
	}
	u, err := p.Identity.SocialConnectStart(ctx, a, string(req.Provider))
	if err != nil {
		return nil, err
	}
	return publicapi.ConnectIdentity200JSONResponse{RedirectTo: u}, nil
}

func (p *Public) DisconnectIdentity(ctx context.Context, req publicapi.DisconnectIdentityRequestObject) (publicapi.DisconnectIdentityResponseObject, error) {
	a, err := p.recent(ctx)
	if err != nil {
		return nil, err
	}
	_, _, meta := httpOf(ctx)
	if err := p.Identity.DisconnectIdentity(ctx, meta, a, req.IdentityId); err != nil {
		return nil, err
	}
	return publicapi.DisconnectIdentity204Response{}, nil
}
