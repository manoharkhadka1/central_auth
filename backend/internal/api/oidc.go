package api

import (
	"context"
	"errors"
	"net/http"

	"centralauth/internal/api/publicapi"
	"centralauth/internal/apperr"
	"centralauth/internal/identity"
	"centralauth/internal/oidcop"
	"centralauth/internal/session"
)

var errRequestGone = apperr.New(http.StatusNotFound, "authorize_request_not_found")

func toClientSummary(c oidcop.ClientSummary) publicapi.ClientSummary {
	return publicapi.ClientSummary{Id: c.ID, Name: c.Name, LogoUrl: c.LogoURL, HomepageUrl: c.HomepageURL}
}

func (p *Public) GetAuthorizeRequest(ctx context.Context, req publicapi.GetAuthorizeRequestRequestObject) (publicapi.GetAuthorizeRequestResponseObject, error) {
	info, err := p.OIDC.AuthorizeInfo(ctx, req.Id)
	if errors.Is(err, oidcop.ErrRequestNotFound) {
		return nil, errRequestGone
	}
	if err != nil {
		return nil, err
	}
	return publicapi.GetAuthorizeRequest200JSONResponse{
		Client:    toClientSummary(info.Client),
		Scopes:    info.Scopes,
		LoginHint: info.LoginHint,
		Prompt:    info.Prompt,
	}, nil
}

// Consent requires the browser's session: only the signed-in user can grant
// an application access to their own account.
func (p *Public) Consent(ctx context.Context, req publicapi.ConsentRequestObject) (publicapi.ConsentResponseObject, error) {
	if req.Body == nil {
		return nil, errBody
	}
	_, r, meta := httpOf(ctx)
	a, err := p.Identity.CurrentSession(ctx, session.TokenFrom(r))
	if errors.Is(err, identity.ErrNotSignedIn) {
		return nil, apperr.ErrUnauthenticated
	}
	if err != nil {
		return nil, err
	}
	next, err := p.OIDC.Consent(ctx, meta, a, req.Id, req.Body.Approve)
	if errors.Is(err, oidcop.ErrRequestNotFound) {
		return nil, errRequestGone
	}
	if err != nil {
		return nil, err
	}
	return publicapi.Consent200JSONResponse{RedirectTo: next}, nil
}

func (p *Public) GetLogoutRequest(ctx context.Context, req publicapi.GetLogoutRequestRequestObject) (publicapi.GetLogoutRequestResponseObject, error) {
	c, err := p.OIDC.LogoutInfo(ctx, req.Id)
	if errors.Is(err, oidcop.ErrRequestNotFound) {
		return nil, errRequestGone
	}
	if err != nil {
		return nil, err
	}
	out := publicapi.GetLogoutRequest200JSONResponse{}
	if c != nil {
		cs := toClientSummary(*c)
		out.Client = &cs
	}
	return out, nil
}

// ConfirmLogout is a same-origin POST (cross-origin requests are rejected by
// the /api CSRF guard), so only the user can trigger it — never a link.
func (p *Public) ConfirmLogout(ctx context.Context, req publicapi.ConfirmLogoutRequestObject) (publicapi.ConfirmLogoutResponseObject, error) {
	w, r, meta := httpOf(ctx)
	next, err := p.OIDC.TakeLogoutRequest(ctx, req.Id)
	if errors.Is(err, oidcop.ErrRequestNotFound) {
		return nil, errRequestGone
	}
	if err != nil {
		return nil, err
	}
	p.Identity.Logout(ctx, meta, session.TokenFrom(r))
	session.ClearCookie(w)
	return publicapi.ConfirmLogout200JSONResponse{RedirectTo: next}, nil
}
