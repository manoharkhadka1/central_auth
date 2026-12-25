package api

import (
	"context"
	"net/http"

	"github.com/go-chi/chi/v5"

	"centralauth/internal/api/publicapi"
	"centralauth/internal/apperr"
	"centralauth/internal/httpx"
	"centralauth/internal/identity"
)

// SocialStart and SocialCallback are browser navigations (redirects), not
// JSON API calls: GET /auth/social/{provider}/start?return_to=… and the
// provider's redirect back to /auth/social/{provider}/callback.
func (p *Public) SocialStart(w http.ResponseWriter, r *http.Request) {
	l := identity.Login{W: w, R: r, Meta: httpx.MetaFrom(r)}
	returnTo := r.URL.Query().Get("return_to")
	u, err := p.Identity.SocialStart(r.Context(), l, chi.URLParam(r, "provider"), returnTo)
	if err != nil {
		code := identity.SocialFailed
		if e, ok := apperr.As(err); ok {
			code = e.Code
		}
		http.Redirect(w, r, "/login?social_error="+code, http.StatusFound)
		return
	}
	http.Redirect(w, r, u, http.StatusFound)
}

func (p *Public) SocialCallback(w http.ResponseWriter, r *http.Request) {
	l := identity.Login{W: w, R: r, Meta: httpx.MetaFrom(r)}
	res := p.Identity.SocialCallback(r.Context(), l, chi.URLParam(r, "provider"), r.URL.Query())
	if res.SessionToken != "" {
		p.Sessions.SetCookie(w, res.SessionToken)
	}
	http.Redirect(w, r, res.Redirect, http.StatusFound)
}

func (p *Public) LoginSocialCreate(ctx context.Context, _ publicapi.LoginSocialCreateRequestObject) (publicapi.LoginSocialCreateResponseObject, error) {
	f, err := p.currentFlow(ctx)
	if err != nil {
		return nil, err
	}
	res, err := p.Identity.SocialCreate(ctx, loginCtx(ctx), f)
	if err != nil {
		return nil, err
	}
	return publicapi.LoginSocialCreate200JSONResponse{LoginResultJSONResponse: publicapi.LoginResultJSONResponse(p.loginResult(ctx, res))}, nil
}

func (p *Public) LoginSocialExisting(ctx context.Context, _ publicapi.LoginSocialExistingRequestObject) (publicapi.LoginSocialExistingResponseObject, error) {
	f, err := p.currentFlow(ctx)
	if err != nil {
		return nil, err
	}
	f, err = p.Identity.SocialExisting(ctx, f)
	if err != nil {
		return nil, err
	}
	return publicapi.LoginSocialExisting200JSONResponse(p.toFlow(ctx, f)), nil
}
