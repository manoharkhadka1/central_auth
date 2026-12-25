package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"centralauth/internal/api/publicapi"
	"centralauth/internal/apperr"
	"centralauth/internal/flow"
	"centralauth/internal/httpx"
	"centralauth/internal/identity"
	"centralauth/internal/session"
	"centralauth/internal/store/dbgen"
)

// httpOf returns the request/response the strict handler is serving (stored
// by the withHTTP strict middleware) plus the request's security metadata.
func httpOf(ctx context.Context) (http.ResponseWriter, *http.Request, httpx.Meta) {
	w, r, ok := httpx.HTTPFrom(ctx)
	if !ok {
		panic("api: handler called without withHTTP middleware")
	}
	return w, r, httpx.MetaFrom(r)
}

var errBody = apperr.BadRequest(apperr.CodeInvalidRequest)

var accepted = publicapi.Accepted{Status: publicapi.AcceptedStatusAccepted}

func toUser(u dbgen.User) publicapi.User {
	var email *openapi_types.Email
	if u.Email != nil {
		e := openapi_types.Email(*u.Email)
		email = &e
	}
	return publicapi.User{
		Id:            u.ID,
		Email:         email,
		EmailVerified: u.EmailVerifiedAt != nil,
		Name:          u.Name,
		Locale:        publicapi.Locale(u.Locale),
		CreatedAt:     u.CreatedAt,
	}
}

func (p *Public) toFlow(ctx context.Context, f dbgen.LoginFlow) publicapi.LoginFlow {
	out := publicapi.LoginFlow{
		Step:       publicapi.LoginFlowStep(f.Step),
		Email:      f.Email,
		ReturnTo:   f.ReturnTo,
		ExpiresAt:  f.ExpiresAt,
		CodeSentAt: f.CodeSentAt,
	}
	if f.Step == flow.StepMFA {
		methods := []publicapi.MFAMethod{}
		for _, m := range p.Identity.FlowMethods(ctx, f) {
			methods = append(methods, publicapi.MFAMethod(m))
		}
		stepUp := f.StepupSessionID != nil
		out.Methods, out.StepUp = &methods, &stepUp
	}
	if f.LinkProvider != nil {
		out.Link = &publicapi.PendingLink{
			Provider: publicapi.SocialProvider(*f.LinkProvider), Name: f.LinkName, Email: f.LinkEmail,
			// "An account with this address exists" is only ever said when the
			// provider proved the address (and the flow is at that account).
			VerifiedEmail: f.LinkEmailVerified && f.UserID != nil,
		}
	}
	return out
}

func loginCtx(ctx context.Context) identity.Login {
	w, r, meta := httpOf(ctx)
	return identity.Login{W: w, R: r, Meta: meta}
}

// currentFlow returns the browser's open sign-in flow.
func (p *Public) currentFlow(ctx context.Context) (dbgen.LoginFlow, error) {
	_, r, _ := httpOf(ctx)
	f, err := p.Flows.Current(ctx, r)
	if errors.Is(err, flow.ErrNoFlow) {
		return f, apperr.ErrFlowExpired
	}
	return f, err
}

// loginResult sets the session cookie when signed in, or reports the next step.
func (p *Public) loginResult(ctx context.Context, res *identity.LoginResult) publicapi.LoginResult {
	if !res.Done {
		fl := p.toFlow(ctx, res.Flow)
		return publicapi.LoginResult{Done: false, Flow: &fl}
	}
	w, _, _ := httpOf(ctx)
	p.Sessions.SetCookie(w, res.SessionToken)
	return publicapi.LoginResult{Done: true, RedirectTo: &res.RedirectTo}
}

func credentialBytes(c map[string]any) ([]byte, error) {
	if len(c) == 0 {
		return nil, errBody
	}
	b, err := json.Marshal(c)
	if err != nil || len(b) > 64<<10 {
		return nil, errBody
	}
	return b, nil
}

func deref[T any](p *T) T {
	var zero T
	if p == nil {
		return zero
	}
	return *p
}

func (p *Public) GetSession(ctx context.Context, _ publicapi.GetSessionRequestObject) (publicapi.GetSessionResponseObject, error) {
	_, r, _ := httpOf(ctx)
	a, err := p.Identity.CurrentSession(ctx, session.TokenFrom(r))
	if errors.Is(err, identity.ErrNotSignedIn) {
		return nil, apperr.ErrUnauthenticated
	}
	if err != nil {
		return nil, err
	}
	return publicapi.GetSession200JSONResponse{
		User: toUser(a.User),
		Session: publicapi.Session{
			Id:            a.Session.ID,
			CreatedAt:     a.Session.CreatedAt,
			AuthTime:      a.Session.AuthTime,
			IdleExpiresAt: a.Session.IdleExpiresAt,
			ExpiresAt:     a.Session.AbsoluteExpiresAt,
			Amr:           a.Session.Amr,
		},
	}, nil
}

func (p *Public) Logout(ctx context.Context, _ publicapi.LogoutRequestObject) (publicapi.LogoutResponseObject, error) {
	w, r, meta := httpOf(ctx)
	p.Identity.Logout(ctx, meta, session.TokenFrom(r))
	session.ClearCookie(w)
	return publicapi.Logout204Response{}, nil
}

func (p *Public) GetLoginFlow(ctx context.Context, _ publicapi.GetLoginFlowRequestObject) (publicapi.GetLoginFlowResponseObject, error) {
	f, err := p.currentFlow(ctx)
	if err != nil {
		return nil, err
	}
	return publicapi.GetLoginFlow200JSONResponse(p.toFlow(ctx, f)), nil
}

func (p *Public) LoginIdentify(ctx context.Context, req publicapi.LoginIdentifyRequestObject) (publicapi.LoginIdentifyResponseObject, error) {
	if req.Body == nil {
		return nil, errBody
	}
	f, err := p.Identity.LoginIdentify(ctx, loginCtx(ctx), deref(req.Body.ReturnTo), req.Body.Email, deref(req.Body.ContinueLink))
	if err != nil {
		return nil, err
	}
	return publicapi.LoginIdentify200JSONResponse(p.toFlow(ctx, f)), nil
}

func (p *Public) LoginPassword(ctx context.Context, req publicapi.LoginPasswordRequestObject) (publicapi.LoginPasswordResponseObject, error) {
	if req.Body == nil {
		return nil, errBody
	}
	f, err := p.currentFlow(ctx)
	if err != nil {
		return nil, err
	}
	res, err := p.Identity.LoginPassword(ctx, loginCtx(ctx), f, req.Body.Password)
	if err != nil {
		return nil, err
	}
	return publicapi.LoginPassword200JSONResponse{LoginResultJSONResponse: publicapi.LoginResultJSONResponse(p.loginResult(ctx, res))}, nil
}

func (p *Public) LoginPasskeyOptions(ctx context.Context, req publicapi.LoginPasskeyOptionsRequestObject) (publicapi.LoginPasskeyOptionsResponseObject, error) {
	returnTo, continueLink := "", false
	if req.Body != nil {
		returnTo, continueLink = deref(req.Body.ReturnTo), deref(req.Body.ContinueLink)
	}
	opts, err := p.Identity.PasskeyOptions(ctx, loginCtx(ctx), returnTo, continueLink)
	if err != nil {
		return nil, err
	}
	return publicapi.LoginPasskeyOptions200JSONResponse{PublicKey: opts}, nil
}

func (p *Public) LoginPasskey(ctx context.Context, req publicapi.LoginPasskeyRequestObject) (publicapi.LoginPasskeyResponseObject, error) {
	if req.Body == nil {
		return nil, errBody
	}
	cred, err := credentialBytes(req.Body.Credential)
	if err != nil {
		return nil, err
	}
	f, err := p.currentFlow(ctx)
	if err != nil {
		return nil, err
	}
	res, err := p.Identity.LoginPasskey(ctx, loginCtx(ctx), f, cred)
	if err != nil {
		return nil, err
	}
	return publicapi.LoginPasskey200JSONResponse{LoginResultJSONResponse: publicapi.LoginResultJSONResponse(p.loginResult(ctx, res))}, nil
}

func (p *Public) LoginSendCode(ctx context.Context, _ publicapi.LoginSendCodeRequestObject) (publicapi.LoginSendCodeResponseObject, error) {
	f, err := p.currentFlow(ctx)
	if err != nil {
		return nil, err
	}
	f, err = p.Identity.SendCode(ctx, loginCtx(ctx), f)
	if err != nil {
		return nil, err
	}
	return publicapi.LoginSendCode200JSONResponse(p.toFlow(ctx, f)), nil
}

func (p *Public) LoginCode(ctx context.Context, req publicapi.LoginCodeRequestObject) (publicapi.LoginCodeResponseObject, error) {
	if req.Body == nil {
		return nil, errBody
	}
	f, err := p.currentFlow(ctx)
	if err != nil {
		return nil, err
	}
	res, err := p.Identity.LoginCode(ctx, loginCtx(ctx), f, req.Body.Code)
	if err != nil {
		return nil, err
	}
	return publicapi.LoginCode200JSONResponse{LoginResultJSONResponse: publicapi.LoginResultJSONResponse(p.loginResult(ctx, res))}, nil
}

func (p *Public) LoginMFA(ctx context.Context, req publicapi.LoginMFARequestObject) (publicapi.LoginMFAResponseObject, error) {
	if req.Body == nil {
		return nil, errBody
	}
	f, err := p.currentFlow(ctx)
	if err != nil {
		return nil, err
	}
	b := req.Body
	res, err := p.Identity.LoginMFA(ctx, loginCtx(ctx), f, string(b.Method), deref(b.Code), deref(b.Password), deref(b.RememberDevice))
	if err != nil {
		return nil, err
	}
	return publicapi.LoginMFA200JSONResponse{LoginResultJSONResponse: publicapi.LoginResultJSONResponse(p.loginResult(ctx, res))}, nil
}

func (p *Public) LoginMFAPasskeyOptions(ctx context.Context, _ publicapi.LoginMFAPasskeyOptionsRequestObject) (publicapi.LoginMFAPasskeyOptionsResponseObject, error) {
	f, err := p.currentFlow(ctx)
	if err != nil {
		return nil, err
	}
	opts, err := p.Identity.MFAPasskeyOptions(ctx, loginCtx(ctx), f)
	if err != nil {
		return nil, err
	}
	return publicapi.LoginMFAPasskeyOptions200JSONResponse{PublicKey: opts}, nil
}

func (p *Public) LoginMFAPasskey(ctx context.Context, req publicapi.LoginMFAPasskeyRequestObject) (publicapi.LoginMFAPasskeyResponseObject, error) {
	if req.Body == nil {
		return nil, errBody
	}
	cred, err := credentialBytes(req.Body.Credential)
	if err != nil {
		return nil, err
	}
	f, err := p.currentFlow(ctx)
	if err != nil {
		return nil, err
	}
	res, err := p.Identity.LoginMFAPasskey(ctx, loginCtx(ctx), f, cred, deref(req.Body.RememberDevice))
	if err != nil {
		return nil, err
	}
	return publicapi.LoginMFAPasskey200JSONResponse{LoginResultJSONResponse: publicapi.LoginResultJSONResponse(p.loginResult(ctx, res))}, nil
}

func (p *Public) Register(ctx context.Context, req publicapi.RegisterRequestObject) (publicapi.RegisterResponseObject, error) {
	if req.Body == nil {
		return nil, errBody
	}
	_, _, meta := httpOf(ctx)
	locale := ""
	if req.Body.Locale != nil {
		locale = string(*req.Body.Locale)
	}
	err := p.Identity.Register(ctx, meta, identity.RegisterInput{
		Email: req.Body.Email, Password: req.Body.Password, Name: req.Body.Name, Locale: locale,
	})
	if err != nil {
		return nil, err
	}
	return publicapi.Register202JSONResponse(accepted), nil
}

func (p *Public) VerifyEmail(ctx context.Context, req publicapi.VerifyEmailRequestObject) (publicapi.VerifyEmailResponseObject, error) {
	if req.Body == nil {
		return nil, errBody
	}
	_, _, meta := httpOf(ctx)
	email, err := p.Identity.VerifyEmail(ctx, meta, req.Body.Token)
	if err != nil {
		return nil, err
	}
	return publicapi.VerifyEmail200JSONResponse{Email: email}, nil
}

func (p *Public) ResendVerification(ctx context.Context, req publicapi.ResendVerificationRequestObject) (publicapi.ResendVerificationResponseObject, error) {
	if req.Body == nil {
		return nil, errBody
	}
	_, _, meta := httpOf(ctx)
	if err := p.Identity.ResendVerification(ctx, meta, req.Body.Email); err != nil {
		return nil, err
	}
	return publicapi.ResendVerification202JSONResponse(accepted), nil
}

func (p *Public) RequestPasswordReset(ctx context.Context, req publicapi.RequestPasswordResetRequestObject) (publicapi.RequestPasswordResetResponseObject, error) {
	if req.Body == nil {
		return nil, errBody
	}
	_, _, meta := httpOf(ctx)
	if err := p.Identity.RequestPasswordReset(ctx, meta, req.Body.Email); err != nil {
		return nil, err
	}
	return publicapi.RequestPasswordReset202JSONResponse(accepted), nil
}

func (p *Public) ResetPassword(ctx context.Context, req publicapi.ResetPasswordRequestObject) (publicapi.ResetPasswordResponseObject, error) {
	if req.Body == nil {
		return nil, errBody
	}
	_, _, meta := httpOf(ctx)
	if err := p.Identity.ResetPassword(ctx, meta, req.Body.Token, req.Body.Password); err != nil {
		return nil, err
	}
	return publicapi.ResetPassword204Response{}, nil
}
