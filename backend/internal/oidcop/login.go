package oidcop

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"centralauth/internal/audit"
	"centralauth/internal/httpx"
	"centralauth/internal/session"
	"centralauth/internal/store/dbgen"
)

// consent_required (OIDC Core §3.1.2.6) has no constructor in the library.
func errConsentRequired() *oidc.Error {
	return &oidc.Error{ErrorType: "consent_required", Description: "The user has not granted the requested scopes."}
}

// handleLogin is the single decision point between /oauth2/authorize and
// code issuance (client.LoginURL points here). It is re-entered after each
// interactive step and decides from server state alone:
//
//	no / stale / wrong session → portal login   (prompt=none → login_required)
//	consent needed             → portal consent (prompt=none → consent_required)
//	user denied                → access_denied to the client
//	otherwise                  → bind user+session to the request → callback
//
// The SPA never decides whether a user is authenticated for a client.
func (p *Provider) handleLogin(w http.ResponseWriter, r *http.Request) {
	ctx := op.ContextWithIssuer(r.Context(), p.op.IssuerFromRequest(r))
	r = r.WithContext(ctx)
	id := r.URL.Query().Get("id")
	row, err := p.st.Q.GetAuthRequest(ctx, id)
	if err != nil || row.ConsumedAt != nil {
		p.portalError(w, r, "authorize_expired")
		return
	}
	ar := &AuthRequest{row: row}
	fail := func(e *oidc.Error) { op.AuthRequestError(w, r, ar, e, p.op) }

	if row.Done {
		http.Redirect(w, r, p.callbackURL(ctx, id), http.StatusFound)
		return
	}
	if row.Denied {
		fail(oidc.ErrAccessDenied().WithDescription("The user denied the request."))
		return
	}
	client, err := p.storage.getClient(ctx, row.ClientID)
	if err != nil {
		fail(oidc.ErrInvalidClient())
		return
	}

	prompts := row.Prompt
	silent := slices.Contains(prompts, oidc.PromptNone)
	active, _ := p.sessions.Lookup(ctx, session.TokenFrom(r), session.KindUser)

	if !p.authenticatedFor(active, row) {
		if silent {
			fail(oidc.ErrLoginRequired())
			return
		}
		http.Redirect(w, r, p.portalURL("/login", "auth_request", id), http.StatusFound)
		return
	}

	// Applications that require a second factor: step the session up (or,
	// with no factor enrolled yet, send the user to set one up).
	if client.row.RequireMfa && !slices.Contains(active.Session.Amr, "mfa") {
		if silent {
			fail(oidc.ErrInteractionRequired().WithDescription("The application requires two-step verification."))
			return
		}
		if p.stepUp == nil {
			fail(oidc.ErrServerError())
			return
		}
		ok, err := p.stepUp.BeginStepUp(ctx, w, httpx.MetaFrom(r), active, ContinueURL(id))
		if err != nil {
			fail(oidc.ErrServerError())
			return
		}
		if !ok {
			http.Redirect(w, r, p.portalURL("/account", "mfa_required", id), http.StatusFound)
			return
		}
		http.Redirect(w, r, p.portalURL("/login", "auth_request", id), http.StatusFound)
		return
	}

	if !row.ConsentGiven {
		needConsent := slices.Contains(prompts, oidc.PromptConsent)
		if client.row.RequireConsent && !needConsent {
			covered, err := p.grantCovers(ctx, active.User.ID, client.GetID(), row.Scopes)
			if err != nil {
				fail(oidc.ErrServerError())
				return
			}
			needConsent = !covered
		}
		if needConsent {
			if silent {
				fail(errConsentRequired())
				return
			}
			http.Redirect(w, r, p.portalURL("/consent", "auth_request", id), http.StatusFound)
			return
		}
	}

	authTime := active.Session.AuthTime
	if _, err := p.st.Q.CompleteAuthRequest(ctx, dbgen.CompleteAuthRequestParams{
		ID: id, UserID: &active.User.ID, SessionID: &active.Session.ID, AuthTime: &authTime, Amr: active.Session.Amr,
	}); err != nil {
		p.portalError(w, r, "authorize_expired")
		return
	}
	uid := active.User.ID
	p.audit.Record(ctx, httpx.MetaFrom(r), audit.Event{Action: audit.OIDCAuthorized, Success: true, Actor: &uid, Subject: &uid,
		Details: map[string]any{"client_id": client.GetID(), "scopes": row.Scopes}})
	http.Redirect(w, r, p.callbackURL(ctx, id), http.StatusFound)
}

// authenticatedFor reports whether the browser's session satisfies the
// request: present, matching an id_token_hint, and fresh enough for max_age
// (prompt=login arrives as max_age=0). A sign-in that happened after the
// request was created always satisfies freshness — that is what the user was
// sent to the login page to do — which also prevents a redirect loop.
func (p *Provider) authenticatedFor(a *session.Active, row dbgen.OidcAuthRequest) bool {
	if a == nil {
		return false
	}
	if row.HintSubject != "" && row.HintSubject != a.User.ID.String() {
		return false
	}
	// Strictly after: a sign-in from just before the request (an existing
	// session) must not satisfy prompt=login / max_age=0.
	if a.Session.AuthTime.After(row.CreatedAt) {
		return true
	}
	if slices.Contains(row.Prompt, oidc.PromptSelectAccount) {
		return false
	}
	if row.MaxAge != nil && time.Since(a.Session.AuthTime) > time.Duration(*row.MaxAge)*time.Second {
		return false
	}
	return true
}

func (p *Provider) grantCovers(ctx context.Context, userID uuid.UUID, clientID string, scopes []string) (bool, error) {
	g, err := p.st.Q.GetGrant(ctx, dbgen.GetGrantParams{UserID: userID, ClientID: clientID})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, s := range scopes {
		if !slices.Contains(g.Scopes, s) {
			return false, nil
		}
	}
	return true, nil
}

// --- portal-facing operations (served by the public JSON API) ---

// ClientSummary is what the portal may show about an application.
type ClientSummary struct {
	ID          string
	Name        string
	LogoURL     string
	HomepageURL string
}

type AuthorizeInfo struct {
	Client    ClientSummary
	Scopes    []string
	LoginHint string
	Prompt    []string
}

var ErrRequestNotFound = errors.New("authorization request not found or expired")

func summary(c dbgen.OauthClient) ClientSummary {
	return ClientSummary{ID: c.ID, Name: c.Name, LogoURL: c.LogoUrl, HomepageURL: c.HomepageUrl}
}

// AuthorizeInfo describes a pending request for the login and consent pages.
func (p *Provider) AuthorizeInfo(ctx context.Context, id string) (*AuthorizeInfo, error) {
	row, err := p.st.Q.GetAuthRequest(ctx, id)
	if err != nil || row.Done || row.ConsumedAt != nil {
		return nil, ErrRequestNotFound
	}
	c, err := p.st.Q.GetClient(ctx, row.ClientID)
	if err != nil {
		return nil, ErrRequestNotFound
	}
	return &AuthorizeInfo{Client: summary(c), Scopes: row.Scopes, LoginHint: row.LoginHint, Prompt: row.Prompt}, nil
}

// ContinueURL is where the portal sends the browser after a login or consent
// step: back to the decision point.
func ContinueURL(id string) string { return PathLogin + "?id=" + id }

// Consent records the signed-in user's decision for a pending request.
func (p *Provider) Consent(ctx context.Context, meta httpx.Meta, a *session.Active, id string, approve bool) (string, error) {
	row, err := p.st.Q.GetAuthRequest(ctx, id)
	if err != nil || row.Done || row.ConsumedAt != nil {
		return "", ErrRequestNotFound
	}
	uid := a.User.ID
	if approve {
		err = p.st.InTx(ctx, func(q *dbgen.Queries) error {
			if err := q.UpsertGrant(ctx, dbgen.UpsertGrantParams{UserID: uid, ClientID: row.ClientID, Scopes: row.Scopes}); err != nil {
				return err
			}
			return q.SetAuthRequestConsent(ctx, dbgen.SetAuthRequestConsentParams{ID: id, ConsentGiven: true, Denied: false})
		})
	} else {
		err = p.st.Q.SetAuthRequestConsent(ctx, dbgen.SetAuthRequestConsentParams{ID: id, ConsentGiven: false, Denied: true})
	}
	if err != nil {
		return "", err
	}
	action := audit.OIDCConsentGranted
	if !approve {
		action = audit.OIDCConsentDenied
	}
	p.audit.Record(ctx, meta, audit.Event{Action: action, Success: approve, Actor: &uid, Subject: &uid,
		Details: map[string]any{"client_id": row.ClientID, "scopes": row.Scopes}})
	return ContinueURL(id), nil
}

// LogoutInfo describes a logout awaiting confirmation.
func (p *Provider) LogoutInfo(ctx context.Context, id string) (*ClientSummary, error) {
	rq, err := p.st.Q.GetLogoutRequest(ctx, id)
	if err != nil {
		return nil, ErrRequestNotFound
	}
	if rq.ClientID == nil {
		return nil, nil
	}
	c, err := p.st.Q.GetClient(ctx, *rq.ClientID)
	if err != nil {
		return nil, nil
	}
	s := summary(c)
	return &s, nil
}

// TakeLogoutRequest consumes a confirmed logout and returns where to go next
// (the validated post_logout_redirect_uri, with state).
func (p *Provider) TakeLogoutRequest(ctx context.Context, id string) (string, error) {
	rq, err := p.st.Q.GetLogoutRequest(ctx, id)
	if err != nil {
		return "", ErrRequestNotFound
	}
	_ = p.st.Q.DeleteLogoutRequest(ctx, id)
	return rq.RedirectUri, nil
}
