// Package mockidp is a fake Google / Microsoft / LINE for tests and local
// development. It imitates the quirks Central Auth must handle: Microsoft's
// multi-tenant issuer template, LINE's HS256 (channel secret) web tokens and
// ES256 LIFF tokens. It checks what a real provider checks (client secret,
// redirect_uri, PKCE, single-use codes), so a client that skips them fails.
//
// Never deploy it: it signs in anyone as anyone.
package mockidp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"html/template"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// TenantID is the Microsoft tenant the mock puts in tid.
const TenantID = "9f0c4a52-5b2b-4f1e-9a4e-1d2c3b4a5f60"

type Client struct{ ID, Secret string }

type Server struct {
	// Base is how Central Auth reaches the mock (issuer, token, JWKS).
	Base string
	// BrowserBase is how a browser reaches it (authorization endpoint). In
	// Docker the two differ; in tests they are the same.
	BrowserBase string
	Clients     map[string]Client // provider → client

	rsaKey *rsa.PrivateKey
	ecKey  *ecdsa.PrivateKey

	mu    sync.Mutex
	codes map[string]grant
}

type User struct {
	Sub           string `json:"sub"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	Name          string `json:"name"`
}

type grant struct {
	provider, clientID, redirectURI, nonce, challenge string
	user                                              User
	expires                                           time.Time
}

func New(base, browserBase string, clients map[string]Client) *Server {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if browserBase == "" {
		browserBase = base
	}
	return &Server{Base: strings.TrimRight(base, "/"), BrowserBase: strings.TrimRight(browserBase, "/"), Clients: clients,
		rsaKey: rk, ecKey: ek, codes: map[string]grant{}}
}

// Issuer returns the issuer URL to configure for a provider.
func (s *Server) Issuer(provider string) string {
	if provider == "microsoft" {
		return s.Base + "/microsoft/common/v2.0"
	}
	return s.Base + "/" + provider
}

func (s *Server) issuerFor(provider string) string {
	if provider == "microsoft" {
		return s.Base + "/microsoft/" + TenantID + "/v2.0"
	}
	return s.Base + "/" + provider
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, p := range []string{"google", "line"} {
		s.routes(mux, p, "/"+p)
	}
	s.routes(mux, "microsoft", "/microsoft/common/v2.0")
	mux.HandleFunc("POST /line/liff-token", s.liffToken)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	return mux
}

func (s *Server) routes(mux *http.ServeMux, provider, prefix string) {
	mux.HandleFunc("GET "+prefix+"/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		issuer := s.issuerFor(provider)
		if provider == "microsoft" {
			issuer = s.Base + "/microsoft/{tenantid}/v2.0" // what Microsoft's /common really publishes
		}
		writeJSON(w, map[string]any{
			"issuer":                                issuer,
			"authorization_endpoint":                s.BrowserBase + prefix + "/authorize",
			"token_endpoint":                        s.Base + prefix + "/token",
			"jwks_uri":                              s.Base + prefix + "/jwks",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256", "ES256", "HS256"},
			"code_challenge_methods_supported":      []string{"S256"},
		})
	})
	mux.HandleFunc("GET "+prefix+"/jwks", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &s.rsaKey.PublicKey, KeyID: "rsa1", Algorithm: "RS256", Use: "sig"},
			{Key: &s.ecKey.PublicKey, KeyID: "ec1", Algorithm: "ES256", Use: "sig"},
		}})
	})
	mux.HandleFunc("GET "+prefix+"/authorize", func(w http.ResponseWriter, r *http.Request) { s.authorizePage(w, r, provider, prefix) })
	mux.HandleFunc("POST "+prefix+"/authorize", func(w http.ResponseWriter, r *http.Request) { s.authorize(w, r, provider) })
	mux.HandleFunc("POST "+prefix+"/token", func(w http.ResponseWriter, r *http.Request) { s.token(w, r, provider) })
}

var page = template.Must(template.New("p").Parse(`<!doctype html><meta charset="utf-8"><title>Mock {{.Provider}}</title>
<style>body{font:15px system-ui;max-width:28rem;margin:3rem auto}label{display:block;margin:.6rem 0}input[type=text]{width:100%;padding:.4rem}</style>
<h1>Mock {{.Provider}} sign-in</h1><p>Test identity provider. Signs in as whoever you type.</p>
<form method="post">{{range $k, $v := .Hidden}}<input type="hidden" name="{{$k}}" value="{{$v}}">{{end}}
<label>Subject <input type="text" name="sub" value="{{.Sub}}"></label>
<label>Name <input type="text" name="name" value="Mock User"></label>
<label>Email <input type="text" name="email" value=""></label>
<label><input type="checkbox" name="email_verified" value="true"> Email verified</label>
<button type="submit" name="action" value="approve">Sign in</button>
<button type="submit" name="action" value="deny">Cancel</button></form>`))

func (s *Server) authorizePage(w http.ResponseWriter, r *http.Request, provider, _ string) {
	q := r.URL.Query()
	hidden := map[string]string{}
	for _, k := range []string{"client_id", "redirect_uri", "state", "nonce", "code_challenge", "code_challenge_method", "response_type", "scope"} {
		hidden[k] = q.Get(k)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = page.Execute(w, map[string]any{"Provider": provider, "Hidden": hidden, "Sub": provider + "-" + randHex(6)})
}

func (s *Server) authorize(w http.ResponseWriter, r *http.Request, provider string) {
	_ = r.ParseForm()
	f := r.PostForm
	c, ok := s.Clients[provider]
	redirect := f.Get("redirect_uri")
	if !ok || f.Get("client_id") != c.ID || redirect == "" {
		http.Error(w, "unknown client", http.StatusBadRequest)
		return
	}
	if f.Get("response_type") != "code" || f.Get("code_challenge_method") != "S256" || f.Get("code_challenge") == "" {
		http.Error(w, "code flow with PKCE S256 required", http.StatusBadRequest)
		return
	}
	sep := "?"
	if strings.Contains(redirect, "?") {
		sep = "&"
	}
	if f.Get("action") == "deny" {
		http.Redirect(w, r, redirect+sep+"error=access_denied&state="+f.Get("state"), http.StatusFound)
		return
	}
	code := randHex(16)
	s.mu.Lock()
	s.codes[code] = grant{provider: provider, clientID: c.ID, redirectURI: redirect, nonce: f.Get("nonce"), challenge: f.Get("code_challenge"),
		user:    User{Sub: f.Get("sub"), Email: f.Get("email"), EmailVerified: f.Get("email_verified") == "true", Name: f.Get("name")},
		expires: time.Now().Add(time.Minute)}
	s.mu.Unlock()
	http.Redirect(w, r, redirect+sep+"code="+code+"&state="+f.Get("state"), http.StatusFound)
}

func (s *Server) token(w http.ResponseWriter, r *http.Request, provider string) {
	_ = r.ParseForm()
	f := r.PostForm
	id, secret, ok := r.BasicAuth()
	if !ok {
		id, secret = f.Get("client_id"), f.Get("client_secret")
	}
	c := s.Clients[provider]
	if id != c.ID || secret != c.Secret {
		oauthErr(w, "invalid_client")
		return
	}
	s.mu.Lock()
	g, found := s.codes[f.Get("code")]
	delete(s.codes, f.Get("code")) // single use
	s.mu.Unlock()
	if f.Get("grant_type") != "authorization_code" || !found || time.Now().After(g.expires) || g.provider != provider ||
		g.clientID != id || g.redirectURI != f.Get("redirect_uri") {
		oauthErr(w, "invalid_grant")
		return
	}
	sum := sha256.Sum256([]byte(f.Get("code_verifier")))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
		oauthErr(w, "invalid_grant")
		return
	}
	idToken, err := s.idToken(provider, c, g.user, g.nonce, false)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"access_token": randHex(16), "token_type": "Bearer", "expires_in": 3600, "id_token": idToken})
}

// MintLIFFToken returns an ES256 LINE ID token like liff.getIDToken().
func (s *Server) MintLIFFToken(u User) (string, error) {
	return s.idToken("line", s.Clients["line"], u, "", true)
}

func (s *Server) liffToken(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	tok, err := s.MintLIFFToken(User{Sub: r.PostForm.Get("sub"), Name: r.PostForm.Get("name"), Email: r.PostForm.Get("email")})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]string{"id_token": tok})
}

func (s *Server) idToken(provider string, c Client, u User, nonce string, liff bool) (string, error) {
	now := time.Now()
	claims := map[string]any{
		"iss": s.issuerFor(provider), "aud": c.ID, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		"sub": u.Sub, "name": u.Name,
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	if u.Email != "" {
		claims["email"] = u.Email
	}
	var key jose.SigningKey
	switch provider {
	case "google":
		claims["email_verified"] = u.EmailVerified
		key = jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: s.rsaKey, KeyID: "rsa1"}}
	case "microsoft":
		claims["sub"] = "pairwise-" + u.Sub // per-application, unlike oid
		claims["oid"] = u.Sub
		claims["tid"] = TenantID
		claims["preferred_username"] = u.Email
		key = jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: s.rsaKey, KeyID: "rsa1"}}
	case "line":
		claims["amr"] = []string{"linesso"}
		if liff {
			key = jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: s.ecKey, KeyID: "ec1"}}
		} else {
			key = jose.SigningKey{Algorithm: jose.HS256, Key: []byte(c.Secret)}
		}
	}
	signer, err := jose.NewSigner(key, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		return "", err
	}
	return jwt.Signed(signer).Claims(claims).Serialize()
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func oauthErr(w http.ResponseWriter, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
