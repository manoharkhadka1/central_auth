// Package oidcop is the OpenID Connect provider: it adapts the certified
// zitadel/oidc "op" protocol implementation to Central Auth's storage,
// sessions and login flow.
package oidcop

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/op"

	"centralauth/internal/crypto/envelope"
	"centralauth/internal/crypto/token"
	"centralauth/internal/store"
	"centralauth/internal/store/dbgen"
)

// signingKey implements op.SigningKey.
type signingKey struct {
	kid  string
	alg  jose.SignatureAlgorithm
	priv crypto.Signer
}

func (k *signingKey) SignatureAlgorithm() jose.SignatureAlgorithm { return k.alg }
func (k *signingKey) Key() any                                    { return k.priv }
func (k *signingKey) ID() string                                  { return k.kid }

// publicKey implements op.Key (a JWKS entry).
type publicKey struct {
	kid string
	alg jose.SignatureAlgorithm
	pub any
}

func (k *publicKey) ID() string                         { return k.kid }
func (k *publicKey) Algorithm() jose.SignatureAlgorithm { return k.alg }
func (k *publicKey) Use() string                        { return "sig" }
func (k *publicKey) Key() any                           { return k.pub }

type keyset struct {
	active *signingKey
	public []op.Key
	algs   []jose.SignatureAlgorithm
	// activatedAt of the active key, for rotation decisions.
	activatedAt time.Time
}

// KeyConfig controls the signing-key lifecycle.
type KeyConfig struct {
	Algorithm   string        // RS256 (default; OIDC requires RP support for it) or ES256
	RotateEvery time.Duration // how long a key signs before the next one takes over
	Retain      time.Duration // how long a retired key stays published for verification
}

// KeyManager owns signing keys. Private keys are stored envelope-encrypted;
// the in-memory keyset is refreshed from the database every refreshEvery, so
// a rotation performed by the worker reaches every server replica.
type KeyManager struct {
	st     *store.Store
	kek    *envelope.Keyring
	cfg    KeyConfig
	logger *slog.Logger

	mu       sync.Mutex
	cached   *keyset
	loadedAt time.Time
}

const refreshEvery = time.Minute

func NewKeyManager(st *store.Store, kek *envelope.Keyring, cfg KeyConfig, logger *slog.Logger) *KeyManager {
	if cfg.Algorithm == "" {
		cfg.Algorithm = "RS256"
	}
	return &KeyManager{st: st, kek: kek, cfg: cfg, logger: logger}
}

func aadKey(kid string) []byte { return []byte("signing_key:" + kid) }

// generate creates a key pair and returns the insert parameters.
func (m *KeyManager) generate(state string) (dbgen.InsertSigningKeyParams, error) {
	var priv crypto.Signer
	var err error
	switch m.cfg.Algorithm {
	case "ES256":
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "RS256":
		priv, err = rsa.GenerateKey(rand.Reader, 2048)
	default:
		return dbgen.InsertSigningKeyParams{}, fmt.Errorf("unsupported signing algorithm %q", m.cfg.Algorithm)
	}
	if err != nil {
		return dbgen.InsertSigningKeyParams{}, err
	}
	kid := token.Random(16)
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return dbgen.InsertSigningKeyParams{}, err
	}
	sealed, err := m.kek.Seal(der, aadKey(kid))
	if err != nil {
		return dbgen.InsertSigningKeyParams{}, err
	}
	jwk, err := (&jose.JSONWebKey{Key: priv.Public(), KeyID: kid, Algorithm: m.cfg.Algorithm, Use: "sig"}).MarshalJSON()
	if err != nil {
		return dbgen.InsertSigningKeyParams{}, err
	}
	return dbgen.InsertSigningKeyParams{Kid: kid, Alg: m.cfg.Algorithm, PrivateKey: sealed, PublicJwk: jwk, State: state}, nil
}

// Ensure guarantees an active and a next key exist. Safe to call from every
// replica at boot: it serialises on a transaction-scoped advisory lock.
func (m *KeyManager) Ensure(ctx context.Context) error {
	err := m.st.InTx(ctx, func(q *dbgen.Queries) error {
		if err := q.LockSigningKeys(ctx); err != nil {
			return err
		}
		rows, err := q.ListSigningKeys(ctx)
		if err != nil {
			return err
		}
		have := map[string]bool{}
		for _, r := range rows {
			have[r.State] = true
		}
		for _, state := range []string{"active", "next"} {
			if have[state] {
				continue
			}
			p, err := m.generate(state)
			if err != nil {
				return err
			}
			if err := q.InsertSigningKey(ctx, p); err != nil {
				return err
			}
			m.logger.Info("signing key created", "kid", p.Kid, "alg", p.Alg, "state", state)
		}
		return nil
	})
	m.invalidate()
	return err
}

// Rotate retires the active key, promotes the next one (already published,
// so relying parties have it cached) and creates a new next key.
func (m *KeyManager) Rotate(ctx context.Context) error {
	err := m.st.InTx(ctx, func(q *dbgen.Queries) error {
		if err := q.LockSigningKeys(ctx); err != nil {
			return err
		}
		if err := q.RetireActiveKey(ctx); err != nil {
			return err
		}
		n, err := q.PromoteNextKey(ctx)
		if err != nil {
			return err
		}
		if n == 0 {
			p, err := m.generate("active")
			if err != nil {
				return err
			}
			if err := q.InsertSigningKey(ctx, p); err != nil {
				return err
			}
		}
		p, err := m.generate("next")
		if err != nil {
			return err
		}
		return q.InsertSigningKey(ctx, p)
	})
	m.invalidate()
	if err == nil {
		m.logger.Info("signing keys rotated")
	}
	return err
}

// Maintain is the worker job: rotate when the active key is due and drop
// retired keys past their retention.
func (m *KeyManager) Maintain(ctx context.Context) error {
	if err := m.Ensure(ctx); err != nil {
		return err
	}
	ks, err := m.load(ctx, true)
	if err != nil {
		return err
	}
	if m.cfg.RotateEvery > 0 && time.Since(ks.activatedAt) >= m.cfg.RotateEvery {
		if err := m.Rotate(ctx); err != nil {
			return err
		}
	}
	cutoff := time.Now().Add(-m.cfg.Retain)
	if n, err := m.st.Q.DeleteRetiredKeys(ctx, &cutoff); err != nil {
		return err
	} else if n > 0 {
		m.logger.Info("retired signing keys deleted", "count", n)
	}
	return nil
}

func (m *KeyManager) invalidate() {
	m.mu.Lock()
	m.cached = nil
	m.mu.Unlock()
}

func (m *KeyManager) load(ctx context.Context, force bool) (*keyset, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !force && m.cached != nil && time.Since(m.loadedAt) < refreshEvery {
		return m.cached, nil
	}
	rows, err := m.st.Q.ListSigningKeys(ctx)
	if err != nil {
		if m.cached != nil {
			m.logger.Error("signing keys: reload failed; using cached set", "error", err)
			return m.cached, nil
		}
		return nil, err
	}
	ks := &keyset{}
	seenAlg := map[jose.SignatureAlgorithm]bool{}
	for _, r := range rows {
		var jwk jose.JSONWebKey
		if err := json.Unmarshal(r.PublicJwk, &jwk); err != nil {
			return nil, fmt.Errorf("signing key %s: %w", r.Kid, err)
		}
		alg := jose.SignatureAlgorithm(r.Alg)
		ks.public = append(ks.public, &publicKey{kid: r.Kid, alg: alg, pub: jwk.Key})
		if !seenAlg[alg] {
			seenAlg[alg] = true
			ks.algs = append(ks.algs, alg)
		}
		if r.State == "active" {
			der, err := m.kek.Open(r.PrivateKey, aadKey(r.Kid))
			if err != nil {
				return nil, fmt.Errorf("signing key %s cannot be decrypted (wrong KEK?): %w", r.Kid, err)
			}
			parsed, err := x509.ParsePKCS8PrivateKey(der)
			if err != nil {
				return nil, err
			}
			signer, ok := parsed.(crypto.Signer)
			if !ok {
				return nil, fmt.Errorf("signing key %s is not a signer", r.Kid)
			}
			ks.active = &signingKey{kid: r.Kid, alg: alg, priv: signer}
			if r.ActivatedAt != nil {
				ks.activatedAt = *r.ActivatedAt
			}
		}
	}
	if ks.active == nil {
		return nil, errors.New("no active signing key (run the server once, or `authctl keys rotate`)")
	}
	m.cached, m.loadedAt = ks, time.Now()
	return ks, nil
}

// SigningKey returns the key that signs new tokens.
func (m *KeyManager) SigningKey(ctx context.Context) (op.SigningKey, error) {
	ks, err := m.load(ctx, false)
	if err != nil {
		return nil, err
	}
	return ks.active, nil
}

// Active returns the active key with its concrete type (for logout tokens).
func (m *KeyManager) Active(ctx context.Context) (*signingKey, error) {
	ks, err := m.load(ctx, false)
	if err != nil {
		return nil, err
	}
	return ks.active, nil
}

// KeySet returns every published public key (next, active, retired).
func (m *KeyManager) KeySet(ctx context.Context) ([]op.Key, error) {
	ks, err := m.load(ctx, false)
	if err != nil {
		return nil, err
	}
	return ks.public, nil
}

// Algorithms returns the algorithms of published keys.
func (m *KeyManager) Algorithms(ctx context.Context) ([]jose.SignatureAlgorithm, error) {
	ks, err := m.load(ctx, false)
	if err != nil {
		return nil, err
	}
	return ks.algs, nil
}
