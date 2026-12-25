// Package token generates high-entropy opaque tokens (session IDs, auth codes,
// refresh tokens, one-time links) and the digests under which they are stored.
//
// The rule for this whole codebase: a bearer secret is shown to its holder once
// and only its SHA-256 digest is persisted. A database dump then yields no
// usable sessions or tokens. A plain (unsalted, fast) hash is correct here — the
// input is 256 random bits, so there is nothing to brute-force; slow hashes are
// for low-entropy human secrets like passwords.
package token

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"strings"
)

// DefaultBytes is 256 bits of entropy.
const DefaultBytes = 32

// New returns a random token: an optional prefix plus base64url(32 random bytes).
// Prefixes ("cas_" for sessions, "car_" for refresh tokens, ...) make leaked
// tokens identifiable by secret scanners and in support conversations; they add
// no entropy and are part of the hashed value.
func New(prefix string) string {
	return prefix + Random(DefaultBytes)
}

// Random returns base64url(n random bytes) without padding.
func Random(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand never fails on supported platforms (Go 1.24+ guarantees it
		// either succeeds or crashes the program), so this is unreachable.
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// Hash returns the storage digest of a token.
func Hash(tok string) []byte {
	h := sha256.Sum256([]byte(tok))
	return h[:]
}

// Equal compares a presented token with a stored digest in constant time.
func Equal(presented string, digest []byte) bool {
	return subtle.ConstantTimeCompare(Hash(presented), digest) == 1
}

// HasPrefix reports whether tok carries the given type prefix.
func HasPrefix(tok, prefix string) bool { return strings.HasPrefix(tok, prefix) }
