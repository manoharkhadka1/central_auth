// Package password hashes, verifies and validates user passwords.
//
// Scheme (NIST SP 800-63B-4 §3.1.1.2, OWASP Password Storage):
//
//	normalized = NFKC(password)
//	keyed      = HMAC-SHA256(pepper, normalized)
//	stored     = Argon2id(keyed, random 16-byte salt)
//
// The pepper lives outside the database (a Docker secret), so a stolen dump
// cannot be attacked offline without it. Stored hashes are PHC strings that
// record every parameter plus the pepper id, so parameters and peppers can be
// upgraded transparently: a successful login with an outdated hash re-hashes.
//
// Legacy bcrypt hashes imported from auth_service verify too (unpeppered, as
// they were created) and always report needsRehash.
package password

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/text/unicode/norm"
)

// Params are Argon2id cost parameters.
type Params struct {
	MemoryKiB uint32
	Time      uint32
	Threads   uint8
}

// DefaultParams: 64 MiB, 2 passes — above OWASP's floor (19 MiB, t=2) and
// roughly 100–250 ms on current server cores.
var DefaultParams = Params{MemoryKiB: 64 * 1024, Time: 2, Threads: 1}

const (
	saltLen = 16
	keyLen  = 32
)

var ErrMalformedHash = errors.New("password: malformed hash")

type Hasher struct {
	params   Params
	pepper   []byte
	pepperID int
	// Each Argon2id evaluation allocates MemoryKiB. Bounding concurrency keeps a
	// burst of logins from exhausting memory: excess requests queue (honouring
	// their context deadline) instead of all allocating at once.
	sem   chan struct{}
	dummy string
}

// NewHasher builds a hasher. pepperID identifies the pepper inside stored
// hashes so it can be rotated later.
func NewHasher(params Params, pepper []byte, pepperID int) (*Hasher, error) {
	if len(pepper) < 32 {
		return nil, errors.New("password: pepper must be at least 32 bytes")
	}
	if params.MemoryKiB < 19*1024 || params.Time < 1 || params.Threads < 1 {
		return nil, errors.New("password: argon2id parameters below the OWASP minimum")
	}
	h := &Hasher{
		params:   params,
		pepper:   pepper,
		pepperID: pepperID,
		sem:      make(chan struct{}, max(1, runtime.GOMAXPROCS(0))),
	}
	dummy, err := h.Hash(context.Background(), "dummy password used only to equalise timing")
	if err != nil {
		return nil, err
	}
	h.dummy = dummy
	return h, nil
}

// Normalize applies NFKC so visually identical passwords typed on different
// keyboards / IMEs (full-width vs half-width digits, composed vs decomposed
// kana) verify identically.
func Normalize(pw string) string { return norm.NFKC.String(pw) }

func (h *Hasher) keyed(pw string) []byte {
	m := hmac.New(sha256.New, h.pepper)
	m.Write([]byte(Normalize(pw)))
	return m.Sum(nil)
}

func (h *Hasher) acquire(ctx context.Context) error {
	select {
	case h.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *Hasher) release() { <-h.sem }

// Hash returns a PHC-format Argon2id hash of pw.
func (h *Hasher) Hash(ctx context.Context, pw string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	if err := h.acquire(ctx); err != nil {
		return "", err
	}
	key := argon2.IDKey(h.keyed(pw), salt, h.params.Time, h.params.MemoryKiB, h.params.Threads, keyLen)
	h.release()
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d,k=%d$%s$%s",
		argon2.Version, h.params.MemoryKiB, h.params.Time, h.params.Threads, h.pepperID,
		b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// Verify checks pw against an encoded hash. needsRehash is true when the
// password is correct but the hash uses outdated parameters, an old pepper or
// a legacy algorithm.
func (h *Hasher) Verify(ctx context.Context, pw, encoded string) (ok, needsRehash bool, err error) {
	switch {
	case strings.HasPrefix(encoded, "$argon2id$"):
		return h.verifyArgon2(ctx, pw, encoded)
	case strings.HasPrefix(encoded, "$2a$"), strings.HasPrefix(encoded, "$2b$"), strings.HasPrefix(encoded, "$2y$"):
		if err := h.acquire(ctx); err != nil {
			return false, false, err
		}
		defer h.release()
		// Legacy hashes were made from the raw password, without NFKC or pepper.
		cmp := bcrypt.CompareHashAndPassword([]byte(encoded), []byte(pw))
		if errors.Is(cmp, bcrypt.ErrMismatchedHashAndPassword) {
			return false, false, nil
		}
		if cmp != nil {
			return false, false, fmt.Errorf("%w: %v", ErrMalformedHash, cmp)
		}
		return true, true, nil
	}
	return false, false, ErrMalformedHash
}

// DummyVerify burns the same time as a real verification. Call it when there
// is no account (or no password) so response time does not reveal which.
func (h *Hasher) DummyVerify(ctx context.Context, pw string) {
	_, _, _ = h.verifyArgon2(ctx, pw, h.dummy)
}

func (h *Hasher) verifyArgon2(ctx context.Context, pw, encoded string) (bool, bool, error) {
	p, pepperID, salt, want, err := parseArgon2(encoded)
	if err != nil {
		return false, false, err
	}
	if pepperID != h.pepperID {
		// Rotation support lands with the second pepper; until then an unknown
		// id cannot be verified.
		return false, false, fmt.Errorf("%w: unknown pepper id %d", ErrMalformedHash, pepperID)
	}
	if err := h.acquire(ctx); err != nil {
		return false, false, err
	}
	got := argon2.IDKey(h.keyed(pw), salt, p.Time, p.MemoryKiB, p.Threads, uint32(len(want)))
	h.release()
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return false, false, nil
	}
	return true, p != h.params, nil
}

func parseArgon2(encoded string) (Params, int, []byte, []byte, error) {
	// "", "argon2id", "v=19", "m=..,t=..,p=..,k=..", salt, hash
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return Params{}, 0, nil, nil, ErrMalformedHash
	}
	var p Params
	pepperID := -1
	for _, kv := range strings.Split(parts[3], ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return Params{}, 0, nil, nil, ErrMalformedHash
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return Params{}, 0, nil, nil, ErrMalformedHash
		}
		switch k {
		case "m":
			p.MemoryKiB = uint32(n)
		case "t":
			p.Time = uint32(n)
		case "p":
			if n > 255 {
				return Params{}, 0, nil, nil, ErrMalformedHash
			}
			p.Threads = uint8(n)
		case "k":
			pepperID = int(n)
		default:
			return Params{}, 0, nil, nil, ErrMalformedHash
		}
	}
	// Refuse absurd parameters from a tampered row instead of allocating them.
	if p.MemoryKiB == 0 || p.MemoryKiB > 1<<21 || p.Time == 0 || p.Time > 20 || p.Threads == 0 || pepperID < 0 {
		return Params{}, 0, nil, nil, ErrMalformedHash
	}
	b64 := base64.RawStdEncoding
	salt, err1 := b64.DecodeString(parts[4])
	key, err2 := b64.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(salt) < 8 || len(key) < 16 {
		return Params{}, 0, nil, nil, ErrMalformedHash
	}
	return p, pepperID, salt, key, nil
}
