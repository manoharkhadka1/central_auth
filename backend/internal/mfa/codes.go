// Package mfa implements second factors and passkeys: TOTP, WebAuthn,
// recovery codes, emailed codes, and device trust.
package mfa

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // HOTP/TOTP (RFC 4226/6238) is defined over HMAC-SHA1; this is not a collision use.
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"time"
)

// --- TOTP (RFC 6238): SHA-1, 6 digits, 30 s — what every authenticator app supports ---

const (
	totpDigits = 6
	totpPeriod = 30
	totpSkew   = 1 // accept one step either side (clock drift)
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns 160 random bits (RFC 4226's recommended length).
func NewTOTPSecret() []byte {
	b := make([]byte, 20)
	_, _ = rand.Read(b)
	return b
}

// TOTPSecretString is the base32 form users type or scan.
func TOTPSecretString(secret []byte) string { return b32.EncodeToString(secret) }

// TOTPURI builds the otpauth:// URI encoded in the enrolment QR code.
func TOTPURI(issuer, account string, secret []byte) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{
		"secret": {TOTPSecretString(secret)}, "issuer": {issuer},
		"algorithm": {"SHA1"}, "digits": {fmt.Sprint(totpDigits)}, "period": {fmt.Sprint(totpPeriod)},
	}
	return "otpauth://totp/" + label + "?" + q.Encode()
}

func hotp(secret []byte, counter uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", totpDigits, v%1_000_000)
}

// TOTPStep is the time step for t.
func TOTPStep(t time.Time) int64 { return t.Unix() / totpPeriod }

// TOTPCode returns the code for a step (used by tests and enrolment checks).
func TOTPCode(secret []byte, step int64) string { return hotp(secret, uint64(step)) }

// VerifyTOTP checks code against the steps around now, in constant time per
// candidate, and returns the matching step so the caller can refuse replays.
func VerifyTOTP(secret []byte, code string, now time.Time) (int64, bool) {
	code = NormalizeDigits(code)
	if len(code) != totpDigits {
		return 0, false
	}
	cur := TOTPStep(now)
	var matched int64
	ok := 0
	for s := cur - totpSkew; s <= cur+totpSkew; s++ {
		if subtle.ConstantTimeCompare([]byte(hotp(secret, uint64(s))), []byte(code)) == 1 {
			matched, ok = s, 1
		}
	}
	return matched, ok == 1
}

// NormalizeDigits keeps ASCII digits, converting full-width ones (IME input)
// and dropping spaces/dashes users type for readability.
func NormalizeDigits(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case r >= '０' && r <= '９':
			b.WriteRune('0' + (r - '０'))
		}
	}
	return b.String()
}

// --- emailed one-time codes ---

// NewEmailCode returns a uniformly random 6-digit code.
func NewEmailCode() string {
	n, _ := rand.Int(rand.Reader, big.NewInt(1_000_000))
	return fmt.Sprintf("%06d", n.Int64())
}

// --- recovery codes ---

// Crockford base32: no I, L, O, U — nothing to misread when written down.
const recoveryAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

const (
	RecoveryCodeCount = 10
	recoveryCodeLen   = 10 // 50 bits
)

// NewRecoveryCodes returns codes formatted XXXXX-XXXXX.
func NewRecoveryCodes() []string {
	out := make([]string, RecoveryCodeCount)
	for i := range out {
		var b strings.Builder
		for j := 0; j < recoveryCodeLen; j++ {
			if j == recoveryCodeLen/2 {
				b.WriteByte('-')
			}
			n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(recoveryAlphabet))))
			b.WriteByte(recoveryAlphabet[n.Int64()])
		}
		out[i] = b.String()
	}
	return out
}

// NormalizeRecoveryCode uppercases, strips separators and maps look-alikes
// (O→0, I/L→1) the way Crockford base32 intends.
func NormalizeRecoveryCode(s string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		switch {
		case r == 'O':
			b.WriteByte('0')
		case r == 'I' || r == 'L':
			b.WriteByte('1')
		case strings.ContainsRune(recoveryAlphabet, r):
			b.WriteRune(r)
		}
	}
	return b.String()
}

// keyed hashes with the pepper: low-entropy codes must not be crackable from
// a database dump alone.
func keyedHash(pepper []byte, parts ...string) []byte {
	m := hmac.New(sha256.New, pepper)
	m.Write([]byte(strings.Join(parts, "\x00")))
	return m.Sum(nil)
}

// RecoveryHash is the stored digest of a recovery code for a user.
func RecoveryHash(pepper []byte, userID, code string) []byte {
	return keyedHash(pepper, "recovery", userID, NormalizeRecoveryCode(code))
}

// EmailCodeHash is the stored digest of an emailed code, bound to its flow.
func EmailCodeHash(pepper []byte, flowID, code string) []byte {
	return keyedHash(pepper, "email-code", flowID, NormalizeDigits(code))
}
