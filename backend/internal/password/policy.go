package password

import (
	"context"
	"crypto/sha1" //nolint:gosec // HIBP's k-anonymity API is defined over SHA-1 prefixes; not used for security.
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"centralauth/internal/apperr"
)

// Policy follows NIST SP 800-63B-4: length and a blocklist, no composition
// rules, no forced rotation, any Unicode (spaces included) allowed.
type Policy struct {
	MinLength int
	MaxLength int
	Breach    BreachChecker // nil disables the breach check
	Logger    *slog.Logger
}

// MaxBytes bounds the input before any work happens: 128 code points of
// 4-byte UTF-8, so a megabyte "password" cannot burn hashing time.
const MaxBytes = 512

var DefaultPolicy = Policy{MinLength: 12, MaxLength: 128}

// Validate returns an *apperr.Error with a password_* code, or nil.
// identifiers are context-specific words (email local part, name) the
// password must not contain.
func (p Policy) Validate(ctx context.Context, pw string, identifiers ...string) error {
	if len(pw) > MaxBytes {
		return apperr.BadRequest(apperr.CodePasswordTooLong, apperr.FieldError{Field: "password", Code: apperr.CodePasswordTooLong})
	}
	n := Normalize(pw)
	length := utf8.RuneCountInString(n)
	if length < p.MinLength {
		return apperr.BadRequest(apperr.CodePasswordTooShort, apperr.FieldError{Field: "password", Code: apperr.CodePasswordTooShort})
	}
	if length > p.MaxLength {
		return apperr.BadRequest(apperr.CodePasswordTooLong, apperr.FieldError{Field: "password", Code: apperr.CodePasswordTooLong})
	}
	lower := strings.ToLower(n)
	for _, id := range identifiers {
		id = strings.ToLower(strings.TrimSpace(Normalize(id)))
		if utf8.RuneCountInString(id) >= 4 && strings.Contains(lower, id) {
			return apperr.BadRequest(apperr.CodePasswordHasIdentifier, apperr.FieldError{Field: "password", Code: apperr.CodePasswordHasIdentifier})
		}
	}
	if p.Breach != nil {
		breached, err := p.Breach.Breached(ctx, n)
		switch {
		case err != nil:
			// Fail open: an outage of the breach API must not block sign-ups and
			// resets. Length rules above still apply.
			if p.Logger != nil {
				p.Logger.Warn("password breach check unavailable; skipping", "error", err)
			}
		case breached:
			return apperr.BadRequest(apperr.CodePasswordBreached, apperr.FieldError{Field: "password", Code: apperr.CodePasswordBreached})
		}
	}
	return nil
}

// BreachChecker reports whether a password appears in known breach corpora.
type BreachChecker interface {
	Breached(ctx context.Context, password string) (bool, error)
}

// HIBP queries the Pwned Passwords range API with k-anonymity: only the first
// five hex characters of the SHA-1 leave this process, and padding makes
// every response the same size, so neither the password nor whether it
// matched is observable on the wire.
type HIBP struct {
	BaseURL string // https://api.pwnedpasswords.com
	Client  *http.Client
}

func NewHIBP(baseURL string) *HIBP {
	return &HIBP{BaseURL: strings.TrimRight(baseURL, "/"), Client: &http.Client{Timeout: 3 * time.Second}}
}

func (h *HIBP) Breached(ctx context.Context, pw string) (bool, error) {
	sum := sha1.Sum([]byte(pw)) //nolint:gosec
	digest := strings.ToUpper(hex.EncodeToString(sum[:]))
	prefix, suffix := digest[:5], digest[5:]

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.BaseURL+"/range/"+prefix, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Add-Padding", "true")
	req.Header.Set("User-Agent", "centralauth-password-check")
	resp, err := h.Client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("pwned passwords: status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(string(body), "\n") {
		s, count, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok || !strings.EqualFold(s, suffix) {
			continue
		}
		// Padding rows carry a count of 0 and are not real matches.
		return count != "0", nil
	}
	return false, nil
}

// ErrBreachUnavailable can be returned by test doubles.
var ErrBreachUnavailable = errors.New("breach check unavailable")
