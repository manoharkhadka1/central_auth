package identity

import (
	"net/mail"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// NormalizeEmail returns the canonical form of an address (trimmed, NFC,
// lower-cased) and whether it is acceptable. Uniqueness is case-insensitive
// in the database too (citext); lower-casing here keeps stored values tidy.
func NormalizeEmail(raw string) (string, bool) {
	e := strings.ToLower(norm.NFC.String(strings.TrimSpace(raw)))
	if e == "" || len(e) > 254 || strings.ContainsAny(e, " \t\r\n<>()[],;:\"\\") {
		return "", false
	}
	addr, err := mail.ParseAddress(e)
	if err != nil || addr.Name != "" || addr.Address != e {
		return "", false
	}
	local, domain, ok := strings.Cut(e, "@")
	if !ok || local == "" || len(local) > 64 || strings.Contains(domain, "@") ||
		!strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return "", false
	}
	return e, true
}

// NormalizeName trims, NFC-normalises and bounds a display name, rejecting
// control and invisible formatting characters (used for spoofing).
func NormalizeName(raw string) (string, bool) {
	n := norm.NFC.String(strings.TrimSpace(raw))
	if utf8.RuneCountInString(n) > 100 {
		return "", false
	}
	for _, r := range n {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "", false
		}
	}
	return n, true
}

// NormalizeLocale maps anything unsupported to Japanese, the default.
func NormalizeLocale(raw string) string {
	if raw == "en" {
		return "en"
	}
	return "ja"
}
