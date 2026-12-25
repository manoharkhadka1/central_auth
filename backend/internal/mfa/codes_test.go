package mfa

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// RFC 6238 Appendix B test vectors (SHA-1 seed), truncated to 6 digits.
func TestTOTPRFCVectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	cases := map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037"}
	for ts, want := range cases {
		if got := TOTPCode(secret, ts/30); got != want {
			t.Errorf("t=%d: got %s want %s", ts, got, want)
		}
	}
}

func TestVerifyTOTPWindow(t *testing.T) {
	secret := NewTOTPSecret()
	now := time.Unix(1_800_000_000, 0)
	step := TOTPStep(now)
	for _, d := range []int64{-1, 0, 1} {
		got, ok := VerifyTOTP(secret, TOTPCode(secret, step+d), now)
		if !ok || got != step+d {
			t.Errorf("drift %d: ok=%v step=%d", d, ok, got)
		}
	}
	for _, d := range []int64{-2, 2} {
		if _, ok := VerifyTOTP(secret, TOTPCode(secret, step+d), now); ok {
			t.Errorf("drift %d must be rejected", d)
		}
	}
	// Full-width digits and spaces (IME / readability) are accepted.
	code := TOTPCode(secret, step)
	fw := strings.Map(func(r rune) rune { return '０' + (r - '0') }, code[:3]) + " " + code[3:]
	if _, ok := VerifyTOTP(secret, fw, now); !ok {
		t.Error("normalised input rejected")
	}
	if _, ok := VerifyTOTP(secret, "12345", now); ok {
		t.Error("short code accepted")
	}
}

func TestTOTPURI(t *testing.T) {
	uri := TOTPURI("Central Auth", "taro@example.jp", []byte("12345678901234567890"))
	if !strings.HasPrefix(uri, "otpauth://totp/Central%20Auth:taro@example.jp?") || !strings.Contains(uri, "secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ") {
		t.Fatal(uri)
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes := NewRecoveryCodes()
	seen := map[string]bool{}
	for _, c := range codes {
		if len(c) != 11 || c[5] != '-' || seen[c] {
			t.Fatalf("bad or duplicate code %q", c)
		}
		seen[c] = true
	}
	pepper := bytes.Repeat([]byte{1}, 32)
	c := codes[0]
	typed := strings.ToLower(strings.ReplaceAll(c, "-", " "))
	if !bytes.Equal(RecoveryHash(pepper, "u1", c), RecoveryHash(pepper, "u1", typed)) {
		t.Fatal("normalisation must make typed variants match")
	}
	if bytes.Equal(RecoveryHash(pepper, "u1", c), RecoveryHash(pepper, "u2", c)) {
		t.Fatal("hashes must be bound to the user")
	}
	if NormalizeRecoveryCode("o1l-i") != "0111" {
		t.Fatalf("look-alikes: %q", NormalizeRecoveryCode("o1l-i"))
	}
}

func TestEmailCode(t *testing.T) {
	for i := 0; i < 100; i++ {
		if c := NewEmailCode(); len(c) != 6 || NormalizeDigits(c) != c {
			t.Fatalf("bad code %q", c)
		}
	}
	p := bytes.Repeat([]byte{1}, 32)
	if bytes.Equal(EmailCodeHash(p, "f1", "123456"), EmailCodeHash(p, "f2", "123456")) {
		t.Fatal("email code hash must be bound to the flow")
	}
}
