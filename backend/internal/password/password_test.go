package password

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"centralauth/internal/apperr"
)

var testParams = Params{MemoryKiB: 19 * 1024, Time: 1, Threads: 1}

func newHasher(t *testing.T, params Params, pepperByte byte) *Hasher {
	t.Helper()
	h, err := NewHasher(params, bytes.Repeat([]byte{pepperByte}, 32), 1)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestHashVerify(t *testing.T) {
	h := newHasher(t, testParams, 1)
	ctx := context.Background()
	enc, err := h.Hash(ctx, "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, "$argon2id$v=19$m=19456,t=1,p=1,k=1$") {
		t.Fatalf("unexpected encoding %s", enc)
	}
	if ok, rehash, err := h.Verify(ctx, "correct horse battery staple", enc); !ok || rehash || err != nil {
		t.Fatalf("ok=%v rehash=%v err=%v", ok, rehash, err)
	}
	if ok, _, err := h.Verify(ctx, "correct horse battery stapl", enc); ok || err != nil {
		t.Fatalf("wrong password accepted: ok=%v err=%v", ok, err)
	}
	enc2, _ := h.Hash(ctx, "correct horse battery staple")
	if enc == enc2 {
		t.Fatal("salt must make hashes unique")
	}
}

func TestPepperMatters(t *testing.T) {
	ctx := context.Background()
	enc, _ := newHasher(t, testParams, 1).Hash(ctx, "same password here")
	if ok, _, _ := newHasher(t, testParams, 2).Verify(ctx, "same password here", enc); ok {
		t.Fatal("a hash must not verify under a different pepper")
	}
}

func TestNFKCNormalization(t *testing.T) {
	h := newHasher(t, testParams, 1)
	ctx := context.Background()
	// Full-width digits and letters (IME input) equal their ASCII forms.
	enc, _ := h.Hash(ctx, "パスワード１２３ＡＢＣ")
	if ok, _, _ := h.Verify(ctx, "パスワード123ABC", enc); !ok {
		t.Fatal("NFKC-equivalent input must verify")
	}
}

func TestRehashOnParamChange(t *testing.T) {
	ctx := context.Background()
	old := newHasher(t, testParams, 1)
	enc, _ := old.Hash(ctx, "upgrade me please")
	stronger := newHasher(t, Params{MemoryKiB: 20 * 1024, Time: 1, Threads: 1}, 1)
	ok, rehash, err := stronger.Verify(ctx, "upgrade me please", enc)
	if !ok || !rehash || err != nil {
		t.Fatalf("ok=%v rehash=%v err=%v", ok, rehash, err)
	}
}

func TestLegacyBcrypt(t *testing.T) {
	h := newHasher(t, testParams, 1)
	ctx := context.Background()
	legacy, _ := bcrypt.GenerateFromPassword([]byte("old-service-password"), bcrypt.MinCost)
	ok, rehash, err := h.Verify(ctx, "old-service-password", string(legacy))
	if !ok || !rehash || err != nil {
		t.Fatalf("legacy hash: ok=%v rehash=%v err=%v", ok, rehash, err)
	}
	if ok, _, _ := h.Verify(ctx, "wrong", string(legacy)); ok {
		t.Fatal("wrong legacy password accepted")
	}
}

func TestMalformedAndTamperedHashes(t *testing.T) {
	h := newHasher(t, testParams, 1)
	ctx := context.Background()
	for _, enc := range []string{
		"", "plaintext", "$argon2id$v=19$m=19456,t=1,p=1,k=1$AAAA",
		"$argon2id$v=19$m=99999999,t=1,p=1,k=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaA", // memory bomb
		"$argon2id$v=19$m=19456,t=1,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaA",        // no pepper id
		"$argon2id$v=19$m=19456,t=1,p=1,k=9$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaA",    // unknown pepper
	} {
		if ok, _, err := h.Verify(ctx, "x", enc); ok || !errors.Is(err, ErrMalformedHash) {
			t.Errorf("%q: ok=%v err=%v", enc, ok, err)
		}
	}
}

func TestHasherRejectsWeakConfig(t *testing.T) {
	if _, err := NewHasher(testParams, []byte("short"), 1); err == nil {
		t.Fatal("short pepper accepted")
	}
	if _, err := NewHasher(Params{MemoryKiB: 1024, Time: 1, Threads: 1}, bytes.Repeat([]byte{1}, 32), 1); err == nil {
		t.Fatal("weak params accepted")
	}
}

func TestConcurrencyHonoursContext(t *testing.T) {
	h := newHasher(t, testParams, 1)
	for i := 0; i < cap(h.sem); i++ {
		h.sem <- struct{}{} // saturate
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := h.Hash(ctx, "queued"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
}

type fakeBreach struct {
	breached bool
	err      error
}

func (f fakeBreach) Breached(context.Context, string) (bool, error) { return f.breached, f.err }

func code(err error) string {
	if e, ok := apperr.As(err); ok {
		return e.Code
	}
	return ""
}

func TestPolicy(t *testing.T) {
	ctx := context.Background()
	p := DefaultPolicy
	cases := []struct {
		pw, want string
		ids      []string
	}{
		{"short", apperr.CodePasswordTooShort, nil},
		{"１２３４５６７８９０１", apperr.CodePasswordTooShort, nil}, // 11 code points after NFKC
		{strings.Repeat("a", 129), apperr.CodePasswordTooLong, nil},
		{strings.Repeat("😀", 129), apperr.CodePasswordTooLong, nil}, // > MaxBytes
		{"taro.yamada-secret-2026", apperr.CodePasswordHasIdentifier, []string{"taro.yamada"}},
		{"my long passphrase 2026", "", []string{"bob"}}, // identifiers < 4 runes ignored
		{"ひらがなだけのながいパスワード", "", nil},
		{"correct horse battery staple", "", nil},
	}
	for _, tc := range cases {
		if got := code(p.Validate(ctx, tc.pw, tc.ids...)); got != tc.want {
			t.Errorf("%q: got %q want %q", tc.pw, got, tc.want)
		}
	}

	p.Breach = fakeBreach{breached: true}
	if got := code(p.Validate(ctx, "correct horse battery staple")); got != apperr.CodePasswordBreached {
		t.Errorf("breached: got %q", got)
	}
	p.Breach = fakeBreach{err: ErrBreachUnavailable}
	if err := p.Validate(ctx, "correct horse battery staple"); err != nil {
		t.Errorf("breach outage must fail open, got %v", err)
	}
}

func TestHIBP(t *testing.T) {
	sum := sha1.Sum([]byte("password123456")) //nolint:gosec
	digest := strings.ToUpper(hex.EncodeToString(sum[:]))
	var gotPath, gotPadding string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotPadding = r.URL.Path, r.Header.Get("Add-Padding")
		_, _ = w.Write([]byte("0000000000000000000000000000000000A:0\r\n" + digest[5:] + ":2500\r\n"))
	}))
	defer srv.Close()

	h := NewHIBP(srv.URL)
	breached, err := h.Breached(context.Background(), "password123456")
	if err != nil || !breached {
		t.Fatalf("breached=%v err=%v", breached, err)
	}
	if gotPath != "/range/"+digest[:5] || gotPadding != "true" {
		t.Fatalf("only the 5-char prefix may be sent, with padding: path=%s padding=%s", gotPath, gotPadding)
	}
	if b, _ := h.Breached(context.Background(), "a unique passphrase nobody uses 9f2"); b {
		t.Fatal("false positive")
	}
}

func TestHIBPPaddingRowIsNotAMatch(t *testing.T) {
	sum := sha1.Sum([]byte("x")) //nolint:gosec
	digest := strings.ToUpper(hex.EncodeToString(sum[:]))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(digest[5:] + ":0\n"))
	}))
	defer srv.Close()
	if b, _ := NewHIBP(srv.URL).Breached(context.Background(), "x"); b {
		t.Fatal("padding row counted as breach")
	}
}
