package token

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestNew(t *testing.T) {
	a, b := New("cas_"), New("cas_")
	if a == b {
		t.Fatal("tokens must be unique")
	}
	if !HasPrefix(a, "cas_") {
		t.Fatal("prefix missing")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(a, "cas_"))
	if err != nil || len(raw) != DefaultBytes {
		t.Fatalf("len=%d err=%v", len(raw), err)
	}
}

func TestHashEqual(t *testing.T) {
	tok := New("x_")
	d := Hash(tok)
	if len(d) != 32 {
		t.Fatal("sha-256 digest expected")
	}
	if !Equal(tok, d) || Equal(tok+"y", d) {
		t.Fatal("Equal mismatch")
	}
}
