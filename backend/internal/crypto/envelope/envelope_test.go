package envelope

import (
	"bytes"
	"errors"
	"testing"
)

func key(b byte) []byte { return bytes.Repeat([]byte{b}, keySize) }

func TestRoundTrip(t *testing.T) {
	k, err := NewKeyring(key(1))
	if err != nil {
		t.Fatal(err)
	}
	ct, err := k.Seal([]byte("JBSWY3DPEHPK3PXP"), []byte("totp:user-1"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := k.Open(ct, []byte("totp:user-1"))
	if err != nil || string(pt) != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("pt=%q err=%v", pt, err)
	}
}

func TestNonceIsRandom(t *testing.T) {
	k, _ := NewKeyring(key(1))
	a, _ := k.Seal([]byte("x"), nil)
	b, _ := k.Seal([]byte("x"), nil)
	if bytes.Equal(a, b) {
		t.Fatal("two seals of the same plaintext must differ")
	}
}

func TestAssociatedDataBinding(t *testing.T) {
	k, _ := NewKeyring(key(1))
	ct, _ := k.Seal([]byte("secret"), []byte("totp:user-1"))
	if _, err := k.Open(ct, []byte("totp:user-2")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("moving a ciphertext to another row must fail, err=%v", err)
	}
}

func TestTamperDetected(t *testing.T) {
	k, _ := NewKeyring(key(1))
	ct, _ := k.Seal([]byte("secret"), nil)
	for i := range ct {
		mut := bytes.Clone(ct)
		mut[i] ^= 0x01
		if _, err := k.Open(mut, nil); err == nil {
			t.Fatalf("flipping byte %d went undetected", i)
		}
	}
	if _, err := k.Open(ct[:5], nil); !errors.Is(err, ErrDecrypt) {
		t.Fatal("short input must fail")
	}
}

func TestRotation(t *testing.T) {
	k, _ := NewKeyring(key(1))
	old, _ := k.Seal([]byte("v"), nil)

	if err := k.Add(2, key(2)); err != nil {
		t.Fatal(err)
	}
	if err := k.SetActive(2); err != nil {
		t.Fatal(err)
	}
	if !k.NeedsRotation(old) {
		t.Fatal("old ciphertext should need rotation")
	}
	if pt, err := k.Open(old, nil); err != nil || string(pt) != "v" {
		t.Fatal("retired key must still open old data")
	}
	fresh, _ := k.Seal([]byte("v"), nil)
	if k.NeedsRotation(fresh) || fresh[1] != 2 {
		t.Fatal("new data must use the active key")
	}

	other, _ := NewKeyring(key(9))
	if _, err := other.Open(fresh, nil); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("err=%v", err)
	}
}

func TestBadKeys(t *testing.T) {
	if _, err := NewKeyring(make([]byte, 16)); err == nil {
		t.Fatal("short key accepted")
	}
	k, _ := NewKeyring(key(1))
	if err := k.Add(1, key(3)); err == nil {
		t.Fatal("duplicate id accepted")
	}
	if err := k.SetActive(7); !errors.Is(err, ErrUnknownKey) {
		t.Fatal("unknown active id accepted")
	}
}
