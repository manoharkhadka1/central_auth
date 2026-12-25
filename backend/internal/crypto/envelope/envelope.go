// Package envelope encrypts small secrets at rest (TOTP seeds, signing private
// keys, stored provider tokens) with AES-256-GCM under a key-encryption key.
//
// Ciphertext layout (all binary, base64url when stored as text):
//
//	version(1) | keyID(1) | nonce(12) | sealed(ciphertext+tag)
//
// keyID lets the KEK be rotated: a Keyring can hold the current key plus the
// retired ones still needed to decrypt old rows. A re-encryption job then moves
// rows forward and the old key is dropped.
//
// Every call binds "associated data" — the table and row the secret belongs
// to, e.g. "totp:<user-id>". A ciphertext copied into another row (or another
// user's row) then fails to decrypt instead of silently working.
package envelope

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
)

const (
	formatV1  byte = 1
	keySize        = 32
	nonceSize      = 12
	headerLen      = 2 + nonceSize
)

var (
	ErrDecrypt    = errors.New("envelope: decryption failed")
	ErrUnknownKey = errors.New("envelope: unknown key id")
)

// Keyring holds the active key used for sealing and any retired keys still
// accepted for opening.
type Keyring struct {
	active byte
	aeads  map[byte]cipher.AEAD
}

// NewKeyring creates a keyring whose only (and active) key is kek with id 1.
func NewKeyring(kek []byte) (*Keyring, error) {
	k := &Keyring{aeads: map[byte]cipher.AEAD{}}
	if err := k.Add(1, kek); err != nil {
		return nil, err
	}
	k.active = 1
	return k, nil
}

// Add registers a key under id. It does not change which key is active.
func (k *Keyring) Add(id byte, kek []byte) error {
	if len(kek) != keySize {
		return fmt.Errorf("envelope: key %d is %d bytes, want %d", id, len(kek), keySize)
	}
	if _, dup := k.aeads[id]; dup {
		return fmt.Errorf("envelope: key id %d already registered", id)
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	k.aeads[id] = aead
	return nil
}

// SetActive selects the key used by Seal.
func (k *Keyring) SetActive(id byte) error {
	if _, ok := k.aeads[id]; !ok {
		return ErrUnknownKey
	}
	k.active = id
	return nil
}

// Seal encrypts plaintext bound to associatedData.
func (k *Keyring) Seal(plaintext, associatedData []byte) ([]byte, error) {
	aead := k.aeads[k.active]
	out := make([]byte, headerLen, headerLen+len(plaintext)+aead.Overhead())
	out[0] = formatV1
	out[1] = k.active
	if _, err := rand.Read(out[2:headerLen]); err != nil {
		return nil, err
	}
	return aead.Seal(out, out[2:headerLen], plaintext, aad(out[:2], associatedData)), nil
}

// Open decrypts a value produced by Seal with the same associatedData.
func (k *Keyring) Open(ciphertext, associatedData []byte) ([]byte, error) {
	if len(ciphertext) < headerLen || ciphertext[0] != formatV1 {
		return nil, ErrDecrypt
	}
	aead, ok := k.aeads[ciphertext[1]]
	if !ok {
		return nil, ErrUnknownKey
	}
	pt, err := aead.Open(nil, ciphertext[2:headerLen], ciphertext[headerLen:], aad(ciphertext[:2], associatedData))
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// NeedsRotation reports whether ciphertext was sealed under a non-active key.
func (k *Keyring) NeedsRotation(ciphertext []byte) bool {
	return len(ciphertext) < 2 || ciphertext[1] != k.active
}

// aad authenticates the header too, so the version and key id cannot be altered.
func aad(header, associatedData []byte) []byte {
	b := make([]byte, 0, len(header)+len(associatedData))
	return append(append(b, header...), associatedData...)
}
