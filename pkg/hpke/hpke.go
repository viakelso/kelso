package hpke

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"errors"
)

// MaxPlaintext bounds a sealed credential.
const MaxPlaintext = 64 << 10

// EncSize is the size of the encapsulated key (X25519 public key) at the start of a blob; Overhead is the full
// size a blob adds to its plaintext (enc plus the AES-256-GCM tag).
const (
	EncSize  = 32
	Overhead = EncSize + 16
)

// ErrOpen is returned when a blob does not open: wrong key, wrong info or tampered ciphertext. It carries no
// detail.
var ErrOpen = errors.New("hpke: open failed")

// ErrParams is returned for missing binding values, a wrong key type or an oversized plaintext.
var ErrParams = errors.New("hpke: invalid parameters")

// Opener holds the broker's X25519 sealing private key. It is crypto/ecdh's KeyExchanger, so the key can live in
// a keychain or TPM that only performs the X25519 exchange; *ecdh.PrivateKey implements it.
type Opener = ecdh.KeyExchanger

func suite() (hpke.KDF, hpke.AEAD, error) {
	kdf, err := hpke.NewKDF(KDF)
	if err != nil {
		return nil, nil, err
	}
	aead, err := hpke.NewAEAD(AEAD)
	if err != nil {
		return nil, nil, err
	}
	return kdf, aead, nil
}

func checkBinding(wsp, brk, con, slot string) bool {
	return wsp != "" && brk != "" && con != "" && slot != ""
}

// Seal encrypts plaintext to the broker's X25519 sealing public key (32 bytes) with the fixed suite (base mode, no
// AAD) and info = Info(ten, brk, con, slot, destination...). The result is enc ‖ ciphertext. Every binding value must be set.
func Seal(recipientPub []byte, wsp, brk, con, slot string, destination []string, plaintext []byte) ([]byte, error) {
	if !checkBinding(wsp, brk, con, slot) {
		return nil, ErrParams
	}
	return seal(recipientPub, Info(wsp, brk, con, slot, destination...), plaintext)
}

// SealEntry is Seal with info = EntryInfo(number, …).
func SealEntry(recipientPub, number []byte, wsp, brk, con, slot string, destination []string, plaintext []byte) ([]byte, error) {
	if !checkBinding(wsp, brk, con, slot) || len(number) != NumberSize {
		return nil, ErrParams
	}
	return seal(recipientPub, EntryInfo(number, wsp, brk, con, slot, destination...), plaintext)
}

func seal(recipientPub, info, plaintext []byte) ([]byte, error) {
	if len(plaintext) > MaxPlaintext {
		return nil, ErrParams
	}
	pub, err := ecdh.X25519().NewPublicKey(recipientPub)
	if err != nil {
		return nil, ErrParams
	}
	pk, err := hpke.NewDHKEMPublicKey(pub)
	if err != nil {
		return nil, ErrParams
	}
	kdf, aead, err := suite()
	if err != nil {
		return nil, err
	}
	return hpke.Seal(pk, kdf, aead, info, plaintext)
}

// Open reverses Seal with the broker's sealing private key. The broker passes its own workspace and broker id, the
// connection and slot of the ChangeProposal and its own record's destination, so a blob sealed for any other binding fails (seal_mismatch). Any
// failure is ErrOpen or ErrParams.
func Open(opener Opener, wsp, brk, con, slot string, destination []string, blob []byte) ([]byte, error) {
	if !checkBinding(wsp, brk, con, slot) {
		return nil, ErrParams
	}
	return open(opener, Info(wsp, brk, con, slot, destination...), blob)
}

// OpenEntry reverses SealEntry.
func OpenEntry(opener Opener, number []byte, wsp, brk, con, slot string, destination []string, blob []byte) ([]byte, error) {
	if !checkBinding(wsp, brk, con, slot) || len(number) != NumberSize {
		return nil, ErrParams
	}
	return open(opener, EntryInfo(number, wsp, brk, con, slot, destination...), blob)
}

func open(opener Opener, info, blob []byte) ([]byte, error) {
	if opener == nil || opener.Curve() != ecdh.X25519() {
		return nil, ErrParams
	}
	if len(blob) < Overhead || len(blob) > MaxPlaintext+Overhead {
		return nil, ErrOpen
	}
	sk, err := hpke.NewDHKEMPrivateKey(opener)
	if err != nil {
		return nil, ErrParams
	}
	kdf, aead, err := suite()
	if err != nil {
		return nil, err
	}
	pt, err := hpke.Open(sk, kdf, aead, info, blob)
	if err != nil {
		return nil, ErrOpen
	}
	return pt, nil
}

// GenerateKey creates a new X25519 sealing key (for brokers without a hardware backend, and for tests).
func GenerateKey() (*ecdh.PrivateKey, error) {
	return ecdh.X25519().GenerateKey(rand.Reader)
}
