package config

import (
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"

	"github.com/zalando/go-keyring"

	"viakelso.com/kelso/sdk/go/dpop"
)

// Keystore holds the CLI's DPoP key.
type Keystore interface {
	// Load returns the key, or fs.ErrNotExist.
	Load() (*dpop.Key, error)
	Save(*dpop.Key) error
	Delete() error
	// Name says where the key lives, for `kelso config show`.
	Name() string
}

// FileKeystore keeps the key PEM-encoded in dpop-key.pem (0600).
type FileKeystore struct{ S Store }

// Load reads the key file.
func (k FileKeystore) Load() (*dpop.Key, error) {
	b, err := k.S.read(KeyFile)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PRIVATE KEY" {
		return nil, errors.New("config: dpop-key.pem is not a PKCS#8 private key")
	}
	return dpop.ParsePKCS8(blk.Bytes)
}

// Save writes the key file.
func (k FileKeystore) Save(key *dpop.Key) error {
	der, err := key.MarshalPKCS8()
	if err != nil {
		return err
	}
	return k.S.write(KeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// Delete removes the key file.
func (k FileKeystore) Delete() error { return k.S.Remove(KeyFile) }

// Name describes the store.
func (k FileKeystore) Name() string { return "file " + k.S.path(KeyFile) }

// keyringService is the OS keychain service name.
const keyringService = "kelso"

// KeychainKeystore keeps the key in the OS keychain (macOS Keychain, the Secret Service on Linux, the Windows
// credential manager), under the service "kelso" and an account derived from the config directory.
//
// The keychain keeps the key out of the config directory (backups, synced folders, a misplaced chmod), but it is not
// a non-exportable key: on macOS the item is created by /usr/bin/security, so other processes of the same user can
// read it without a prompt, and the Secret Service is similar. Against malware running as the user it protects about
// as much as a 0600 file. A key that can't leave a TPM or Secure Enclave (22 The CLI) would come through
// dpop.FromSigner; it is a follow-up.
type KeychainKeystore struct{ Account string }

// Load reads the key from the keychain.
func (k KeychainKeystore) Load() (*dpop.Key, error) {
	s, err := keyring.Get(keyringService, k.Account)
	if errors.Is(err, keyring.ErrNotFound) {
		return nil, fs.ErrNotExist
	}
	if err != nil {
		return nil, fmt.Errorf("config: keychain: %w", err)
	}
	der, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, errors.New("config: keychain entry is malformed")
	}
	return dpop.ParsePKCS8(der)
}

// Save stores the key in the keychain.
func (k KeychainKeystore) Save(key *dpop.Key) error {
	der, err := key.MarshalPKCS8()
	if err != nil {
		return err
	}
	if err := keyring.Set(keyringService, k.Account, base64.StdEncoding.EncodeToString(der)); err != nil {
		return fmt.Errorf("config: keychain: %w", err)
	}
	return nil
}

// Delete removes the key from the keychain.
func (k KeychainKeystore) Delete() error {
	if err := keyring.Delete(keyringService, k.Account); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return fmt.Errorf("config: keychain: %w", err)
	}
	return nil
}

// Name describes the store.
func (k KeychainKeystore) Name() string {
	return "OS keychain (service kelso, account " + k.Account + ")"
}

// ChooseKeystore picks the keystore: KELSO_KEYSTORE=file or keychain forces one; otherwise the keychain when it
// answers, else the file.
func ChooseKeystore(s Store, getenv func(string) string) Keystore {
	file := FileKeystore{S: s}
	kc := KeychainKeystore{Account: "dpop:" + s.Dir}
	switch getenv("KELSO_KEYSTORE") {
	case "file":
		return file
	case "keychain":
		return kc
	}
	// A key already in the file stays there; otherwise probe the keychain once.
	if _, err := file.Load(); err == nil {
		return file
	}
	if _, err := keyring.Get(keyringService, kc.Account); err == nil || errors.Is(err, keyring.ErrNotFound) {
		return kc
	}
	return file
}

// LoadOrCreateKey returns the stored key or generates and stores a new one.
func LoadOrCreateKey(ks Keystore) (*dpop.Key, bool, error) {
	k, err := ks.Load()
	if err == nil {
		return k, false, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, false, err
	}
	k, err = dpop.Generate()
	if err != nil {
		return nil, false, err
	}
	if err := ks.Save(k); err != nil {
		return nil, false, err
	}
	return k, true, nil
}
