package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/zalando/go-keyring"

	"viakelso.com/kelso/sdk/go/dpop"
)

// The migration never deletes the legacy key from the keychain unless the profile's entry holds the same key: a
// profile that already has another key moves nothing (the legacy tokens stay beside their key) and says so.
func TestMigrateKeepsKeychainKeyOnConflict(t *testing.T) {
	keyring.MockInit()
	user := filepath.Join(t.TempDir(), "kelso")
	if err := os.MkdirAll(user, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(user, TokensFile), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r1, _ := dpop.Generate()
	other, _ := dpop.Generate()
	from := KeychainKeystore{Account: "dpop:" + user}
	to := KeychainKeystore{Account: "dpop:" + ProfileDir(user, "default")}
	if err := from.Save(r1); err != nil {
		t.Fatal(err)
	}
	if err := to.Save(other); err != nil {
		t.Fatal(err)
	}
	getenv := func(string) string { return "" }
	if _, err := Migrate(context.Background(), user, "default", getenv); err == nil {
		t.Fatal("a conflicting keychain key must stop the migration")
	}
	if !HasLegacyState(user) {
		t.Fatal("the legacy tokens moved away from their key")
	}
	if k, err := from.Load(); err != nil || k.Thumbprint() != r1.Thumbprint() {
		t.Fatalf("the legacy key was lost: %v", err)
	}

	// The same key in both places: the old entry goes.
	if err := to.Save(r1); err != nil {
		t.Fatal(err)
	}
	moved, err := Migrate(context.Background(), user, "default", getenv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := from.Load(); err == nil {
		t.Fatalf("the old entry stays after a move: %v", moved)
	}
	if k, err := to.Load(); err != nil || k.Thumbprint() != r1.Thumbprint() {
		t.Fatalf("the profile's key: %v", err)
	}
}

// A keychain that doesn't answer stops the move of legacy tokens that have no key file beside them.
func TestMigrateWaitsForTheKeychain(t *testing.T) {
	keyring.MockInitWithError(errors.New("locked"))
	t.Cleanup(keyring.MockInit)
	user := filepath.Join(t.TempDir(), "kelso")
	if err := os.MkdirAll(user, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(user, TokensFile), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Migrate(context.Background(), user, "default", func(string) string { return "" }); err == nil {
		t.Fatal("the tokens moved without their key")
	}
	if !HasLegacyState(user) {
		t.Fatal("the legacy tokens moved")
	}
	// With the key in a file, the keychain doesn't matter.
	if err := os.WriteFile(filepath.Join(user, KeyFile), []byte(`k`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Migrate(context.Background(), user, "default", func(string) string { return "" }); err != nil {
		t.Fatal(err)
	}
}
