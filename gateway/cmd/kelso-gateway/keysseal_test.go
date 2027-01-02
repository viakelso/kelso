package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/pkg/hpke"
	"viakelso.com/kelso/pkg/keywrap/awskms/awskmstest"
)

func sealedHere(t *testing.T, dir string) bool {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "keyring.json"))
	if err != nil {
		t.Fatal(err)
	}
	sealed := bytes.Contains(b, []byte(`"sealed"`))
	if sealed == bytes.Contains(b, []byte(`"secret"`)) {
		t.Fatalf("neither plain nor sealed:\n%s", b)
	}
	return sealed
}

func starts(dir string) error {
	g, err := assemble(context.Background(), serveFlags{dir: dir, listen: "127.0.0.1:0"}, slog.New(slog.DiscardHandler))
	if err == nil {
		g.close()
	}
	return err
}

func fails(t *testing.T, want string, args ...string) {
	t.Helper()
	if err := run(context.Background(), args, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("%v: %v; want an error with %q", args, err, want)
	}
}

// A gateway whose keyring a KMS key seals from the start: it serves, its root key rotates, and it stops starting when the
// key is gone. The recovery export then still brings it back on the same database, which is what an owner has left when a
// KMS key is lost.
func TestSealedKeyringAndItsRecoveryWithoutKMS(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	tmp := t.TempDir()
	dir := filepath.Join(tmp, "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	kms := awskmstest.Start(t)
	identity := initJSON(t, "--origin", "https://gw.test", "--kms-key", awskmstest.GatewayKey).GatewayIdentity
	if !sealedHere(t, dir) {
		t.Fatal("init --kms-key made a plain keyring")
	}
	for _, c := range kms.Calls() {
		if c.Key != awskmstest.GatewayKey || c.Context["kelso:role"] != "gateway" {
			t.Fatalf("asked KMS for %+v", c)
		}
	}
	cli(t, "init", "--origin", "https://gw.test") // again, as an update does
	fails(t, "keys seal", "init", "--origin", "https://gw.test", "--kms-key", awskmstest.BrokerKey)
	if out := cli(t, "keys", "rotate-root"); !strings.Contains(out, "new root key version 2") || !sealedHere(t, dir) {
		t.Fatalf("rotate-root on a sealed keyring:\n%s", out)
	}
	if err := starts(dir); err != nil {
		t.Fatal(err)
	}

	key, err := hpke.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeRecoveryPub(state{dir: dir}, key.PublicKey().Bytes(), false); err != nil {
		t.Fatal(err)
	}
	export := filepath.Join(tmp, "keyring.export")
	cli(t, "keys", "export", "--to-recovery-key", "--out", export)

	kms.Disable(awskmstest.GatewayKey, true)
	if err := starts(dir); err == nil || !strings.Contains(err.Error(), "DisabledException") {
		t.Fatalf("started while the KMS key is disabled: %v", err)
	}
	t.Setenv("KELSO_RECOVERY_KEY", encodeRecoveryKey(key))
	again := filepath.Join(tmp, "again")
	restore := func(to string, more ...string) {
		t.Helper()
		cli(t, append([]string{"keys", "restore", "--from", export, "--state-dir", to}, more...)...)
		for _, f := range []string{"gateway.json", "audit-pins"} { // the rest of the state directory, from its own backup
			if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
				if err := copyTree(filepath.Join(dir, f), filepath.Join(to, f)); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	restore(again)
	if sealedHere(t, again) {
		t.Fatal("restored a sealed keyring without being asked")
	}
	if err := starts(again); err != nil {
		t.Fatalf("the restored gateway without KMS: %v", err)
	}
	if got := initJSON(t, "--origin", "https://gw.test", "--state-dir", again).GatewayIdentity; got != identity {
		t.Fatalf("restored as %s, was %s", got, identity)
	}

	// Under another KMS key at once: no plain file on the way.
	other := filepath.Join(tmp, "other")
	restore(other, "--kms-key", awskmstest.BrokerKey)
	if !sealedHere(t, other) {
		t.Fatal("keys restore --kms-key made a plain keyring")
	}
	if err := starts(other); err != nil {
		t.Fatal(err)
	}
}

// An installed gateway moves into KMS and back; its database isn't touched, and a key that can't be used changes nothing.
func TestKeysSealAndUnseal(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	kms := awskmstest.Start(t)
	initJSON(t, "--origin", "https://gw.test")
	if sealedHere(t, dir) || len(kms.Calls()) != 0 {
		t.Fatal("KMS is used although nobody asked for it")
	}
	fails(t, "--kms-key", "keys", "seal")
	fails(t, "ARN", "keys", "seal", "--kms-key", "alias/kelso")
	fails(t, "AccessDeniedException", "keys", "seal", "--kms-key", awskmstest.EncryptOnlyKey)
	if sealedHere(t, dir) {
		t.Fatal("a refused seal changed the keyring")
	}
	says := func(out string, want ...string) {
		t.Helper()
		for _, w := range append(want, "Whoever controls it has the keys") {
			if !strings.Contains(out, w) {
				t.Fatalf("keys seal doesn't say %q:\n%s", w, out)
			}
		}
	}
	says(cli(t, "keys", "seal", "--kms-key", awskmstest.GatewayKey), "rotate-root", "THERE IS NONE", "first set a recovery key", "keys export")
	if !sealedHere(t, dir) {
		t.Fatal("keys seal left a plain file")
	}
	// What it says of the recovery copy follows the exports: one of the keys in use, and one from before they changed.
	key, err := hpke.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeRecoveryPub(state{dir: dir}, key.PublicKey().Bytes(), false); err != nil {
		t.Fatal(err)
	}
	cli(t, "keys", "export", "--to-recovery-key", "--out", filepath.Join(t.TempDir(), "keyring.export"))
	out := cli(t, "keys", "seal", "--kms-key", awskmstest.GatewayKey)
	says(out, "made on", recoveryFingerprint(key.PublicKey().Bytes()))
	if strings.Contains(out, "keys export") {
		t.Fatalf("asks for an export that was made:\n%s", out)
	}
	cli(t, "keys", "rotate-root")
	out = cli(t, "keys", "seal", "--kms-key", awskmstest.GatewayKey)
	says(out, "DOESN'T HAVE THE KEYS IN USE", "keys export")
	if strings.Contains(out, "first set a recovery key") {
		t.Fatalf("asks for a recovery key that is set:\n%s", out)
	}
	if err := starts(dir); err != nil {
		t.Fatal(err)
	}
	if out := cli(t, "keys", "seal", "--kms-key", awskmstest.BrokerKey); strings.Contains(out, "rotate-root") { // no plain copy is new
		t.Fatalf("keys seal again:\n%s", out)
	}
	kms.Disable(awskmstest.GatewayKey, true) // the first key isn't needed any more
	if err := starts(dir); err != nil {
		t.Fatal(err)
	}
	cli(t, "keys", "unseal")
	if out := cli(t, "keys", "unseal"); !strings.Contains(out, "already") || sealedHere(t, dir) {
		t.Fatalf("keys unseal:\n%s", out)
	}
	kms.Disable(awskmstest.BrokerKey, true)
	if err := starts(dir); err != nil {
		t.Fatal(err)
	}
}

func copyTree(from, to string) error {
	if st, err := os.Stat(from); err != nil || st.IsDir() {
		if err != nil {
			return err
		}
		return os.CopyFS(to, os.DirFS(from))
	}
	b, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	return os.WriteFile(to, b, 0o600) // #nosec G703 -- the test's own folder
}
