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
	"time"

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
	fails(t, "AccessDeniedException", "keys", "seal", "--without-recovery-copy", "--kms-key", awskmstest.EncryptOnlyKey)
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
	var refused bytes.Buffer
	if err := run(context.Background(), []string{"keys", "seal", "--kms-key", awskmstest.GatewayKey}, &refused, io.Discard); err == nil ||
		!strings.Contains(err.Error(), "--without-recovery-copy") || sealedHere(t, dir) {
		t.Fatalf("sealed without a recovery copy: %v", err)
	}
	for _, w := range []string{"THERE IS NONE", "first set a recovery key", "keys export"} {
		if !strings.Contains(refused.String(), w) {
			t.Fatalf("the refusal doesn't say %q:\n%s", w, refused.String())
		}
	}
	says(cli(t, "keys", "seal", "--without-recovery-copy", "--kms-key", awskmstest.GatewayKey), "rotate-root", "Then make a new keyring export", "THERE IS NONE")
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
	fails(t, "--without-recovery-copy", "keys", "seal", "--kms-key", awskmstest.GatewayKey)
	out = cli(t, "keys", "seal", "--without-recovery-copy", "--kms-key", awskmstest.GatewayKey)
	says(out, "DOESN'T HAVE THE KEYS IN USE", "keys export")
	if strings.Contains(out, "first set a recovery key") {
		t.Fatalf("asks for a recovery key that is set:\n%s", out)
	}
	if err := starts(dir); err != nil {
		t.Fatal(err)
	}
	cli(t, "keys", "export", "--to-recovery-key", "--out", filepath.Join(t.TempDir(), "keyring.export"))
	out = cli(t, "keys", "seal", "--kms-key", awskmstest.BrokerKey)
	says(out, "still need "+awskmstest.GatewayKey) // or the key is deleted and no backup opens
	if strings.Contains(out, "rotate-root") {      // no plain copy is new
		t.Fatalf("keys seal again:\n%s", out)
	}
	// Two writers at once would drop each other's change.
	unlock, err := state{dir: dir}.lockKeyring(context.Background(), false, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	if err := run(ctx, []string{"keys", "unseal"}, io.Discard, io.Discard); err == nil || !sealedHere(t, dir) {
		t.Fatalf("unsealed while another command changes the keyring: %v", err)
	}
	cancel()
	unlock()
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

// What serve does when KMS is busy at its start, and init --check when it has refused for a while: an upgrade that stops the running
// gateway first would leave none.
func TestKMSAtAStartAndBeforeAnUpgrade(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	kms := awskmstest.Start(t)
	var progress bytes.Buffer
	if err := run(context.Background(), []string{"init", "--origin", "https://gw.test", "--kms-key", awskmstest.GatewayKey}, io.Discard, &progress); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"Whoever controls it has the keys", "THERE IS NONE"} {
		if !strings.Contains(progress.String(), w) {
			t.Errorf("init --kms-key doesn't say %q:\n%s", w, progress.String())
		}
	}
	kms.Fail(awskmstest.Failure{Status: 500, Type: "KMSInternalException"})
	var log bytes.Buffer
	g, err := assemble(context.Background(), serveFlags{dir: dir, listen: "127.0.0.1:0"}, slog.New(slog.NewTextHandler(&log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	g.close()
	if !strings.Contains(log.String(), "waiting for the key service") {
		t.Errorf("a start that waits for KMS says nothing:\n%s", log.String())
	}
	t.Setenv("KELSO_MIGRATE_DATABASE_URL", db.OwnerDSN)
	cli(t, "init", "--check")
	kms.Disable(awskmstest.GatewayKey, true)
	fails(t, "DisabledException", "init", "--check")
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
