package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/tunnel/tunneltest"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/awskms/awskmstest"
)

// sealedIn says whether the folder's keyring is sealed; a file that shows keys although it is fails the test.
func sealedIn(t *testing.T, dir string) bool {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, keyringFile))
	if err != nil {
		t.Fatal(err)
	}
	sealed := bytes.Contains(b, []byte(`"sealed"`))
	if sealed && bytes.Contains(b, []byte(`"secret"`)) {
		t.Fatal("a sealed keyring shows keys")
	}
	return sealed
}

// identityIn says whether an identity file is sealed; one that shows its private keys although it is fails the test.
func identityIn(t *testing.T, dir string) bool {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, identityFile))
	if err != nil {
		t.Fatal(err)
	}
	sealed := bytes.Contains(b, []byte(`"wrapped"`))
	if sealed && (bytes.Contains(b, []byte(`"ed25519_seed"`)) || bytes.Contains(b, []byte(`"x25519"`))) {
		t.Fatal("a sealed identity shows its private keys")
	}
	if _, err := os.Lstat(filepath.Join(dir, identityFile+".new")); !os.IsNotExist(err) {
		t.Fatalf("a copy is left beside it: %v", err)
	}
	return sealed
}

// A broker moves into KMS and back with its credentials. While it runs the command refuses: a running broker would write the
// plain file again.
func TestBrokerKeysSeal(t *testing.T) {
	kms := awskmstest.Start(t)
	h := newHost(t)
	h.join()
	h.ok("", "connection", "add", "--connector", "github", "--label", "a")
	list := h.ok("", "connection", "list")
	con := list[strings.Index(list, "con_"):][:len("con_")+26]
	h.ok(fakes.GitHubToken+"\n", "credential", "set", "--connection", con)
	works := func() {
		t.Helper()
		a := h.openStoreFile()
		defer a.close()
		if c, err := a.st.Credential(t.Context(), con, "default"); err != nil || c.Secret.Empty() {
			t.Fatalf("the credential doesn't open: %v", err)
		}
	}
	works()
	if sealedIn(t, h.dir) || len(kms.Calls()) != 0 {
		t.Fatal("KMS is used although nobody asked for it")
	}
	if _, errs, code := h.cmd("", "keys", "seal", "--without-recovery-copy", "--kms-key", awskmstest.EncryptOnlyKey); code == 0 || !strings.Contains(errs, "AccessDeniedException") || sealedIn(t, h.dir) {
		t.Fatalf("a key that this machine may not open with: %d %s", code, errs)
	}
	before := h.ok("", "status")
	plain, err := os.ReadFile(filepath.Join(h.dir, identityFile))
	if err != nil {
		t.Fatal(err)
	}
	if identityIn(t, h.dir) {
		t.Fatal("the identity is sealed although nobody asked for it")
	}
	if out, errs, code := h.cmd("", "keys", "seal", "--kms-key", awskmstest.BrokerKey); code == 0 || !strings.Contains(errs, "--without-recovery-copy") ||
		!strings.Contains(out, "THERE IS NONE") || sealedIn(t, h.dir) {
		t.Fatalf("sealed although nobody said that it goes without a copy: %d %s%s", code, out, errs)
	}
	out := h.ok("", "keys", "seal", "--without-recovery-copy", "--kms-key", awskmstest.BrokerKey)
	none, sealed := strings.Index(out, "THERE IS NONE"), strings.Index(out, "is sealed by")
	if none < 0 || sealed < none || !strings.Contains(out, "Whoever controls it has the credentials") {
		t.Fatalf("keys seal doesn't say that there is no copy, then what it protects:\n%s", out)
	}
	if !sealedIn(t, h.dir) || !identityIn(t, h.dir) {
		t.Fatal("keys seal left a plain file")
	}
	works()
	asked := len(kms.Calls())
	if after := h.ok("", "status"); after != before || len(kms.Calls()) != asked {
		t.Fatalf("who the broker is needs no key: %s, before %s, %d calls to KMS", after, before, len(kms.Calls())-asked)
	}
	// The command was cut short after the keyring, or a backup put the plain identity back: the same command seals it.
	if err := os.WriteFile(filepath.Join(h.dir, identityFile), plain, 0o600); err != nil { //nolint:gosec // G703: the folder of this test
		t.Fatal(err)
	}
	out = h.ok("", "keys", "seal", "--without-recovery-copy", "--kms-key", awskmstest.BrokerKey)
	if !identityIn(t, h.dir) {
		t.Fatal("keys seal, run again, left the identity plain")
	}
	if !strings.Contains(out, "Older copies of the plain files") || !strings.Contains(out, "Make a new backup") {
		t.Fatalf("the run that sealed the identity says nothing of its plain copies and the new backup:\n%s", out)
	}
	if out = h.ok("", "keys", "seal", "--without-recovery-copy", "--kms-key", awskmstest.BrokerKey); strings.Contains(out, "Older copies") {
		t.Fatalf("warned of plain files although there were none:\n%s", out)
	}
	works()
	for _, c := range kms.Calls() {
		if c.Context["kelso:role"] != "broker" {
			t.Fatalf("asked KMS for %+v", c)
		}
	}
	kms.Disable(awskmstest.BrokerKey, true)
	if _, errs, code := h.cmd("", "connection", "list"); code == 0 || !strings.Contains(errs, "DisabledException") {
		t.Fatalf("opened while the KMS key is disabled: %d %s", code, errs)
	}
	kms.Disable(awskmstest.BrokerKey, false)

	t.Run("while it runs", func(t *testing.T) {
		r := *h
		r.t = t
		r.run()
		if _, errs, code := h.cmd("", "keys", "unseal"); code == 0 || !strings.Contains(errs, "Stop it") || !sealedIn(t, h.dir) {
			t.Fatalf("unsealed under a running broker: %d %s", code, errs)
		}
	})
	wrapped, err := os.ReadFile(filepath.Join(h.dir, identityFile))
	if err != nil {
		t.Fatal(err)
	}
	h.ok("", "keys", "unseal")
	if sealedIn(t, h.dir) || identityIn(t, h.dir) {
		t.Fatal("keys unseal left a sealed file")
	}
	kms.Disable(awskmstest.BrokerKey, true)
	works()
	if after := h.ok("", "status"); after != before {
		t.Fatalf("another broker after keys unseal: %s, before %s", after, before)
	}
	// A backup of the sealed time puts its identity back: the plain keyring still opens it, and the same command makes it plain.
	if err := os.WriteFile(filepath.Join(h.dir, identityFile), wrapped, 0o600); err != nil { //nolint:gosec // G703: the folder of this test
		t.Fatal(err)
	}
	h.ok("", "keys", "unseal")
	if identityIn(t, h.dir) {
		t.Fatal("keys unseal, run again, left the identity sealed")
	}
	works()
}

// The keyring is backed up apart from the rest. One from before the sealing doesn't open the identity, and the start has to say
// which one does.
func TestKeyringOlderThanTheIdentity(t *testing.T) {
	awskmstest.Start(t)
	h := newHost(t)
	h.join()
	ring := filepath.Join(h.dir, keyringFile)
	old, err := os.ReadFile(ring)
	if err != nil {
		t.Fatal(err)
	}
	if out := h.ok("", "keys", "seal", "--without-recovery-copy", "--kms-key", awskmstest.BrokerKey); !strings.Contains(out, "Make a new backup") {
		t.Fatalf("keys seal doesn't ask for a new backup:\n%s", out)
	}
	if err := os.WriteFile(ring, old, 0o600); err != nil { //nolint:gosec // G703: the folder of this test
		t.Fatal(err)
	}
	if _, errs, code := h.cmd("", "run"); code == 0 || !strings.Contains(errs, "bring back the keyring saved after keys seal") {
		t.Fatalf("started with the older keyring, or doesn't say what to do: %d %s", code, errs)
	}
}

// join --kms-key never has a plain file, and a key that doesn't work is found before the join token is used.
func TestJoinSealed(t *testing.T) {
	awskmstest.Start(t)
	h := newHost(t)
	args := []string{"join", "--gateway", h.gw.URL, "--token", tunneltest.JoinToken, "--gateway-identity", gatewayid.Fingerprint(h.gw.GID),
		"--trust-bundle-hash", base64.RawURLEncoding.EncodeToString(h.gw.TrustBundleHash), "--kms-key"}
	if _, errs, code := h.cmd("", append(args, awskmstest.EncryptOnlyKey)...); code == 0 || !strings.Contains(errs, "AccessDeniedException") {
		t.Fatalf("join with a key that can't open: %d %s", code, errs)
	}
	for _, name := range []string{keyringFile, identityFile, pendingJoinFile} {
		if exists(filepath.Join(h.dir, name)) {
			t.Fatalf("the refused join left %s", name)
		}
	}
	// Its store without its keyring: a new one would open nothing in it.
	lost := filepath.Join(h.dir, storeFile)
	if err := errors.Join(os.MkdirAll(h.dir, 0o700), os.WriteFile(lost, nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	if _, errs, code := h.cmd("", append(args, awskmstest.BrokerKey)...); code == 0 || !strings.Contains(errs, "no keyring") || exists(filepath.Join(h.dir, keyringFile)) {
		t.Fatalf("a new keyring beside stored credentials: %d %s", code, errs)
	}
	if err := os.Remove(lost); err != nil {
		t.Fatal(err)
	}
	said := h.join("--kms-key", awskmstest.BrokerKey)
	if !strings.Contains(said, "THERE IS NONE") || !strings.Contains(said, "Whoever controls it has the credentials") {
		t.Errorf("join --kms-key doesn't say what it protects and that there is no copy:\n%s", said)
	}
	if !sealedIn(t, h.dir) || !identityIn(t, h.dir) {
		t.Fatal("join --kms-key made a plain keyring or identity")
	}
	h.ok("", "connection", "list")
	h.rejoin("--kms-key", awskmstest.BrokerKey) // the same again
	if _, errs, code := h.cmd("", append(args, awskmstest.GatewayKey, "--rejoin")...); code == 0 || !strings.Contains(errs, "keys seal") {
		t.Fatalf("join again with another key: %d %s", code, errs)
	}
}

// A pool needs one answer of KMS for all its stores, and none to destroy a credential, which has to work at once also while KMS
// is away. A store's folder has no keyring to seal.
func TestPoolKeysSeal(t *testing.T) {
	kms := awskmstest.Start(t)
	f, h := newPool(t)
	h.start(t)
	ws := h.want(t, f)
	const con = "con_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	h.signIn(t, ws, con, "default")
	if _, err := h.cmd("keys", "seal", "--without-recovery-copy", "--kms-key", awskmstest.BrokerKey); err == nil || !strings.Contains(err.Error(), "Stop it") {
		t.Fatalf("sealed under a running pool: %v", err)
	}
	h.stop(t)
	h.ok("keys", "seal", "--without-recovery-copy", "--kms-key", awskmstest.BrokerKey)
	if !sealedIn(t, h.dir) {
		t.Fatal("keys seal left a plain file")
	}
	if out := h.ok("keys", "seal", "--without-recovery-copy", "--kms-key", awskmstest.GatewayKey); !strings.Contains(out, "still need "+awskmstest.BrokerKey) {
		t.Fatalf("nothing is said of the key that backups need:\n%s", out)
	}
	h.ok("keys", "seal", "--without-recovery-copy", "--kms-key", awskmstest.BrokerKey)
	before := len(kms.Calls())
	h.start(t)
	h.tunnelOf(t, ws)
	if n := len(kms.Calls()) - before; n != 1 {
		t.Fatalf("%d calls to KMS for a start", n)
	}
	kms.Disable(awskmstest.BrokerKey, true)
	if !h.holds(t, ws, con, "default") {
		t.Fatal("the credential doesn't open")
	}
	versions := func() []keywrap.KeyRef {
		t.Helper()
		e, ok, err := h.pool.reg.Get(ws)
		if err != nil || !ok {
			t.Fatalf("the register doesn't know the store: %v", err)
		}
		return h.pool.kr.Versions(keywrap.WorkspaceID(e.KeySpace), keywrap.PurposeCredential)
	}
	old := versions()
	st := h.inUse(ws).st
	if err := st.Update(func(tx *store.Tx) error { _, err := tx.DeleteCredential(con, "default"); return err }); err != nil {
		t.Fatal(err)
	}
	if err := st.DestroyRetired(t.Context()); err != nil {
		t.Fatalf("destroying a credential while KMS is away: %v", err)
	}
	if now := versions(); len(old) != 1 || len(now) != 1 || now[0] == old[0] {
		t.Fatalf("the store's keys were %v, are %v", old, now)
	}
	if !sealedIn(t, h.dir) {
		t.Fatal("a change made the keyring plain")
	}
	if !identityIn(t, h.dir) || !identityIn(t, filepath.Join(h.dir, storesDir, ws)) {
		t.Fatal("keys seal left the identity of the pool or of its store plain")
	}
	other := h.want(t, f)
	if !identityIn(t, filepath.Join(h.dir, storesDir, other)) {
		t.Fatal("a new store of a sealed pool has a plain identity")
	}
	h.stop(t)
	kms.Disable(awskmstest.BrokerKey, false)
	h.ok("keys", "unseal")
	for _, dir := range []string{h.dir, filepath.Join(h.dir, storesDir, ws), filepath.Join(h.dir, storesDir, other)} {
		if identityIn(t, dir) {
			t.Fatalf("keys unseal left the identity in %s sealed", dir)
		}
	}
	// One store's identity can't be sealed: the command may not end as if all were, and the next run has to finish, and still warn.
	one := filepath.Join(h.dir, storesDir, ws, identityFile)
	if err := os.Chmod(one, 0o644); err != nil { //nolint:gosec // G302: the mode that kelso refuses
		t.Fatal(err)
	}
	if _, err := h.cmd("keys", "seal", "--without-recovery-copy", "--kms-key", awskmstest.BrokerKey); err == nil || !strings.Contains(err.Error(), "run this command again") ||
		!strings.Contains(err.Error(), ws) || !identityIn(t, filepath.Join(h.dir, storesDir, other)) {
		t.Fatalf("one identity stayed plain: %v", err)
	}
	if err := os.Chmod(one, 0o600); err != nil {
		t.Fatal(err)
	}
	if out := h.ok("keys", "seal", "--without-recovery-copy", "--kms-key", awskmstest.BrokerKey); !identityIn(t, filepath.Dir(one)) || !strings.Contains(out, "Older copies of the plain files") {
		t.Fatalf("the second run left it plain, or doesn't warn of its older copies:\n%s", out)
	}
	h.start(t)
	h.tunnelOf(t, ws)
	h.stop(t)
	sub := *h
	sub.dir = filepath.Join(h.dir, storesDir, ws)
	if _, err := sub.cmd("keys", "unseal"); err == nil || !strings.Contains(err.Error(), "pool's folder") {
		t.Fatalf("on a store's folder: %v", err)
	}
}
