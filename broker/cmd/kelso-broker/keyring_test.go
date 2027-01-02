package main

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/tunnel"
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
	if _, err := os.Lstat(filepath.Join(dir, identityFile+".sealing")); !os.IsNotExist(err) {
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
	if _, errs, code := h.cmd("", "keys", "seal", "--kms-key", awskmstest.EncryptOnlyKey); code == 0 || !strings.Contains(errs, "AccessDeniedException") || sealedIn(t, h.dir) {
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
	out := h.ok("", "keys", "seal", "--kms-key", awskmstest.BrokerKey)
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
	h.ok("", "keys", "seal", "--kms-key", awskmstest.BrokerKey)
	if !identityIn(t, h.dir) {
		t.Fatal("keys seal, run again, left the identity plain")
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
	h.ok("", "keys", "unseal")
	if sealedIn(t, h.dir) {
		t.Fatal("keys unseal left a sealed file")
	}
	kms.Disable(awskmstest.BrokerKey, true)
	works()
	if b, err := tunnel.OpenIdentity(t.Context(), filepath.Join(h.dir, identityFile), nil); err == nil || b != nil {
		t.Fatal("the identity opens without the keyring")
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
	h.join("--kms-key", awskmstest.BrokerKey)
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
	if _, err := h.cmd("keys", "seal", "--kms-key", awskmstest.BrokerKey); err == nil || !strings.Contains(err.Error(), "Stop it") {
		t.Fatalf("sealed under a running pool: %v", err)
	}
	h.stop(t)
	h.ok("keys", "seal", "--kms-key", awskmstest.BrokerKey)
	if !sealedIn(t, h.dir) {
		t.Fatal("keys seal left a plain file")
	}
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
	sub := *h
	sub.dir = filepath.Join(h.dir, storesDir, ws)
	if _, err := sub.cmd("keys", "unseal"); err == nil || !strings.Contains(err.Error(), "pool's folder") {
		t.Fatalf("on a store's folder: %v", err)
	}
}
