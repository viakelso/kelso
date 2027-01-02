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
	if out, errs, code := h.cmd("", "keys", "seal", "--kms-key", awskmstest.BrokerKey); code == 0 || !strings.Contains(errs, "--without-recovery-copy") ||
		!strings.Contains(out, "THERE IS NONE") || sealedIn(t, h.dir) {
		t.Fatalf("sealed although nobody said that it goes without a copy: %d %s%s", code, out, errs)
	}
	out := h.ok("", "keys", "seal", "--without-recovery-copy", "--kms-key", awskmstest.BrokerKey)
	none, sealed := strings.Index(out, "THERE IS NONE"), strings.Index(out, "is sealed by")
	if none < 0 || sealed < none || !strings.Contains(out, "Whoever controls it has the credentials") {
		t.Fatalf("keys seal doesn't say that there is no copy, then what it protects:\n%s", out)
	}
	if !sealedIn(t, h.dir) {
		t.Fatal("keys seal left a plain file")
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
	if !sealedIn(t, h.dir) {
		t.Fatal("join --kms-key made a plain keyring")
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
	sub := *h
	sub.dir = filepath.Join(h.dir, storesDir, ws)
	if _, err := sub.cmd("keys", "unseal"); err == nil || !strings.Contains(err.Error(), "pool's folder") {
		t.Fatalf("on a store's folder: %v", err)
	}
}
