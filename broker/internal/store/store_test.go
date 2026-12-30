package store_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/keywrap/localfile"
)

const (
	workspace = "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	group     = "grp_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	con1      = "con_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	con2      = "con_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	con3      = "con_cccccccccccccccccccccccccc"
)

func keyring(t *testing.T, dir string) *localfile.Keyring {
	t.Helper()
	p := filepath.Join(dir, "keyring")
	if _, err := os.Stat(p); err != nil {
		if err := localfile.Create(p); err != nil {
			t.Fatal(err)
		}
	}
	kr, err := localfile.New(p)
	if err != nil {
		t.Fatal(err)
	}
	return kr
}

func open(t *testing.T) (*store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	s, err := store.Open(context.Background(), store.Options{Path: filepath.Join(dir, "state.db"),
		KeyWrapper: keyring(t, dir), Workspace: workspace, BrokerGroup: group})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, dir
}

func record(id string) brokerlocal.ConnectionRecord {
	return brokerlocal.ConnectionRecord{V: 1, ID: id, Connector: "github", Major: 1,
		Fence: map[string][]brokerlocal.FenceEntry{"default": {{Scheme: "https", Host: "api.github.com", PathPrefix: "/"}}},
		Slots: []string{"default"}, Scope: brokerlocal.ScopeShared, Ceiling: brokerlocal.DefaultCreationCap(),
		Status: brokerlocal.StatusActive}
}

func TestCredentialRoundTripAndAADBinding(t *testing.T) {
	ctx := context.Background()
	s, _ := open(t)
	secret := canary.GitHubPAT("store-roundtrip")
	got, err := s.CommitRotated(ctx, store.Credential{Connection: con1, Slot: "default", Kind: store.KindToken,
		Secret: store.NewSecret([]byte(secret)), Scopes: []string{"repo"}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if string(got.SecretUnsent()) != secret || got.Version != 1 {
		t.Fatalf("read back %v", got)
	}
	// The row moved to another connection, slot or kind does not open (AAD binds them).
	var raw []byte
	if err := s.View(func(tx *store.Tx) error { raw = rawCred(t, tx, con1, "default"); return nil }); err != nil {
		t.Fatal(err)
	}
	for _, target := range []struct{ con, slot string }{{con2, "default"}, {con1, "oauth"}} {
		if err := s.Update(func(tx *store.Tx) error { return putRawCred(tx, target.con, target.slot, raw) }); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Credential(ctx, target.con, target.slot); err == nil {
			t.Fatalf("a row moved to %v opened", target)
		}
	}
	if _, err := s.Credential(ctx, con1, "missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing slot: %v", err)
	}
	// String forms never show the secret.
	for _, f := range []string{got.String(), got.GoString()} {
		if bytes.Contains([]byte(f), []byte(canary.Marker)) {
			t.Fatal("String shows the secret")
		}
	}
}

// Not known (nil) and none granted (empty) both read back as they were stored, in the credential and its metadata.
func TestCredentialScopesUnknownOrNone(t *testing.T) {
	ctx := context.Background()
	s, _ := open(t)
	for i, want := range [][]string{nil, {}, {"repo"}} {
		got, err := s.CommitRotated(ctx, store.Credential{Connection: con1, Slot: "default", Kind: store.KindOAuth2,
			Secret: store.NewSecret([]byte(canary.New("scopes"))), Scopes: want}, uint32(i))
		if err != nil {
			t.Fatal(err)
		}
		var meta store.CredentialMeta
		if err := s.View(func(tx *store.Tx) error { meta, _, err = tx.CredentialMeta(con1, "default"); return err }); err != nil {
			t.Fatal(err)
		}
		for _, sc := range [][]string{got.Scopes, meta.Scopes, got.Meta().Scopes} {
			if (sc == nil) != (want == nil) || !slices.Equal(sc, want) {
				t.Errorf("stored %#v, read %#v", want, sc)
			}
		}
	}
}

func TestTamperedCredentialDoesNotOpen(t *testing.T) {
	t.Run("ordinary", func(t *testing.T) { s, _ := open(t); tamper(t, s, 0) })
	t.Run("managed", func(t *testing.T) {
		s, _, _ := managed(t)
		generation(t, s) // the first flips to 0, which isn't a row's number in any case
		tamper(t, s, generation(t, s))
	})
}

func tamper(t *testing.T, s *store.Store, gen uint64) {
	t.Helper()
	ctx := context.Background()
	if _, err := s.CommitRotated(ctx, store.Credential{Connection: con1, Slot: "default", Kind: store.KindToken, Generation: gen,
		Secret: store.NewSecret([]byte(canary.New("tamper"))), ExpiresAt: time.Unix(1900000000, 0), Scopes: []string{"repo"},
		Servers: []string{"https://api.github.com"}}, 0); err != nil {
		t.Fatal(err)
	}
	var raw []byte
	_ = s.View(func(tx *store.Tx) error { raw = rawCred(t, tx, con1, "default"); return nil })
	want, err := s.Credential(ctx, con1, "default")
	if err != nil {
		t.Fatal(err)
	}
	for i := range raw {
		mut := bytes.Clone(raw)
		mut[i] ^= 0x01
		if err := s.Update(func(tx *store.Tx) error { return putRawCred(tx, con1, "default", mut) }); err != nil {
			t.Fatal(err)
		}
		// A flip in a display-only copy (the stored-at time, the listed scopes) may leave the row openable; then
		// everything the broker acts on must be unchanged. Any change to the ciphertext, the wrapped key, the key
		// reference or an AAD field must fail.
		c, err := s.Credential(ctx, con1, "default")
		if err == nil && (!bytes.Equal(c.SecretUnsent(), want.SecretUnsent()) || c.Version != want.Version || c.Kind != want.Kind ||
			c.Generation != want.Generation || !c.ExpiresAt.Equal(want.ExpiresAt) || c.ClientID != want.ClientID ||
			len(c.Scopes) != len(want.Scopes) || !slices.Equal(c.Servers, want.Servers)) {
			t.Fatalf("byte %d flipped and the credential opened with other content", i)
		}
		// An order to destroy goes by the row's number, so a credential with a changed one must not stay in use.
		_ = s.View(func(tx *store.Tx) error {
			if m, _, merr := tx.CredentialMeta(con1, "default"); err == nil && merr == nil && m.Generation != gen {
				t.Fatalf("byte %d flipped and the credential opened under generation %d", i, m.Generation)
			}
			return nil
		})
	}
}

func TestCommitRotatedBeforeUse(t *testing.T) {
	ctx := context.Background()
	s, _ := open(t)
	first := []byte(canary.Refresh("r1"))
	if _, err := s.CommitRotated(ctx, store.Credential{Connection: con1, Slot: "oauth", Kind: store.KindOAuth2, Secret: store.NewSecret(first)}, 0); err != nil {
		t.Fatal(err)
	}
	second := []byte(canary.Refresh("r2"))
	exp := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	used, err := s.CommitRotated(ctx, store.Credential{Connection: con1, Slot: "oauth", Kind: store.KindOAuth2, Secret: store.NewSecret(second), ExpiresAt: exp}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(used.SecretUnsent(), second) || used.Version != 2 || !used.ExpiresAt.Equal(exp) {
		t.Fatalf("used %v", used)
	}
	// A concurrent refresh that read version 1 lost the race.
	_, err = s.CommitRotated(ctx, store.Credential{Connection: con1, Slot: "oauth", Kind: store.KindOAuth2, Secret: store.NewSecret([]byte(canary.Refresh("r3")))}, 1)
	if !errors.Is(err, store.ErrVersionConflict) {
		t.Fatalf("stale writer: %v", err)
	}
	cur, err := s.Credential(ctx, con1, "oauth")
	if err != nil || cur.Version != 2 || !bytes.Equal(cur.SecretUnsent(), second) {
		t.Fatalf("stored after the lost race: %v %v", cur, err)
	}
	// A failing write (the store closed under it) returns nothing to use, and the stored value stays.
	s2, dir := open(t)
	if _, err := s2.CommitRotated(ctx, store.Credential{Connection: con1, Slot: "oauth", Kind: store.KindOAuth2, Secret: store.NewSecret(first)}, 0); err != nil {
		t.Fatal(err)
	}
	_ = s2.Close()
	got, err := s2.CommitRotated(ctx, store.Credential{Connection: con1, Slot: "oauth", Kind: store.KindOAuth2, Secret: store.NewSecret(second)}, 1)
	if err == nil || got.SecretUnsent() != nil {
		t.Fatalf("closed store committed: %v", err)
	}
	s3, err := store.Open(ctx, store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: keyring(t, dir), Workspace: workspace, BrokerGroup: group})
	if err != nil {
		t.Fatal(err)
	}
	defer s3.Close()
	if c, err := s3.Credential(ctx, con1, "oauth"); err != nil || c.Version != 1 {
		t.Fatalf("after failed write: %v %v", c, err)
	}
}

func TestConcurrentCommitsOnlyOneWins(t *testing.T) {
	ctx := context.Background()
	s, _ := open(t)
	if _, err := s.CommitRotated(ctx, store.Credential{Connection: con1, Slot: "oauth", Kind: store.KindOAuth2, Secret: store.NewSecret([]byte(canary.Refresh("base")))}, 0); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := range 8 {
		wg.Go(func() {
			_, err := s.CommitRotated(ctx, store.Credential{Connection: con1, Slot: "oauth", Kind: store.KindOAuth2,
				Secret: store.NewSecret([]byte(canary.Refresh(string(rune('a' + i)))))}, 1)
			if err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			} else if !errors.Is(err, store.ErrVersionConflict) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d concurrent refreshes won", wins)
	}
}

func TestStateFileIsPrivateAndHoldsNoPlaintext(t *testing.T) {
	ctx := context.Background()
	s, dir := open(t)
	secrets := []string{canary.GitHubPAT("file"), canary.SlackBot("file"), canary.ClientSecret("file")}
	for i, sec := range secrets {
		kind := store.KindToken
		if i == 2 {
			kind = store.KindApp
		}
		if _, err := s.CommitRotated(ctx, store.Credential{Connection: con1, Slot: []string{"default", "oauth", "app"}[i], Kind: kind, Secret: store.NewSecret([]byte(sec)), ClientID: "client-id"}, 0); err != nil {
			t.Fatal(err)
		}
	}
	path := s.Path()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode %v", fi.Mode().Perm())
	}
	_ = s.Close()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, sec := range secrets {
		for _, form := range [][]byte{[]byte(sec), []byte(base64.StdEncoding.EncodeToString([]byte(sec))), []byte(hex.EncodeToString([]byte(sec)))} {
			if bytes.Contains(b, form) {
				t.Fatal("a secret is in the state file in plaintext")
			}
		}
	}
	canary.AssertAbsent(t, "state file", b)
	// A readable state file is refused.
	if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // G302: the test makes the file readable on purpose
		t.Fatal(err)
	}
	if _, err := store.Open(ctx, store.Options{Path: path, KeyWrapper: keyring(t, dir), Workspace: workspace, BrokerGroup: group}); !errors.Is(err, store.ErrInsecureFile) {
		t.Fatalf("readable file: %v", err)
	}
	// A symlink is refused.
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.db")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Open(ctx, store.Options{Path: link, KeyWrapper: keyring(t, dir), Workspace: workspace, BrokerGroup: group}); !errors.Is(err, store.ErrInsecureFile) {
		t.Fatalf("symlink: %v", err)
	}
	// A dangling symlink is not followed to create a file elsewhere.
	target := filepath.Join(t.TempDir(), "elsewhere.db")
	dangling := filepath.Join(dir, "dangling.db")
	if err := os.Symlink(target, dangling); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Open(ctx, store.Options{Path: dangling, KeyWrapper: keyring(t, dir), Workspace: workspace, BrokerGroup: group}); !errors.Is(err, store.ErrInsecureFile) {
		t.Fatalf("dangling symlink: %v", err)
	}
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a dangling symlink was followed")
	}
	// A directory others can write to is refused.
	shared := t.TempDir()
	if err := os.Chmod(shared, 0o777); err != nil { //nolint:gosec // G302: the test makes the directory shared on purpose
		t.Fatal(err)
	}
	if _, err := store.Open(ctx, store.Options{Path: filepath.Join(shared, "state.db"), KeyWrapper: keyring(t, dir), Workspace: workspace, BrokerGroup: group}); !errors.Is(err, store.ErrInsecureFile) {
		t.Fatalf("shared directory: %v", err)
	}
	// The file is bound to its workspace and group.
	if _, err := store.Open(ctx, store.Options{Path: path, KeyWrapper: keyring(t, dir), Workspace: "wsp_bbbbbbbbbbbbbbbbbbbbbbbbbb", BrokerGroup: group}); err == nil {
		t.Fatal("opened under another workspace")
	}
}

func TestRecordsIDsAndAccountIndex(t *testing.T) {
	s, _ := open(t)
	r := record(con1)
	r.Account = "1001"
	err := s.Update(func(tx *store.Tx) error {
		if err := tx.PutRecord(r); err != nil {
			return err
		}
		return tx.IndexAccount("github", "1001", con1)
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := s.CommitRotated(ctx, store.Credential{Connection: con1, Slot: "default", Kind: store.KindToken, Secret: store.NewSecret([]byte(canary.New("del")))}, 0); err != nil {
		t.Fatal(err)
	}
	_ = s.View(func(tx *store.Tx) error {
		if h := tx.AccountHolders("github", "1001"); len(h) != 1 || h[0] != con1 {
			t.Errorf("holders %v", h)
		}
		if h := tx.AccountHolders("github", "100"); len(h) != 0 {
			t.Errorf("prefix account matched: %v", h)
		}
		if got, ok, err := tx.Record(con1); err != nil || !ok || got.Account != "1001" {
			t.Errorf("record %v %v %v", got, ok, err)
		}
		return nil
	})
	if err := s.Update(func(tx *store.Tx) error { return tx.DeleteRecord(con1) }); err != nil {
		t.Fatal(err)
	}
	_ = s.View(func(tx *store.Tx) error {
		if !tx.IDUsed(con1) {
			t.Error("deleted id is reusable")
		}
		if _, ok, _ := tx.Record(con1); ok {
			t.Error("record survived delete")
		}
		if h := tx.AccountHolders("github", "1001"); len(h) != 0 {
			t.Errorf("index survived delete: %v", h)
		}
		if len(tx.Credentials(con1)) != 0 {
			t.Error("credentials survived delete")
		}
		return nil
	})
	// An invalid record is refused.
	bad := record(con2)
	bad.Scope = "public"
	if err := s.Update(func(tx *store.Tx) error { return tx.PutRecord(bad) }); err == nil {
		t.Fatal("invalid record stored")
	}
}

func TestLogs(t *testing.T) {
	s, _ := open(t)
	err := s.Update(func(tx *store.Tx) error {
		for i := range 5 {
			if seq, err := tx.Append(store.ReceiptLog, func(uint64) ([]byte, error) { return []byte{byte(i)}, nil }); err != nil || seq != uint64(i+1) {
				t.Fatalf("seq %d %v", seq, err)
			}
		}
		_, err := tx.Truncate(store.ReceiptLog, 3)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Update(func(tx *store.Tx) error {
		seq, _ := tx.Append(store.ReceiptLog, func(uint64) ([]byte, error) { return []byte{9}, nil })
		if seq != 6 {
			t.Errorf("seq after truncate %d", seq)
		}
		var seen []uint64
		_ = tx.Entries(store.ReceiptLog, 0, func(seq uint64, _ []byte) error { seen = append(seen, seq); return nil })
		if len(seen) != 4 || seen[0] != 3 {
			t.Errorf("entries %v", seen)
		}
		if n, size := tx.LogSize(store.ReceiptLog); n != 4 || size != 4 {
			t.Errorf("size %d %d", n, size)
		}
		if _, _, ok := tx.Last(store.ChangeLog); ok {
			t.Error("empty log has a last entry")
		}
		return nil
	})
}

func rawCred(t *testing.T, tx *store.Tx, con, slot string) []byte {
	t.Helper()
	b := tx.RawCredential(con, slot)
	if len(b) == 0 {
		t.Fatal("no credential row")
	}
	return b
}

func putRawCred(tx *store.Tx, con, slot string, raw []byte) error {
	return tx.PutRawCredential(con, slot, raw)
}

// A state file written before the rename to workspace keeps its binding under the old meta key: Open refuses it
// instead of writing a fresh workspace binding beside it.
func TestOpenRefusesPreRenameStateFile(t *testing.T) {
	ctx := context.Background()
	s, dir := open(t)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "state.db")
	db, err := bolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		meta := tx.Bucket([]byte("meta"))
		if err := meta.Delete([]byte("workspace")); err != nil {
			return err
		}
		return meta.Put([]byte("tenant"), []byte(workspace))
	})
	if cerr := db.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Open(ctx, store.Options{Path: path, KeyWrapper: keyring(t, dir), Workspace: workspace, BrokerGroup: group})
	if !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("pre-rename state file: %v", err)
	}
	db, err = bolt.Open(path, 0o600, &bolt.Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	_ = db.View(func(tx *bolt.Tx) error {
		if tx.Bucket([]byte("meta")).Get([]byte("workspace")) != nil {
			t.Error("a workspace binding was written beside the old one")
		}
		return nil
	})
}

// TestOpenLocked: a state file another process has open is ErrLocked at once, and opens when that one closes it.
func TestOpenLocked(t *testing.T) {
	dir := t.TempDir()
	o := store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: keyring(t, dir), Workspace: workspace, BrokerGroup: group}
	first, err := store.Open(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Open(context.Background(), o); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("a locked file: %v, want ErrLocked", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := store.Open(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	_ = again.Close()
}

// TestCredentialRevisions: every stored credential has a higher revision than the ones before it, or the gateway would
// take a new sign-in for an old one: within one instant, after the slot was emptied, after the clock went back and after
// a restart. A store restored from a backup goes on from the backup's: the gateway tells by the run (Hello.run) that it is
// newer.
func TestCredentialRevisions(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	path, kw := filepath.Join(dir, "state.db"), keyring(t, dir)
	now := time.Unix(1_900_000_000, 0)
	reopen := func(path string) *store.Store {
		t.Helper()
		s, err := store.Open(ctx, store.Options{Path: path, KeyWrapper: kw, Workspace: workspace, BrokerGroup: group,
			Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	var last int64
	put := func(step string, s *store.Store, slot string, expect uint32) {
		t.Helper()
		c, err := s.CommitRotated(ctx, store.Credential{Connection: con1, Slot: slot, Kind: store.KindToken,
			Secret: store.NewSecret([]byte(canary.GitHubPAT("revisions")))}, expect)
		if err != nil {
			t.Fatal(err)
		}
		if c.Revision <= last {
			t.Errorf("%s: revision %d after %d", step, c.Revision, last)
		}
		last = c.Revision
		if err := s.View(func(tx *store.Tx) error {
			m, _, err := tx.CredentialMeta(con1, slot)
			if m.Revision != c.Revision {
				t.Errorf("%s: listed with revision %d, want %d", step, m.Revision, c.Revision)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	s := reopen(path)
	put("first", s, "default", 0)
	put("same instant", s, "default", 1)
	put("another slot", s, "mcp", 0)
	if err := s.Update(func(tx *store.Tx) error {
		_, err := tx.DeleteCredential(con1, "default")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	put("emptied and filled again", s, "default", 0)
	now = now.Add(-time.Hour)
	put("clock back", s, "default", 1)
	saved := last
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	backup, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s = reopen(path)
	put("restarted", s, "default", 2)
	put("and again", s, "default", 3)
	restored := filepath.Join(dir, "restored.db")
	if err := os.WriteFile(restored, backup, 0o600); err != nil { //nolint:gosec // G703: a file of this test
		t.Fatal(err)
	}
	last = saved
	put("restored from a backup", reopen(restored), "default", 2)
}

// TestDigest: digests are the store's own and stay the same after it is opened again; another label or store gives
// others, and they don't depend on which of two first uses made the key.
func TestDigest(t *testing.T) {
	ctx := context.Background()
	s, dir := open(t)
	var wg sync.WaitGroup
	var ds [8][]byte
	for i := range ds {
		wg.Go(func() { ds[i], _ = s.Digest(ctx, "a", []byte("data")) })
	}
	wg.Wait()
	for _, d := range ds {
		if len(d) != 32 || !bytes.Equal(d, ds[0]) {
			t.Fatalf("digests of the same data: %x", ds)
		}
	}
	other, _ := open(t)
	for name, f := range map[string]func() ([]byte, error){
		"label": func() ([]byte, error) { return s.Digest(ctx, "b", []byte("data")) },
		"store": func() ([]byte, error) { return other.Digest(ctx, "a", []byte("data")) },
	} {
		if d, err := f(); err != nil || bytes.Equal(d, ds[0]) {
			t.Errorf("another %s: %x %v", name, d, err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := store.Open(ctx, store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: keyring(t, dir),
		Workspace: workspace, BrokerGroup: group})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = again.Close() }()
	if d, err := again.Digest(ctx, "a", []byte("data")); err != nil || !bytes.Equal(d, ds[0]) {
		t.Fatalf("after opening again: %x %v", d, err)
	}
}
