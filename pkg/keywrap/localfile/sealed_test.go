package localfile_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/awskms"
	"viakelso.com/kelso/pkg/keywrap/awskms/awskmstest"
	"viakelso.com/kelso/pkg/keywrap/localfile"
)

func findKMS(_, keyID string) (localfile.Sealer, error) { return awskms.New(keyID, awskms.Options{}) }

func kms(t *testing.T, key string) localfile.Sealer {
	t.Helper()
	s, err := findKMS("", key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// keyringWith makes a plain keyring with one key, and returns what the key wrapped and its bytes as the file has them.
func keyringWith(t *testing.T) (path string, w keywrap.WrappedKey, secret string) {
	t.Helper()
	ctx := context.Background()
	path = filepath.Join(t.TempDir(), "keyring")
	if err := localfile.Create(path); err != nil {
		t.Fatal(err)
	}
	k, err := localfile.New(path)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := k.Rotate(ctx, "wsp_a", keywrap.PurposeCredential)
	if err != nil {
		t.Fatal(err)
	}
	if w, err = k.Wrap(ctx, ref, bytes.Repeat([]byte{7}, 32), nil); err != nil {
		t.Fatal(err)
	}
	return path, w, secretIn(t, path)
}

func secretIn(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(b), `"secret": "`)
	s, _, _ := strings.Cut(rest, `"`)
	if !ok || len(s) < 40 {
		t.Fatal("the plain file shows no secret: the test looks for the wrong thing")
	}
	return s
}

func opens(t *testing.T, k *localfile.Keyring, w keywrap.WrappedKey) {
	t.Helper()
	if dek, err := k.Unwrap(context.Background(), w, nil); err != nil || !bytes.Equal(dek, bytes.Repeat([]byte{7}, 32)) {
		t.Fatalf("unwrap: %v", err)
	}
}

// A keyring moves into KMS and back with its keys. Sealed, neither the file nor what lies beside it shows a key, KMS is
// asked once for an opening and not at all for a change, and a destroyed key is gone from the file.
func TestSealAndUnseal(t *testing.T) {
	f := awskmstest.Start(t)
	ctx := context.Background()
	path, w, secret := keyringWith(t)
	k, err := localfile.Open(ctx, path, "broker", findKMS)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Calls()) != 0 {
		t.Fatal("KMS was asked for a plain file")
	}
	left := path + ".0123456789ab.tmp"                                                  // what a change leaves that died half-way
	if b, err := os.ReadFile(path); err != nil || os.WriteFile(left, b, 0o600) != nil { // #nosec G703 -- the test's own folder
		t.Fatal(err)
	}
	if err := k.Seal(ctx, "broker", kms(t, awskmstest.BrokerKey)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(left); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a plain copy is left beside the sealed file: %v", err)
	}
	if b, err := os.ReadFile(path); err != nil || bytes.Contains(b, []byte(secret)) {
		t.Fatalf("the sealed file shows a key (%v)", err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", st.Mode(), err)
	}
	if _, err := localfile.New(path); !errors.Is(err, localfile.ErrSealed) {
		t.Fatalf("New on a sealed file: %v", err)
	}

	before := len(f.Calls())
	k, err = localfile.Open(ctx, path, "broker", findKMS)
	if err != nil {
		t.Fatal(err)
	}
	opens(t, k, w)
	next, err := k.Rotate(ctx, "wsp_a", keywrap.PurposeCredential)
	if err != nil {
		t.Fatal(err)
	}
	f.Disable(awskmstest.BrokerKey, true)
	if err := k.DestroyOthers(ctx, next); err != nil {
		t.Fatalf("destroy while KMS refuses: %v", err)
	}
	if n := len(f.Calls()) - before; n != 1 {
		t.Fatalf("%d calls to KMS for one opening and two changes", n)
	}
	if _, err := localfile.Open(ctx, path, "broker", findKMS); err == nil {
		t.Fatal("opened while the KMS key is disabled")
	}
	f.Disable(awskmstest.BrokerKey, false)
	if k, err = localfile.Open(ctx, path, "broker", findKMS); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Unwrap(ctx, w, nil); !errors.Is(err, keywrap.ErrNotFound) {
		t.Fatalf("a destroyed key is still there: %v", err)
	}

	if err := k.Unseal(); err != nil {
		t.Fatal(err)
	}
	if k, err = localfile.New(path); err != nil {
		t.Fatal(err)
	}
	if v := k.Versions("wsp_a", keywrap.PurposeCredential); len(v) != 1 || v[0] != next {
		t.Fatalf("after unsealing: %v", v)
	}
}

// A seal or an unseal that stops half-way, by a full disk or a power cut, leaves the file as it was: it opens with its keys. The
// same command run again finishes, and removes what the first left.
func TestSealCutShort(t *testing.T) {
	ctx := context.Background()
	for _, from := range []string{"plain", "sealed"} {
		for _, cut := range []string{"full disk", "power cut"} {
			t.Run(from+" "+cut, func(t *testing.T) {
				awskmstest.Start(t)
				path, w, _ := keyringWith(t)
				open := func() *localfile.Keyring {
					t.Helper()
					k, err := localfile.Open(ctx, path, "broker", findKMS)
					if err != nil {
						t.Fatal(err)
					}
					return k
				}
				change := func(k *localfile.Keyring) error {
					if from == "sealed" {
						return k.Unseal()
					}
					return k.Seal(ctx, "broker", kms(t, awskmstest.BrokerKey))
				}
				if from == "sealed" {
					if err := open().Seal(ctx, "broker", kms(t, awskmstest.BrokerKey)); err != nil {
						t.Fatal(err)
					}
				}
				before, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				k := open()
				left := path + ".0123456789ab.tmp"
				if cut == "full disk" {
					localfile.SetWrite(k, func(f *os.File, b []byte) (int, error) {
						n, _ := f.Write(b[:len(b)/2])
						return n, syscall.ENOSPC
					})
				} else {
					localfile.SetBeforeRename(k, func() error { // the written file stays, as after a power cut
						tmp, err := filepath.Glob(path + ".*.tmp")
						if err != nil || len(tmp) != 1 {
							t.Fatalf("the new file: %v %v", tmp, err)
						}
						return errors.Join(os.Link(tmp[0], left), errors.New("cut"))
					})
				}
				if err := change(k); err == nil {
					t.Fatal("no error")
				}
				if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, before) {
					t.Fatalf("the file changed (%v)", err)
				}
				k = open()
				opens(t, k, w)
				if err := change(k); err != nil {
					t.Fatalf("again: %v", err)
				}
				opens(t, open(), w)
				if _, _, sealed := open().SealedBy(); sealed == (from == "sealed") {
					t.Fatal("the second run didn't finish it")
				}
				if tmp, err := filepath.Glob(path + ".*.tmp"); err != nil || len(tmp) != 0 {
					t.Fatalf("left behind: %v %v", tmp, err)
				}
			})
		}
	}
}

// A process that read the plain file before another one sealed it must not write it back: the keys would be on the disk in the
// clear again, and nobody would know. The same the other way round.
func TestSealIsNotUndoneByAnOlderReader(t *testing.T) {
	awskmstest.Start(t)
	ctx := context.Background()
	path, _, secret := keyringWith(t)
	older, err := localfile.New(path)
	if err != nil {
		t.Fatal(err)
	}
	k, err := localfile.New(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Seal(ctx, "broker", kms(t, awskmstest.BrokerKey)); err != nil {
		t.Fatal(err)
	}
	if _, err := older.Rotate(ctx, "wsp_a", keywrap.PurposeMAC); !errors.Is(err, localfile.ErrSealChanged) {
		t.Fatalf("a change by a reader of the plain file: %v", err)
	}
	if b, err := os.ReadFile(path); err != nil || bytes.Contains(b, []byte(secret)) {
		t.Fatalf("the keys are in the clear again (%v)", err)
	}
	if older, err = localfile.Open(ctx, path, "broker", findKMS); err != nil {
		t.Fatal(err)
	}
	if err := k.Unseal(); err != nil {
		t.Fatal(err)
	}
	if _, err := older.Rotate(ctx, "wsp_a", keywrap.PurposeMAC); !errors.Is(err, localfile.ErrSealChanged) {
		t.Fatalf("a change by a reader of the sealed file: %v", err)
	}
}

// anyKMS seals without binding anything, so that what the file itself binds shows.
type anyKMS struct{ seen *[]map[string]string }

func (anyKMS) Backend() string { return "any" }
func (anyKMS) KeyID() string   { return "key-1" }
func (a anyKMS) Encrypt(_ context.Context, b []byte, c map[string]string) ([]byte, error) {
	*a.seen = append(*a.seen, c)
	return bytes.Clone(b), nil
}
func (anyKMS) Decrypt(_ context.Context, b []byte, _ map[string]string) ([]byte, error) {
	return bytes.Clone(b), nil
}

// The content belongs to the service, the key and the file that its header names, and the service is told the file too: a data key
// of one file doesn't open another.
func TestSealIsBoundToItsHeader(t *testing.T) {
	ctx := context.Background()
	var seen []map[string]string
	by := anyKMS{&seen}
	find := func(string, string) (localfile.Sealer, error) { return by, nil }
	path, _, _ := keyringWith(t)
	k, err := localfile.New(path)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := k.Seal(ctx, "broker", by); err != nil {
			t.Fatal(err)
		}
	}
	id := seen[1]["kelso:keyring"]
	if id == "" || id == seen[0]["kelso:keyring"] || seen[1]["kelso:role"] != "broker" {
		t.Fatalf("the service was told %v", seen)
	}
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{{"", ""}, {`"any"`, `"other"`}, {`"key-1"`, `"key-2"`}, {id, seen[0]["kelso:keyring"]}} {
		b := bytes.Replace(good, []byte(c[0]), []byte(c[1]), 1)
		if err := os.WriteFile(path, b, 0o600); err != nil { //nolint:gosec // G703: the folder of this test
			t.Fatal(err)
		}
		if _, err := localfile.Open(ctx, path, "broker", find); (err == nil) != (c[0] == "") {
			t.Errorf("%s instead of %s: %v", c[1], c[0], err)
		}
	}
}

// Another program's file, a changed one, and a key that this machine may not open with.
func TestSealRefusals(t *testing.T) {
	f := awskmstest.Start(t)
	ctx := context.Background()
	path, w, _ := keyringWith(t)
	k, err := localfile.New(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Seal(ctx, "broker", kms(t, awskmstest.EncryptOnlyKey)); err == nil {
		t.Fatal("sealed with a key that can't open it again")
	}
	if k, err = localfile.New(path); err != nil { // still plain
		t.Fatal(err)
	}
	opens(t, k, w)
	if err := k.Seal(ctx, "broker", kms(t, awskmstest.BrokerKey)); err != nil {
		t.Fatal(err)
	}
	before := len(f.Calls())
	if _, err := localfile.Open(ctx, path, "gateway", findKMS); !errors.Is(err, localfile.ErrOtherRole) || len(f.Calls()) != before {
		t.Fatalf("the gateway opened the broker's file, or asked KMS: %v", err)
	}
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The name of the role is bound, not only compared.
	for what, b := range map[string][]byte{
		"role":    bytes.Replace(good, []byte(`"role": "broker"`), []byte(`"role": "gateway"`), 1),
		"content": flip(t, good, `"content": "`),
		"key":     flip(t, good, `"data_key": "`),
		"field":   bytes.Replace(good, []byte(`"role"`), []byte(`"more": 1, "role"`), 1),
	} {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		role := "broker"
		if what == "role" {
			role = "gateway"
		}
		if _, err := localfile.Open(ctx, path, role, findKMS); err == nil {
			t.Errorf("opened a file with a changed %s", what)
		}
	}
}

func flip(t *testing.T, b []byte, after string) []byte {
	t.Helper()
	i := bytes.Index(b, []byte(after))
	if i < 0 {
		t.Fatalf("no %s in the file", after)
	}
	b = bytes.Clone(b)
	i += len(after) + 30
	if b[i] == 'A' {
		b[i] = 'B'
	} else {
		b[i] = 'A'
	}
	return b
}

// An export's content makes a sealed keyring at once, without a plain file on the way, and never replaces one.
func TestCreateFromContent(t *testing.T) {
	awskmstest.Start(t)
	ctx := context.Background()
	path, w, secret := keyringWith(t)
	k, err := localfile.New(path)
	if err != nil {
		t.Fatal(err)
	}
	content, err := k.Content()
	if err != nil {
		t.Fatal(err)
	}
	to := filepath.Join(t.TempDir(), "keyring")
	if err := localfile.CreateFrom(ctx, to, content, "gateway", kms(t, awskmstest.GatewayKey)); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(to); err != nil || bytes.Contains(b, []byte(secret)) {
		t.Fatalf("a key in the clear (%v)", err)
	}
	if k, err = localfile.Open(ctx, to, "gateway", findKMS); err != nil {
		t.Fatal(err)
	}
	opens(t, k, w)
	if err := localfile.CreateFrom(ctx, to, content, "", nil); !errors.Is(err, localfile.ErrExists) {
		t.Fatalf("over an existing keyring: %v", err)
	}
	if err := localfile.CreateFrom(ctx, to+"2", []byte("{}"), "", nil); err == nil {
		t.Fatal("took a content that is no keyring")
	}
}
