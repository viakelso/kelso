package rootkey_test

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/keywrap/rootkey"
	"viakelso.com/kelso/pkg/keywrap/rootkey/roottest"
)

func newKeyring(t *testing.T) rootkey.Root {
	t.Helper()
	p := filepath.Join(t.TempDir(), "keyring.json")
	if err := localfile.Create(p); err != nil {
		t.Fatal(err)
	}
	kr, err := localfile.New(p)
	if err != nil {
		t.Fatal(err)
	}
	return rootkey.FromKeyring(kr)
}

func TestKeyringConformance(t *testing.T) { roottest.Run(t, newKeyring) }

func TestRemoteConformance(t *testing.T) {
	roottest.Run(t, func(*testing.T) rootkey.Root { return rootkey.FromClient(&fakeKMS{}) })
}

func TestKeyringCurrentBeforeRotate(t *testing.T) {
	if _, err := newKeyring(t).Current(context.Background()); !errors.Is(err, rootkey.ErrNotFound) {
		t.Fatalf("Current on an empty keyring = %v; want ErrNotFound", err)
	}
}

// fakeKMS is a remote KMS in memory, shaped like Google Cloud KMS: numbered versions, one primary.
type fakeKMS struct {
	mu   sync.Mutex
	keys [][]byte // version n is keys[n-1]
}

func (f *fakeKMS) Backend() string { return "fakekms" }
func (f *fakeKMS) KeyID() string   { return "projects/p/locations/l/keyRings/r/cryptoKeys/root" }

func (f *fakeKMS) PrimaryVersion(context.Context) (uint32, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.keys) == 0 {
		return 0, rootkey.ErrNotFound
	}
	return uint32(len(f.keys)), nil
}

func (f *fakeKMS) RotateKey(context.Context) (uint32, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return 0, err
	}
	f.keys = append(f.keys, k)
	return uint32(len(f.keys)), nil
}

func (f *fakeKMS) gcm(v uint32) (cipher.AEAD, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if v == 0 || int(v) > len(f.keys) {
		return nil, fmt.Errorf("no version %d", v)
	}
	b, err := aes.NewCipher(f.keys[v-1])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func (f *fakeKMS) Encrypt(_ context.Context, v uint32, p, aad []byte) ([]byte, error) {
	g, err := f.gcm(v)
	if err != nil {
		return nil, err
	}
	n := make([]byte, g.NonceSize())
	if _, err := rand.Read(n); err != nil {
		return nil, err
	}
	return g.Seal(n, n, p, aad), nil
}

func (f *fakeKMS) Decrypt(_ context.Context, v uint32, c, aad []byte) ([]byte, error) {
	g, err := f.gcm(v)
	if err != nil {
		return nil, err
	}
	if len(c) < g.NonceSize() {
		return nil, errors.New("short")
	}
	return g.Open(nil, c[:g.NonceSize()], c[g.NonceSize():], aad)
}
