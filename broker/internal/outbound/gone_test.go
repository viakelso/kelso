package outbound_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/broker/internal/oauth"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

// withoutOAuth is the test manifests and a major 2 of the github connector that takes no OAuth sign-in, so an upgrade to
// it drops the app slot.
func withoutOAuth(t *testing.T) *state.Manifests {
	t.Helper()
	var src []state.ManifestSource
	for _, v := range []string{"", "2.0.0"} {
		m, err := fakes.Manifest("github")
		if err != nil {
			t.Fatal(err)
		}
		if v != "" {
			m.Version = v
			m.Auth.Variants = slices.DeleteFunc(m.Auth.Variants, func(v manifest.AuthVariant) bool { return v.Kind == manifest.AuthOAuth2 })
		}
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		src = append(src, state.ManifestSource{JSON: b})
	}
	ms, err := state.NewManifests(src)
	if err != nil {
		t.Fatal(err)
	}
	return ms
}

// However a credential goes, no copy of it may wait in memory for the next use of its connection, which may never come.
// Nothing but the constructors connects the cache with the store here, as in the broker.
func TestNoCopyOutlivesItsCredential(t *testing.T) {
	for _, tc := range []struct {
		name, slot string
		take       func(w *world, con string) error
	}{
		{"replaced by a sign-in", brokerlocal.SlotDefault, func(w *world, con string) error { w.connectOAuth(con); return nil }},
		{"replaced on the host", brokerlocal.SlotDefault, func(w *world, con string) error { _, err := w.token(con, fakes.GitHubToken); return err }},
		{"destroyed", brokerlocal.SlotDefault, func(w *world, con string) error { w.destroy(con, 100); return nil }},
		{"deleted", brokerlocal.SlotDefault, func(w *world, con string) error {
			return w.state.LocalDeleteCredential(w.ctx, con, brokerlocal.SlotDefault)
		}},
		{"connection deleted", brokerlocal.SlotApp, func(w *world, con string) error { return w.state.LocalDeleteConnection(w.ctx, con) }},
		{"slot dropped by an upgrade", brokerlocal.SlotApp, func(w *world, con string) error {
			_, err := w.state.LocalUpgradeConnection(w.ctx, con, 2, nil)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorldStore(t, withoutOAuth(t), nil, true)
			con := w.connection("github", false)
			w.app(con, fakes.GitHubClient)
			w.connectOAuth(con)
			for _, v := range w.out.ConnectionSecrets(w.ctx, con) {
				clear(v)
			}
			cached := w.out.CachedSecrets(con, tc.slot)
			if len(cached) == 0 || bytes.Equal(cached[0], make([]byte, len(cached[0]))) {
				t.Fatal("nothing was cached")
			}
			if err := tc.take(w, con); err != nil {
				t.Fatal(err)
			}
			for _, v := range cached {
				if !bytes.Equal(v, make([]byte, len(v))) {
					t.Fatal("the old value is still in memory")
				}
			}
		})
	}
}

// A credential whose row can't be read any more goes like any other: its row, and the copy made while it could be read.
func TestUnreadableCredentialGoesWithItsCopy(t *testing.T) {
	for name, take := range map[string]func(w *world, con string) error{
		"connection deleted": func(w *world, con string) error { return w.state.LocalDeleteConnection(w.ctx, con) },
		"slot dropped by an upgrade": func(w *world, con string) error {
			_, err := w.state.LocalUpgradeConnection(w.ctx, con, 2, nil)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorldStore(t, withoutOAuth(t), nil, true)
			con := w.connection("github", false)
			w.app(con, fakes.GitHubClient)
			w.connectOAuth(con)
			for _, v := range w.out.ConnectionSecrets(w.ctx, con) {
				clear(v)
			}
			cached := w.out.CachedSecrets(con, brokerlocal.SlotApp)
			if len(cached) == 0 || bytes.Equal(cached[0], make([]byte, len(cached[0]))) {
				t.Fatal("nothing was cached")
			}
			damageRow(t, w.st.Path(), con, brokerlocal.SlotApp)
			if _, err := w.st.Credential(w.ctx, con, brokerlocal.SlotApp); !errors.Is(err, store.ErrCorrupt) {
				t.Fatalf("%v, want a damaged row", err)
			}
			if err := take(w, con); err != nil {
				t.Fatal(err)
			}
			if _, err := w.st.Credential(w.ctx, con, brokerlocal.SlotApp); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("%v, want no row", err)
			}
			for _, v := range cached {
				if !bytes.Equal(v, make([]byte, len(v))) {
					t.Fatal("the old value is still in memory")
				}
			}
		})
	}
}

// damageRow spoils a credential's row in the file of the open store, which reads through a shared mapping of it. A leaf
// page has the key and right after it the value: a map, and that of a sign-in's number has few fields.
func damageRow(t *testing.T, path, con, slot string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	key, n := []byte(con+"\x00"+slot), 0
	for at := 0; ; {
		i := bytes.Index(b[at:], key)
		if i < 0 {
			break
		}
		at += i + len(key)
		if at < len(b) && b[at] > 0xa8 && b[at] < 0xb8 {
			if _, err := f.WriteAt([]byte{0}, int64(at)); err != nil {
				t.Fatal(err)
			}
			n++
		}
	}
	if n == 0 {
		t.Fatal("no such row in the file")
	}
}

// A service can write anything into its error code, the refresh token too. The refusal is remembered and shown.
func TestRefusedRenewalKeepsNothingOfTheAnswer(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	w.app(con, fakes.GitHubClient)
	w.connectOAuth(con)
	cur, err := w.st.Credential(w.ctx, con, brokerlocal.SlotDefault)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := oauth.DecodeTokens(cur.SecretUnsent())
	if err != nil {
		t.Fatal(err)
	}
	echo := string(tok.Refresh)
	if echo == "" || len(echo) > 64 {
		echo = canary.New("echo")
	}
	w.env.Inject(fakes.HostOAuth, fakes.Fault{Status: http.StatusBadRequest, Body: fmt.Sprintf(`{"error":%q}`, echo)})
	_, err = w.oauth.Refresh(w.ctx, con, brokerlocal.SlotDefault, cur.Version)
	var rr *state.RenewRefused
	if !errors.As(err, &rr) {
		t.Fatalf("%v, want a refused renewal", err)
	}
	for e := err; e != nil; e = errors.Unwrap(e) {
		if strings.Contains(fmt.Sprintf("%+v %#v", e, e), echo) {
			t.Fatalf("%T repeats what the service wrote", e)
		}
	}
}
