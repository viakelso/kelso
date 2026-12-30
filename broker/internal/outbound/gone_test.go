package outbound_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/broker/internal/oauth"
	"viakelso.com/kelso/broker/internal/state"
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
