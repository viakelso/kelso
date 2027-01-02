package state_test

import (
	"context"
	"strings"
	"testing"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

const credentialMoved = grant.RefusalCredentialMoved

func (e *env) ghesWithToken(t *testing.T, secret string) string {
	t.Helper()
	e.prober.set(secret, "1")
	rec, err := e.st.LocalAddConnection(context.Background(), state.LocalConnection{Connector: "ghes", Major: 1,
		Config: map[string]string{"host": "git.example.org"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.LocalSetCredential(context.Background(), state.Commit{Connection: rec.ID, Slot: brokerlocal.SlotDefault,
		Kind: store.KindToken, Secret: []byte(secret)}); err != nil {
		t.Fatal(err)
	}
	return rec.ID
}

// A connector update can change where a stored token goes. A new path on a server it was entered for keeps it; a new
// server ends its use until it is entered again; a server that goes away takes nothing from it.
func TestConnectorUpdateAndPastedToken(t *testing.T) {
	const root, extra = "https://{config.host}/api/v3/", "https://extra.example.net/"
	ctx := context.Background()
	for name, tc := range map[string]struct {
		first, then []string
		want        string
	}{
		"another path":       {[]string{root}, []string{root, "https://{config.host}/api/graphql"}, ""},
		"another server":     {[]string{root}, []string{root, extra}, credentialMoved},
		"another port":       {[]string{root}, []string{root, "https://{config.host}:8443/api/v3/"}, credentialMoved},
		"one server is gone": {[]string{root, extra}, []string{root}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			fence := func(f []string) []byte {
				return newerGHES(t, func(m *manifest.Manifest) { m.Fence = map[string][]string{"default": f} })
			}
			e.upgraded(fence(tc.first))
			secret := canary.New("kept")
			con := e.ghesWithToken(t, secret)
			e.upgraded(fence(tc.then))
			expectOutcome(t, e.refresh(e.refreshed(con)), brokerlocal.OutcomeApplied, "")
			probes := e.prober.count()
			_, err := e.st.Check(ctx, con, brokerlocal.SlotDefault)
			if got := state.Code(err); got != tc.want {
				t.Fatalf("check: %v, want %q", err, tc.want)
			}
			if tc.want == "" {
				return
			}
			if n := e.prober.count() - probes; n != 0 {
				t.Errorf("%d probes with the token", n)
			}
			if _, err := e.st.LocalSetCredential(ctx, state.Commit{Connection: con, Slot: brokerlocal.SlotDefault,
				Kind: store.KindToken, Secret: []byte(secret)}); err != nil {
				t.Fatal(err)
			}
			if _, err := e.st.Check(ctx, con, brokerlocal.SlotDefault); err != nil {
				t.Errorf("after it was entered again: %v", err)
			}
		})
	}
}

// A credential stored by a broker that didn't record its servers gets those of the connection at the first start, once:
// it goes on working there, and later starts don't take it along to another server.
func TestCredentialStoredWithoutServers(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	secret := canary.New("older")
	con := e.ghesWithToken(t, secret)
	cur, err := e.store.Credential(ctx, con, brokerlocal.SlotDefault)
	if err != nil {
		t.Fatal(err)
	}
	cur.Servers = nil
	if _, err := e.store.CommitRotated(ctx, cur, cur.Version); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.Check(ctx, con, brokerlocal.SlotDefault); state.Code(err) != credentialMoved {
		t.Fatalf("a credential without recorded servers is used: %v", err)
	}
	e.upgraded(configManifest(t))
	if _, err := e.st.Check(ctx, con, brokerlocal.SlotDefault); err != nil {
		t.Fatalf("after the first start: %v", err)
	}
	if _, err := e.st.LocalEditConnection(ctx, con, state.LocalEdit{Config: map[string]string{"host": "other.example.org"}, Account: ptr("1")}); err != nil {
		t.Fatal(err)
	}
	e.upgraded(configManifest(t))
	_, err = e.st.Check(ctx, con, brokerlocal.SlotDefault)
	if state.Code(err) != credentialMoved || !strings.Contains(state.ReasonOf(err), "https://git.example.org") {
		t.Fatalf("after a move and another start: %v", err)
	}
}

// A sign-in's tokens have no recorded servers, so a config change that would take them to another host, port or file host
// is refused while they are stored; another setting is not.
func TestConfigChangeKeepsASignInOnItsServers(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.upgraded(newerGHES(t, func(m *manifest.Manifest) {
		m.Fence = map[string][]string{"default": {"https://{config.host}/api/", "imap://{config.host}:{config.port}"}}
		m.Files = &manifest.Files{Hosts: []manifest.FileHost{{ID: "f", Host: "{config.files}", Cred: manifest.CredInject, Note: "its own"}}}
		m.Config = nil
		for _, name := range []string{"host", "port", "files", "note"} {
			m.Config = append(m.Config, manifest.ConfigField{Name: name, Pattern: `^[a-z0-9.-]+$`})
		}
	}))
	config := func(change ...string) map[string]string {
		c := map[string]string{"host": "git.example.org", "port": "993", "files": "files.example.org", "note": "a"}
		if len(change) == 2 {
			c[change[0]] = change[1]
		}
		return c
	}
	rec, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "ghes", Major: 1, Config: config()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.CommitRotated(ctx, store.Credential{Connection: rec.ID, Slot: brokerlocal.SlotDefault, Kind: store.KindOAuth2,
		Secret: store.NewSecret([]byte(canary.New("sign-in")))}, 0); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ field, value, want string }{
		{"host", "other.example.org", brokerlocal.CodeInvalidObject},
		{"port", "1993", brokerlocal.CodeInvalidObject},
		{"files", "other.example.org", brokerlocal.CodeInvalidObject},
		{"note", "b", ""},
	} {
		if _, err := e.st.LocalEditConnection(ctx, rec.ID, state.LocalEdit{Config: config(tc.field, tc.value)}); state.Code(err) != tc.want {
			t.Errorf("another %s: %v, want %q", tc.field, err, tc.want)
		}
	}
	// Only a change that takes the pinned account to another instance needs the account named anew.
	if _, err := e.st.LocalEditConnection(ctx, rec.ID, state.LocalEdit{Account: ptr("1")}); err != nil {
		t.Fatal(err)
	}
	for field, want := range map[string]bool{"host": true, "files": false} {
		_, err := e.st.LocalEditConnection(ctx, rec.ID, state.LocalEdit{Config: config(field, "other.example.org")})
		why := state.ReasonOf(err)
		if !strings.Contains(why, "credential delete first") || strings.Contains(why, "--account ''") != want {
			t.Errorf("another %s: %q, want the account named: %v", field, why, want)
		}
	}
}
