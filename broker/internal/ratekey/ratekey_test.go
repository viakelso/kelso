package ratekey_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"testing"

	"viakelso.com/kelso/broker/internal/ratekey"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/keywrap/localfile"
)

// prober answers with the account a test gave the token.
type prober map[string]string

func (p prober) Probe(_ context.Context, r state.ProbeRequest) (state.Account, error) {
	return state.Account{ID: p[string(r.Credential.SecretUnsent())]}, nil
}

type broker struct {
	t      *testing.T
	prober prober
	state  *state.State
	n      int
}

func newBroker(t *testing.T) *broker {
	t.Helper()
	ctx, dir := context.Background(), t.TempDir()
	keyring := filepath.Join(dir, "keyring")
	if err := localfile.Create(keyring); err != nil {
		t.Fatal(err)
	}
	kr, err := localfile.New(keyring)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: kr,
		Workspace: "wsp_01J8ZQ4W7N3E5R6T7Y8U9V0W1X", BrokerGroup: "bg_01J8ZQ4W7N3E5R6T7Y8U9V0W1X"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b := &broker{t: t, prober: prober{}}
	kid := grant.BrokerID(pub)
	if b.state, err = state.New(ctx, state.Config{Store: st, Manifests: ms, Workspace: st.Workspace(), BrokerID: kid,
		Prober: b.prober, Signer: cose.Ed25519Signer{Kid: kid, Priv: priv}}); err != nil {
		t.Fatal(err)
	}
	return b
}

// connect adds a connection. app is the id Slack's sign-in answer named, "" for a pasted token.
func (b *broker) connect(connector, account, app string) string {
	b.t.Helper()
	rec, err := b.state.LocalAddConnection(context.Background(), state.LocalConnection{Connector: connector, Major: 1,
		AllowSharedAccount: true})
	if err != nil {
		b.t.Fatal(err)
	}
	b.credential(rec.ID, account, app)
	return rec.ID
}

func (b *broker) credential(con, account, app string) {
	b.t.Helper()
	b.n++
	token := canary.GitHubPAT("rate-key-" + string(rune('a'+b.n)))
	b.prober[token] = account
	c := state.Commit{Connection: con, Slot: brokerlocal.SlotDefault, Kind: store.KindToken, Secret: []byte(token)}
	if app != "" {
		c.Kind, c.App = store.KindOAuth2, &store.App{Client: "client-of-" + app, ID: app}
	}
	if _, err := b.state.LocalSetCredential(context.Background(), c); err != nil {
		b.t.Fatal(err)
	}
}

// stream stores a new token for the connection's stream and names it as the session that connects with it does.
func (b *broker) stream(con string) ratekey.Token {
	b.t.Helper()
	b.n++
	token := canary.GitHubPAT("rate-key-stream-" + string(rune('a'+b.n)))
	if _, err := b.state.LocalSetCredential(context.Background(), state.Commit{Connection: con, Slot: "stream",
		Kind: store.KindToken, Secret: []byte(token)}); err != nil {
		b.t.Fatal(err)
	}
	by := ratekey.Token{Slot: "stream"}
	if err := b.state.Store().View(func(tx *store.Tx) error {
		meta, ok, err := tx.CredentialMeta(con, by.Slot)
		if !ok {
			b.t.Fatal("no stream token stored")
		}
		by.Fingerprint = meta.Fingerprint
		return err
	}); err != nil {
		b.t.Fatal(err)
	}
	return by
}

// Slack counts an app's requests in each workspace. The app comes from the sign-in, or from the stream for a pasted
// token; a connection whose app nobody named shares no limit, only the place.
func TestSlackKeys(t *testing.T) {
	b, ctx := newBroker(t), context.Background()
	k := ratekey.New(b.state)
	bot := b.connect("slack", "T1:U1", "A1")
	person := b.connect("slack", "T1:U2", "A1")
	elsewhere := b.connect("slack", "T2:U3", "A1")
	otherApp := b.connect("slack", "T1:U4", "A2")
	pasted := b.connect("slack", "T1:U5", "")

	want := k.Of(ctx, bot)
	if !want.App || want.Limit == "" || want.Place == "" || k.Of(ctx, person) != want {
		t.Errorf("one app in one workspace: %+v and %+v", want, k.Of(ctx, person))
	}
	if got := k.Of(ctx, elsewhere); got.Limit == "" || got.Limit == want.Limit || got.Place == want.Place {
		t.Errorf("the app in another workspace: %+v beside %+v", got, want)
	}
	if got := k.Of(ctx, otherApp); got.Limit == "" || got.Limit == want.Limit || got.Place != want.Place {
		t.Errorf("another app in the workspace: %+v beside %+v", got, want)
	}
	if got := k.Of(ctx, pasted); got.Limit != "" || got.Place != want.Place {
		t.Errorf("an app nobody named: %+v", got)
	}
	first := b.stream(pasted)
	k.StreamApp(pasted, first, "A1")
	if got := k.Of(ctx, pasted); got != want {
		t.Errorf("after the stream named the app: %+v, want %+v", got, want)
	}
	// The app is the stream token's: another token for the calls changes nothing, another one for the stream does. A stream
	// that connected with the token before says nothing about the new one.
	b.credential(pasted, "T1:U5", "")
	if got := k.Of(ctx, pasted); got != want {
		t.Errorf("after a new token for the calls: %+v, want %+v", got, want)
	}
	second := b.stream(pasted)
	if got := k.Of(ctx, pasted); got.Limit != "" {
		t.Errorf("a new stream token counts with the old one's app: %+v", got)
	}
	k.StreamApp(pasted, first, "A1")
	if got := k.Of(ctx, pasted); got.Limit != "" {
		t.Errorf("the old stream token's app counts for the new one: %+v", got)
	}
	k.StreamApp(pasted, second, "A2")
	if got := k.Of(ctx, pasted); got != k.Of(ctx, otherApp) {
		t.Errorf("after the new stream named its app: %+v", got)
	}
	// The sign-in speaks for the credential that calls carry; the stream has a token of its own.
	k.StreamApp(otherApp, b.stream(otherApp), "A1")
	if got := k.Of(ctx, otherApp); got.Limit == want.Limit {
		t.Error("the stream's app stood in for the sign-in's")
	}
	// A new sign-in with another app counts at once, and a pasted token names none.
	b.credential(person, "T1:U2", "A2")
	if got := k.Of(ctx, person); got != k.Of(ctx, otherApp) {
		t.Errorf("after signing in with another app: %+v", got)
	}
	b.credential(person, "T1:U2", "")
	if got := k.Of(ctx, person); got.Limit != "" {
		t.Errorf("after a pasted token took its place: %+v", got)
	}
	// Beside a stream, the app it named while the sign-in was there counts at once.
	b.credential(otherApp, "T1:U4", "")
	if got := k.Of(ctx, otherApp); got != want {
		t.Errorf("after a pasted token took the sign-in's place beside a stream: %+v, want %+v", got, want)
	}
}

// GitHub counts a user's requests together, whatever token they carry. Without a known account nothing is shared.
func TestGitHubKeys(t *testing.T) {
	b, ctx := newBroker(t), context.Background()
	k := ratekey.New(b.state)
	pasted, app, other := b.connect("github", "1001", ""), b.connect("github", "1001", "A1"), b.connect("github", "1002", "")
	want := k.Of(ctx, pasted)
	if want.App || want.Limit == "" || want.Place != "" || k.Of(ctx, app) != want {
		t.Errorf("two tokens of one user: %+v and %+v", want, k.Of(ctx, app))
	}
	if got := k.Of(ctx, other); got.Limit == "" || got.Limit == want.Limit {
		t.Errorf("another user: %+v beside %+v", got, want)
	}
	rec, err := b.state.LocalAddConnection(ctx, state.LocalConnection{Connector: "github", Major: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, con := range []string{rec.ID, "con_unknown", b.connect("notion", "w1:p1", "")} {
		if got := k.Of(ctx, con); got != (ratekey.Key{}) {
			t.Errorf("%s shares %+v", con, got)
		}
	}
}
