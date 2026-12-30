package state_test

import (
	"context"
	"encoding/json"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// steadyBy gives the github test manifest another rule for account ids.
func steadyBy(t *testing.T, rule string) func(*state.Config) {
	t.Helper()
	m, err := fakes.Manifest(fakes.ServiceGitHub)
	if err != nil {
		t.Fatal(err)
	}
	m.Account.Steady = rule
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	ms, err := state.NewManifests([]state.ManifestSource{{JSON: b}})
	if err != nil {
		t.Fatal(err)
	}
	return func(c *state.Config) { c.Manifests = ms }
}

func word(b *bool) string {
	switch {
	case b == nil:
		return "nothing"
	case *b:
		return "steady"
	}
	return "not steady"
}

// The gateway can't see how a connection is pinned or signed in, so the broker tells it whether the account id is the
// account's own: in the answer to a credential action and in every report. A wrong "steady" would let an app keep data under
// an id that changes, or that somebody else gets.
func TestTheBrokerSaysWhetherAnIDIsSteady(t *testing.T) {
	ctx := context.Background()
	secret := canary.New("steady")
	add := func(t *testing.T, e *env) string {
		t.Helper()
		rec, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "github", Major: 1, Ceiling: ptr(wide())})
		if err != nil {
			t.Fatal(err)
		}
		return rec.ID
	}
	commit := func(t *testing.T, e *env, con, kind string) {
		t.Helper()
		if _, err := e.st.CommitCredential(ctx, state.Commit{Connection: con, Slot: "default", Kind: kind,
			Secret: []byte(secret), Source: state.SourceLocal}); err != nil {
			t.Fatal(err)
		}
	}
	// says is the word of the report, and of a check's answer, for the account the connection has.
	says := func(t *testing.T, e *env, con, step, account, want string) {
		t.Helper()
		var found bool
		for _, c := range report(t, e).GetCredentials() {
			if c.GetConnectionId() != con || c.GetSlot() != brokerlocal.SlotDefault {
				continue
			}
			found = true
			if got := word(c.AccountIdSteady); got != want || want != "nothing" && c.GetAccountId() != account {
				t.Errorf("%s: the report says %s of %q, want %s of %q", step, got, c.GetAccountId(), want, account)
			}
		}
		if !found {
			t.Errorf("%s: no report of the credential", step)
		}
		answer := func(id string) string {
			return word(e.st.Result(con, state.Committed{Account: state.Account{ID: id}}).AccountIdSteady)
		}
		if got := answer(account); got != want {
			t.Errorf("%s: an answer says %s, want %s", step, got, want)
		}
		if got := answer("somebody else"); got != "nothing" { // the connection got another account meanwhile
			t.Errorf("%s: an answer about another account says %s", step, got)
		}
	}

	t.Run("stable_id", func(t *testing.T) {
		e := newEnv(t, steadyBy(t, manifest.SteadyStableID))
		con := add(t, e)
		e.prober.set(secret, "bot")
		commit(t, e, con, store.KindOAuth2)
		says(t, e, con, "pinned with the earlier id", "bot", "not steady")
		e.prober.set(secret, "space:person")
		e.prober.earlier = map[string]string{"space:person": "bot"}
		says(t, e, con, "before its next check", "bot", "not steady")
		if _, err := e.st.Check(ctx, con, "default"); err != nil {
			t.Fatal(err)
		}
		says(t, e, con, "after it", "space:person", "steady")
	})
	t.Run("an id the operator gave", func(t *testing.T) {
		e := newEnv(t, steadyBy(t, manifest.SteadyStableID))
		con := add(t, e)
		e.prober.set(secret, "bot")
		commit(t, e, con, store.KindOAuth2)
		if _, err := e.st.LocalEditConnection(ctx, con, state.LocalEdit{Account: ptr("typed")}); err != nil {
			t.Fatal(err)
		}
		says(t, e, con, "before a check", "typed", "nothing")
	})
	t.Run("sign_in", func(t *testing.T) {
		e := newEnv(t, steadyBy(t, manifest.SteadySignIn))
		con := add(t, e)
		e.prober.set(secret, "person")
		commit(t, e, con, store.KindToken)
		says(t, e, con, "a pasted token", "person", "nothing")
		commit(t, e, con, store.KindOAuth2)
		says(t, e, con, "a sign-in", "person", "steady")
		commit(t, e, con, store.KindToken)
		says(t, e, con, "a pasted token again", "person", "nothing")
	})
	t.Run("the gateway knows by itself", func(t *testing.T) {
		e := newEnv(t, steadyBy(t, manifest.SteadyAlways))
		con := add(t, e)
		e.prober.set(secret, "person")
		commit(t, e, con, store.KindOAuth2)
		says(t, e, con, "always", "person", "nothing")
	})
}

// The answer to a credential action has the word too, or a new connection would come without it until the next report.
func TestACheckAnswersWhetherTheIDIsSteady(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, steadyBy(t, manifest.SteadySignIn))
	rec, err := e.st.LocalAddConnection(ctx, state.LocalConnection{Connector: "github", Major: 1, Ceiling: ptr(wide())})
	if err != nil {
		t.Fatal(err)
	}
	secret := canary.New("steady")
	e.prober.set(secret, "person")
	if _, err := e.st.CommitCredential(ctx, state.Commit{Connection: rec.ID, Slot: "default", Kind: store.KindOAuth2,
		Secret: []byte(secret), Source: state.SourceLocal}); err != nil {
		t.Fatal(err)
	}
	r, err := e.st.ExecCredential(ctx, grant.Grant{Con: rec.ID, Act: grant.Action{K: grant.ActionCredential, Op: state.OpCheck, Slot: "default"}},
		&brokerv1.CredentialAction{Op: state.OpCheck, Slot: "default"})
	if err != nil || word(r.AccountIdSteady) != "steady" {
		t.Errorf("the answer says %s, %v", word(r.AccountIdSteady), err)
	}
}
