package admin_test

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

// Slack adds what a person granted the app before to every new token, so a choice to read only is kept by the ceiling.
func TestConnectPortKeepsAReadOnlyChoice(t *testing.T) {
	for _, c := range []struct {
		authorization, access string
		granted               []string
		wider                 bool
	}{
		{"oauth_user_read", brokerlocal.AccessRead, []string{"im:read"}, false},
		{"oauth_user_read", brokerlocal.AccessRead, []string{"im:read", "chat:write"}, true},
		{"oauth_user", brokerlocal.AccessReadWrite, []string{"im:read", "chat:write"}, false},
	} {
		w := newPortWorldFor(t, "slack", c.authorization)
		var ceiling struct {
			Access string
			Roots  []string `json:"root_principals"`
		}
		w.q(func(q *store.Queries) error {
			rows, err := q.ConnectionGet(w.ctx, string(w.wsp), string(w.binding.Connection))
			if err != nil || len(rows) != 1 {
				t.Fatalf("%d connections: %v", len(rows), err)
			}
			return json.Unmarshal(rows[0].RequestedCeiling, &ceiling)
		})
		if ceiling.Access != c.access {
			t.Errorf("%s: the session is created with %q access, want %q", c.authorization, ceiling.Access, c.access)
		}
		if !slices.Equal(ceiling.Roots, []string{string(w.binding.Owner)}) {
			t.Errorf("%s: the personal connection is for %v, not for its owner", c.authorization, ceiling.Roots)
		}
		if err := storetest.Exec(t, w.db, `UPDATE connect_sessions SET state = 'started', action = 'stage', generation = '1' WHERE workspace_id = $1 AND id = $2`, string(w.wsp), w.binding.Session); err != nil {
			t.Fatal(err)
		}
		w.broker.result = &brokerv1.StagingResult{Session: w.binding.Session, Generation: 1, Status: "staged", Connection: string(w.binding.Connection),
			Account: &brokerv1.StagingAccount{Id: "U1", Label: "Ann\u202e", Scopes: c.granted}}
		got, err := w.port.Action(w.ctx, w.wsp, managed.StagingAction{Op: grant.OpStagingStage, Binding: w.binding, Generation: 1, State: "s", Code: "c"})
		if err != nil {
			t.Fatal(err)
		}
		if got.Wider != c.wider {
			t.Errorf("%s with %v: wider rights reported: %v", c.authorization, c.granted, got.Wider)
		}
		if got.Account.Label != "Ann" {
			t.Errorf("the account's name keeps characters that change how the page reads: %q", got.Account.Label)
		}
	}
}

func TestConnectPortNamesTheService(t *testing.T) {
	w := newPortWorld(t)
	for connector, want := range map[string]string{"github": "GitHub", "slack": "Slack", "google": "Google", "another": "another"} {
		if got := w.port.Service(connector); got != want {
			t.Errorf("%s is called %q, want %q", connector, got, want)
		}
	}
}

// A callback arrives on the gateway's one public address: the state alone leads to the workspace and its session.
func TestConnectSessionOfAState(t *testing.T) {
	w := newPortWorld(t)
	secret := canary.New("connect-session-state")
	state := func(connection core.ConnectionID) string {
		return string(w.binding.Broker) + "." + string(connection) + "." + secret
	}
	cfg := w.cfg
	cfg.Workspace = core.WorkspaceID(ids.New(ids.PrefixWorkspace))
	cfg.OAuthWorkspace = func(context.Context, core.BrokerID) (core.WorkspaceID, error) { return w.wsp, nil }
	home, err := admin.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for what, a := range map[string]*admin.Admin{"its own workspace": w.admin, "the home workspace": home} {
		wsp, id, err := a.ConnectSessionOf(w.ctx, state(w.binding.Connection))
		if err != nil || wsp != w.wsp || id != w.binding.Session {
			t.Errorf("from %s: %s %s %v", what, wsp, id, err)
		}
	}
	ordinary := w.create("work", "read-only", nil)
	for what, st := range map[string]string{"no state": "", "not one of kelso's": "abc", "an unknown connection": state(core.ConnectionID(ids.New(ids.PrefixConnection))),
		"an ordinary connection": state(core.ConnectionID(ordinary.Id))} {
		if _, id, err := w.admin.ConnectSessionOf(w.ctx, st); err != nil || id != "" {
			t.Errorf("%s: session %q, %v", what, id, err)
		}
	}
}

// What the pool's host lets new accounts do is known only from a report that says so, in a word this gateway knows.
func TestConnectPortKeepsWhatNewAccountsMay(t *testing.T) {
	w := newPortWorld(t)
	if got, err := w.port.Offers(w.ctx, w.wsp); err != nil || got.Known || got.NewAccounts != "" {
		t.Errorf("before a report: %+v %v", got, err)
	}
	row := `{"connector":"github","major":1,"authorization":"oauth_app","app":"shared","method":"oauth2"}`
	for raw, want := range map[string]string{`{"offers":[` + row + `]}`: "", `{"offers":[` + row + `],"newAccounts":"read_only"}`: managed.NewAccountsReadOnly,
		`{"offers":[` + row + `],"newAccounts":"changes_allowed"}`: managed.NewAccountsChanges, `{"offers":[` + row + `],"newAccounts":"everything"}`: ""} {
		if err := storetest.Exec(t, w.db, `INSERT INTO broker_consents (workspace_id, broker_id, run, number, sign_ins) SELECT workspace_id, id, runs, 1, $3::jsonb FROM brokers WHERE workspace_id = $1 AND id = $2
			ON CONFLICT (workspace_id, broker_id) DO UPDATE SET sign_ins = excluded.sign_ins`, string(w.wsp), string(w.broker.brk), raw); err != nil {
			t.Fatal(err)
		}
		if got, err := w.port.Offers(w.ctx, w.wsp); err != nil || !got.Known || len(got.List) != 1 || got.NewAccounts != want {
			t.Errorf("%s: %+v %v", raw, got, err)
		}
	}
}

// A connection says how its account was signed in, which signing in again keeps.
func TestManagedConnectionSaysItsSignIn(t *testing.T) {
	w := newWorld(t)
	id := w.ofUser("a", "u-1")
	if v := w.managed(id); v.SignIn != "" || v.SignInReported {
		t.Errorf("without the broker's word: %q", v.SignIn)
	}
	w.broker.mgmt.Credentials = map[string][]tunnelhub.CredentialSlot{string(id): {{Slot: "other", Variant: "oauth_app"}, {Slot: brokerlocal.SlotDefault, Variant: "oauth_user"}}}
	if v := w.managed(id); v.SignIn != "oauth_user" || !v.SignInReported {
		t.Errorf("%q", v.SignIn)
	}
	w.broker.mgmt.Credentials = map[string][]tunnelhub.CredentialSlot{string(id): {{Slot: brokerlocal.SlotDefault, Kind: "token"}}}
	if v := w.managed(id); v.SignIn != "" || !v.SignInReported {
		t.Errorf("a pasted token: %q, reported %v", v.SignIn, v.SignInReported)
	}
	// Where there is one way to paste a token, that was it, and signing in again keeps it.
	for connector, way := range map[string]string{"gitlab": "token", "mattermost": "token", "telegram": "bot_token"} {
		if err := storetest.Exec(t, w.db, `UPDATE connections SET connector = $1 WHERE workspace_id = $2 AND id = $3`, connector, string(w.wsp), string(id)); err != nil {
			t.Fatal(err)
		}
		if v := w.managed(id); v.SignIn != way || !v.SignInReported {
			t.Errorf("a token pasted for %s: %q, reported %v", connector, v.SignIn, v.SignInReported)
		}
	}
	w.broker.mgmt.Credentials = map[string][]tunnelhub.CredentialSlot{string(id): {{Slot: "mcp", Kind: "oauth2", Variant: "oauth_user"}}}
	if v := w.managed(id); v.SignIn != "" || v.SignInReported {
		t.Errorf("another slot's sign-in: %q, reported %v", v.SignIn, v.SignInReported)
	}
}
