package admin_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/hpke"
)

func (w *portWorld) at(state, action, generation string) {
	w.t.Helper()
	if err := storetest.Exec(w.t, w.db, `UPDATE connect_sessions SET state = $1, action = $2, generation = $3 WHERE workspace_id = $4 AND id = $5`, state, action, generation, string(w.wsp), w.binding.Session); err != nil {
		w.t.Fatal(err)
	}
}

func (w *portWorld) target(input *brokerv1.StagingInputResult) *brokerv1.StagingResult {
	return &brokerv1.StagingResult{Session: w.binding.Session, Generation: 3, Status: "begun", Connection: string(w.binding.Connection), DeadlineMs: w.clock.Now().Add(30 * time.Minute).UnixMilli(), Input: input}
}

// A service with servers of its own is proposed before the person has typed theirs: at the service's own, which its OAuth apps
// belong to, or at none.
func TestConnectPortProposesBeforeTheServerIsKnown(t *testing.T) {
	for _, tc := range []struct{ connector, way, host string }{{"gitlab", "oauth_app", "gitlab.com"}, {"gitlab", "token", "gitlab.com"}, {"mattermost", "token", brokerlocal.ServerNotChosen}, {"telegram", "bot_token", ""}} {
		t.Run(tc.connector+" "+tc.way, func(t *testing.T) {
			w := newPortWorldFor(t, tc.connector, tc.way)
			w.broker.sealed = true
			w.at("started", "begin", "0")
			a := managed.StagingAction{Op: grant.OpStagingBegin, Binding: w.binding}
			if tc.way != "oauth_app" {
				a.Input = &managed.StagingInput{Try: "first", Config: map[string]string{}}
				if tc.host != "" {
					a.Input.Config["host"] = "git.example.com"
				}
			}
			w.broker.refusal = "destination_not_admitted"
			_, _ = w.port.Action(w.ctx, w.wsp, a)
			if rec, ok := w.broker.records[string(w.binding.Connection)]; !ok || rec.Config["host"] != tc.host {
				t.Fatalf("proposed: %v, %v", ok, rec.Config)
			}
		})
	}
}

// A mailbox is proposed with no server and no login, and nothing else that its person didn't say.
func TestConnectPortProposesAMailboxBeforeItsServersAreKnown(t *testing.T) {
	w := newPortWorldFor(t, "mail", "password")
	w.broker.sealed, w.broker.refusal = true, "destination_not_admitted"
	w.at("started", "begin", "0")
	typed := map[string]string{"login": "anna@example.com", "imap_host": "imap.example.com"}
	_, _ = w.port.Action(w.ctx, w.wsp, managed.StagingAction{Op: grant.OpStagingBegin, Binding: w.binding, Input: &managed.StagingInput{Try: "first", Config: typed}})
	rec := w.broker.records[string(w.binding.Connection)]
	if want := map[string]string{"imap_host": brokerlocal.ServerNotChosen, "login": brokerlocal.ServerNotChosen}; !reflect.DeepEqual(rec.Config, want) {
		t.Errorf("proposed: %v", rec.Config)
	}
}

// The try goes to the broker as it is, and its answer comes back with what the browser seals for, and nothing that isn't about it.
func TestConnectPortTypedToken(t *testing.T) {
	w := newPortWorldFor(t, "gitlab", "token")
	w.at("started", "begin", "0")
	config := map[string]string{"host": "git.example.com"}
	begin := managed.StagingAction{Op: grant.OpStagingBegin, Binding: w.binding, Input: &managed.StagingInput{Try: "first", Config: config}}
	if _, err := w.port.Action(w.ctx, w.wsp, begin); err == nil || len(w.broker.actions) != 0 {
		t.Fatal("a broker that takes no sealed secret was asked")
	}
	w.broker.sealed = true
	number := bytes.Repeat([]byte{7}, hpke.NumberSize)
	answer := &brokerv1.StagingInputResult{Method: "sealed", TryId: "first", Config: config, Number: number, NumberDeadlineMs: w.clock.Now().Add(10 * time.Minute).UnixMilli(),
		Destination: []string{"fence default https://git.example.com/api/v4/"}, TriesLeft: 5, SameAccountUnverified: true}
	w.broker.result = w.target(answer)
	got, err := w.port.Action(w.ctx, w.wsp, begin)
	if err != nil {
		t.Fatal(err)
	}
	want := &managed.StagingInputResult{Try: "first", Number: number, NumberDeadline: time.UnixMilli(answer.NumberDeadlineMs), Destination: answer.Destination, TriesLeft: 5, Unverified: true}
	if got.Status != "begun" || got.Generation != 3 || !reflect.DeepEqual(got.Input, want) {
		t.Fatalf("%+v %+v", got, got.Input)
	}
	// A later try of the same session begins without a generation too, which the broker has given by now.
	w.at("started", "begin", "3")
	if _, err = w.port.Action(w.ctx, w.wsp, begin); err != nil {
		t.Error("a second begin:", err)
	}
	for name, change := range map[string]func(*brokerv1.StagingInputResult){
		"another try":    func(r *brokerv1.StagingInputResult) { r.TryId = "second" },
		"another server": func(r *brokerv1.StagingInputResult) { r.Config = map[string]string{"host": "evil.example.com"} },
		"another method": func(r *brokerv1.StagingInputResult) { r.Method = "" },
	} {
		other := &brokerv1.StagingInputResult{Method: "sealed", TryId: "first", Config: config, Number: number, Destination: answer.Destination}
		change(other)
		w.broker.result = w.target(other)
		if _, err = w.port.Action(w.ctx, w.wsp, begin); err == nil {
			t.Errorf("%s was taken for the answer", name)
		}
	}

	w.at("started", "stage", "3")
	stage := managed.StagingAction{Op: grant.OpStagingStage, Binding: w.binding, Generation: 3, Input: &managed.StagingInput{Try: "first", Config: config, Number: number, Sealed: bytes.Repeat([]byte{9}, 80)}}
	w.broker.result = w.target(&brokerv1.StagingInputResult{Method: "sealed", TryId: "first", Config: config, TriesLeft: 4})
	w.broker.result.Status, w.broker.result.Code, w.broker.result.FailureClass = "retry", "token_rejected", "rejected"
	if got, err = w.port.Action(w.ctx, w.wsp, stage); err != nil || got.Status != managed.StagingRetry || got.Code != "token_rejected" || got.Input.TriesLeft != 4 {
		t.Fatalf("%+v %v", got, err)
	}
	sent := w.broker.actions[len(w.broker.actions)-1]
	if in := sent.StagingInput; in.TryId != "first" || !bytes.Equal(in.Sealed, stage.Input.Sealed) || !bytes.Equal(in.Number, number) || in.Config["host"] != "git.example.com" {
		t.Errorf("the broker got %v", in)
	}
	if g := w.broker.grants[len(w.broker.grants)-1]; g.Act.SH != nil {
		t.Error("a sealed try carries an OAuth state")
	}

	// A refusal comes back only in the fixed words this gateway goes on from. Any other is no answer yet.
	for refusal, known := range map[string]bool{"entry_ended": true, "seal_mismatch": true, "input_invalid": true, "destination_not_admitted": true, "endpoint_unreachable": true,
		"server_changed": true, "access_ended": true, "staging_unsupported": true, "binding_mismatch": true, "rate_limited": false, "grant_expired": false, "anything else": false} {
		w.broker.refusal = refusal
		got, err = w.port.Action(w.ctx, w.wsp, stage)
		if (err == nil) != known || known && (got.Status != managed.StagingRefused || got.Code != refusal || got.Generation != 0) {
			t.Errorf("%s: %+v %v", refusal, got, err)
		}
	}
}

// An account that is connected stays at its server, which isn't asked for again.
func TestConnectPortKeepsTheServer(t *testing.T) {
	w := newPortWorldFor(t, "mattermost", "token")
	prepare := func(b managed.StagingBinding) (fixed map[string]string, err error) {
		b.Session, b.Connection = ids.New(ids.PrefixConnectSession), core.ConnectionID(ids.New(ids.PrefixConnection))
		w.q(func(q *store.Queries) error { fixed, err = w.port.Prepare(w.ctx, q, w.wsp, &b); return nil })
		return fixed, err
	}
	if fixed, err := prepare(w.binding); err != nil || fixed != nil {
		t.Errorf("a new account: %v %v", fixed, err)
	}
	if err := storetest.Exec(t, w.db, `UPDATE connections SET config = '{"host":"chat.example.com"}' WHERE workspace_id = $1 AND id = $2`, string(w.wsp), string(w.binding.Connection)); err != nil {
		t.Fatal(err)
	}
	again := w.binding
	again.Reconnect = w.binding.Connection
	if fixed, err := prepare(again); err != nil || !reflect.DeepEqual(fixed, map[string]string{"host": "chat.example.com"}) {
		t.Errorf("again: %v %v", fixed, err)
	}
	// A mailbox keeps its login too, and nothing that the page doesn't ask for is shown to it.
	if err := storetest.Exec(t, w.db, `UPDATE connections SET config = '{"login":"anna","imap_host":"imap.example.com","imap_port":"1993","from":"anna@example.com","folders":"INBOX"}' WHERE workspace_id = $1 AND id = $2`, string(w.wsp), string(w.binding.Connection)); err != nil {
		t.Fatal(err)
	}
	mailbox := again
	mailbox.Connector, mailbox.Authorization = "mail", "password"
	if fixed, err := prepare(mailbox); err != nil || !reflect.DeepEqual(fixed, map[string]string{"login": "anna", "imap_host": "imap.example.com", "imap_port": "1993", "from": "anna@example.com"}) {
		t.Errorf("a mailbox again: %v %v", fixed, err)
	}
	again.Reconnect = core.ConnectionID(ids.New(ids.PrefixConnection))
	_, err := prepare(again)
	if kelso.CodeOf(err) != problem.Conflict {
		t.Errorf("one that isn't there: %v", err)
	}
}

// The account is published once its record names the server that the person chose, and as one whose token was pasted.
func TestConnectPortPublishesATypedToken(t *testing.T) {
	w := newPortWorldFor(t, "mattermost", "token")
	w.broker.sealed, w.broker.refusal = true, "destination_not_admitted"
	w.at("started", "begin", "0")
	_, _ = w.port.Action(w.ctx, w.wsp, managed.StagingAction{Op: grant.OpStagingBegin, Binding: w.binding, Input: &managed.StagingInput{Try: "first", Config: map[string]string{"host": "chat.example.com"}}})
	rec := w.broker.records[string(w.binding.Connection)]
	publish := func(host string) error {
		rec.Config = map[string]string{"host": host}
		raw, err := brokerlocal.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(raw)
		if err = storetest.Exec(t, w.db, `UPDATE connections SET record = $1, record_digest = $2 WHERE workspace_id = $3 AND id = $4`, raw, digest[:], string(w.wsp), string(w.binding.Connection)); err != nil {
			t.Fatal(err)
		}
		return w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
			return w.port.Activated(w.ctx, q, w.wsp, w.binding, managed.StagingResult{Session: w.binding.Session, Generation: 3, Status: "activated", Connection: w.binding.Connection, Account: &managed.StagingAccount{ID: "u1", Label: "deploy"}})
		})
	}
	if err := publish(brokerlocal.ServerNotChosen); !errors.Is(err, managed.ErrUnreported) {
		t.Errorf("before the broker's report: %v", err)
	}
	if err := publish("chat.example.com"); err != nil {
		t.Fatal(err)
	}
	w.q(func(q *store.Queries) error {
		acts, err := q.ConnectionActivityList(w.ctx, string(w.wsp), []string{string(w.binding.Connection)})
		if err == nil && (len(acts) != 1 || acts[0].CredentialSource != "pasted") {
			t.Errorf("%+v", acts)
		}
		return err
	})
}

// The pool's report decides which ways there are, each in the method that it is here. Keys come only from the pool's own broker.
func TestConnectPortOffersTypedTokens(t *testing.T) {
	w := newPortWorldFor(t, "telegram", "bot_token")
	rows, _ := json.Marshal(map[string]any{"offers": []map[string]any{
		{"connector": "telegram", "major": 1, "authorization": "bot_token", "method": "sealed"},
		{"connector": "mattermost", "major": 1, "authorization": "token", "method": "sealed", "reason": "destination_not_admitted"},
		{"connector": "gitlab", "major": 1, "authorization": "token", "method": "oauth2", "app": "shared"},
		{"connector": "gitlab", "major": 1, "authorization": "oauth_app", "method": "sealed"},
		{"connector": "mail", "major": 1, "authorization": "password", "method": "sealed", "mailProviders": []map[string]any{
			{"id": "gmail", "domains": []string{"gmail.com"}, "config": map[string]string{"imap_host": "imap.gmail.com"}, "passwordHelpUrl": "https://help.example.com/", "appPassword": true},
			{"id": "old", "domains": []string{"old.example"}, "passwordHelpUrl": "javascript:alert(1)", "setupHelpUrl": "http://old.example/", "passwordUnavailable": true, "imapMustBeEnabled": true}}},
		{"connector": "github", "major": 1, "authorization": "oauth_app", "app": "shared"},
	}})
	if err := storetest.Exec(t, w.db, `INSERT INTO broker_consents (workspace_id, broker_id, run, number, sign_ins) SELECT workspace_id, id, runs, 1, $3::jsonb FROM brokers WHERE workspace_id = $1 AND id = $2`, string(w.wsp), string(w.broker.brk), string(rows)); err != nil {
		t.Fatal(err)
	}
	got, err := w.port.Offers(w.ctx, w.wsp)
	if want := []managed.SignInOffer{{Connector: "telegram", Major: 1, Authorization: "bot_token", Method: "sealed"}, {Connector: "mattermost", Major: 1, Authorization: "token", Method: "sealed", Reason: "destination_not_admitted"},
		{Connector: "mail", Major: 1, Authorization: "password", Method: "sealed", MailProviders: []managed.MailProvider{
			{ID: "gmail", Domains: []string{"gmail.com"}, Config: map[string]string{"imap_host": "imap.gmail.com"}, PasswordHelp: "https://help.example.com/", AppPassword: true},
			{ID: "old", Domains: []string{"old.example"}, NoPasswords: true, IMAPMustBeEnabled: true}}},
		{Connector: "github", Major: 1, Authorization: "oauth_app", Method: "oauth2", App: "shared"}}; err != nil || !reflect.DeepEqual(got.List, want) {
		t.Errorf("%+v %v", got.List, err)
	}
	keys, err := w.port.SealKeys(w.ctx, w.wsp, w.binding.Broker)
	if err != nil || len(keys.Identity) == 0 || len(keys.Sealing) == 0 || len(keys.Signature) == 0 {
		t.Errorf("%+v %v", keys, err)
	}
	_, err = w.port.SealKeys(w.ctx, w.wsp, core.BrokerID(ids.New(ids.PrefixBroker)))
	if kelso.CodeOf(err) != problem.BrokerUnavailable {
		t.Errorf("another broker's: %v", err)
	}
}
