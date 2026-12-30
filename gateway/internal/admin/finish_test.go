package admin_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"reflect"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// brokerChange is a change the broker makes first and the gateway stores after.
type brokerChange struct {
	event string
	run   func(w *confirmWorld, con gen.Connection) error
}

var connectionChanges = []brokerChange{
	{"connection.refreshed", func(w *confirmWorld, con gen.Connection) error {
		plan := w.refreshPlan(con.Id).Plan
		_, err := w.admin.RefreshConnection(w.as(), gen.RefreshConnectionRequestObject{Connection: con.Id, Body: &gen.ConnectionRefresh{Plan: &plan}})
		return err
	}},
	{"connection.created", func(w *confirmWorld, _ gen.Connection) error {
		_, err := w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: jiraBody("second", "other.atlassian.net")})
		return err
	}},
	{"connection.ceiling_narrowed", func(w *confirmWorld, con gen.Connection) error {
		next := *con.StoredCeiling
		next.Ops = []string{"jira.issue.get"}
		_, err := w.admin.NarrowConnectionCeiling(w.as(), gen.NarrowConnectionCeilingRequestObject{Connection: con.Id, Body: &next})
		return err
	}},
}

// change runs c on a connection an older connector version created, with answered as the broker answers, and returns
// the id of the connection it changed and the entries it left.
func (w *confirmWorld) change(c brokerChange, answered func(id string)) (string, []core.AuditEntry, error) {
	w.t.Helper()
	con, err := w.createJira(jiraBody("jira", cloudHost))
	if err != nil {
		w.t.Fatal(err)
	}
	w.aged(con.Id)
	con = w.get(con.Id)
	before := len(w.audit.Entries())
	id := con.Id
	w.broker.answered = func() {
		w.broker.answered = nil
		if c.event == "connection.created" {
			id = w.broker.creates[len(w.broker.creates)-1].GetConnectionId()
		}
		answered(id)
	}
	err = c.run(w, con)
	return id, w.audit.Entries()[before:], err
}

func (w *confirmWorld) row(id string) (c store.Connection) {
	w.t.Helper()
	w.q(func(q *store.Queries) error {
		rows, err := q.ConnectionGet(w.ctx, string(w.wsp), id)
		if err == nil && len(rows) != 1 {
			err = errors.New("no such connection")
		}
		if err == nil {
			c = rows[0]
		}
		return err
	})
	return c
}

// reported has the broker report rec as a change made on its host, and returns it encoded.
func (w *confirmWorld) reported(id string, rec brokerlocal.ConnectionRecord) []byte {
	w.t.Helper()
	obj, err := brokerlocal.Marshal(rec)
	if err != nil {
		w.t.Fatal(err)
	}
	d, err := brokerlocal.RecordDigest(rec)
	if err != nil {
		w.t.Fatal(err)
	}
	w.clock.Advance(time.Second)
	if _, err := sendReport(routing.NewState(w.st.WithWorkspace, w.clock), w.ctx, w.wsp, w.broker.brk, 1, &brokerv1.StateReport{
		Objects: []*brokerv1.ObjectDigest{{Kind: "connection", Id: id, Sha256: d.SHA256[:]}},
		Changes: []*brokerv1.ChangeOutcome{{Status: "applied_locally", Id: id, Object: obj}}}); err != nil {
		w.t.Fatal(err)
	}
	return obj
}

// Between the broker's answer and the gateway's write another change of the connection is reported. The late write
// keeps the newer record, and its entry says so.
func TestALateFinishKeepsTheNewerRecord(t *testing.T) {
	for _, c := range connectionChanges {
		t.Run(c.event, func(t *testing.T) {
			w := newConfirmWorld(t)
			var newer []byte
			id, got, err := w.change(c, func(id string) {
				rec := w.broker.records[id]
				rec.Ceiling.Ops = []string{"jira.issue.search"}
				newer = w.reported(id, rec)
			})
			if err != nil {
				t.Fatal(err)
			}
			row := w.row(id)
			if !bytes.Equal(row.Record, newer) {
				t.Error("the late write replaced the newer record")
			}
			if c.event == "connection.created" && row.Status != "active" {
				t.Errorf("status %s", row.Status)
			}
			last := got[len(got)-1]
			if last.Event != c.event || last.Fields["superseded"] != true {
				t.Errorf("logged %+v", got)
			}
		})
	}
}

// If the gateway can't store what the broker changed, the entry still says that the broker did, and the state stays as it
// was: never one without the other as if all were well. The caller learns that the change may have been made, whatever
// step failed.
func TestAnUnfinishedBrokerChangeIsAudited(t *testing.T) {
	for _, c := range connectionChanges {
		t.Run(c.event, func(t *testing.T) {
			w := newConfirmWorld(t)
			other := string(w.addBroker("active"))
			var before store.Connection
			id, got, err := w.change(c, func(id string) {
				// Another broker claims the connection: storing the record is refused.
				row := w.row(id)
				if row.RecordDigest == nil {
					row.RecordDigest = make([]byte, 32)
				}
				w.q(func(q *store.Queries) error {
					return q.ConnectionRecordDigest(w.ctx, store.ConnectionRecordDigestParams{BrokerID: other,
						RecordDigest: row.RecordDigest, Now: row.UpdatedAt, WorkspaceID: string(w.wsp), ID: id})
				})
				before = w.row(id)
			})
			if kelso.CodeOf(err) != problem.UnknownOutcome {
				t.Errorf("the caller got %v", err)
			}
			if after := w.row(id); !bytes.Equal(after.Record, before.Record) || after.ConnectorVersion != before.ConnectorVersion || after.Status != before.Status {
				t.Errorf("the state changed: %+v", after)
			}
			if len(got) != 1 || got[0].Event != c.event || got[0].Fields["outcome"] != "unfinished" {
				t.Errorf("logged %+v", got)
			}
		})
	}
}

// The broker makes a change and its answer is lost: its next report names a record the gateway doesn't have. Until the
// gateway gets it, the connection is neither narrowed nor refreshed, and each try to change it asks for the record; looking
// at the refresh asks for nothing. Afterwards both work.
func TestALostAnswerIsMadeGood(t *testing.T) {
	w := newConfirmWorld(t)
	con, err := w.createJira(jiraBody("jira", cloudHost))
	if err != nil {
		t.Fatal(err)
	}
	narrow := func(ops ...string) error {
		next := *w.get(con.Id).StoredCeiling
		next.Ops = ops
		_, err := w.admin.NarrowConnectionCeiling(w.as(), gen.NarrowConnectionCeilingRequestObject{Connection: con.Id, Body: &next})
		return err
	}
	w.broker.lost = true
	if err := narrow("jira.issue.*"); kelso.CodeOf(err) != problem.UnknownOutcome {
		t.Fatal(err)
	}
	w.broker.lost = false

	d, err := brokerlocal.RecordDigest(w.broker.records[con.Id])
	if err != nil {
		t.Fatal(err)
	}
	st := routing.NewState(w.st.WithWorkspace, w.clock)
	todo, err := sendReport(st, w.ctx, w.wsp, w.broker.brk, 1, &brokerv1.StateReport{
		Objects: []*brokerv1.ObjectDigest{{Kind: "connection", Id: con.Id, Sha256: d.SHA256[:]}}})
	if err != nil || len(todo.Unknown) != 1 || todo.Unknown[0].GetId() != con.Id {
		t.Fatalf("unknown records %v, %v", todo.Unknown, err)
	}
	_, planErr := w.admin.GetConnectionRefresh(w.as(), gen.GetConnectionRefreshRequestObject{Connection: con.Id})
	if len(w.broker.asked) != 0 {
		t.Errorf("a read asked for %v", w.broker.asked)
	}
	plan := "any"
	_, refreshErr := w.admin.RefreshConnection(w.as(), gen.RefreshConnectionRequestObject{Connection: con.Id, Body: &gen.ConnectionRefresh{Plan: &plan}})
	for _, err := range []error{planErr, refreshErr, narrow("jira.issue.get")} {
		if kelso.CodeOf(err) != problem.Conflict {
			t.Errorf("without the record: %v", err)
		}
	}
	if len(w.broker.asked) != 2 || w.broker.asked[0] != con.Id || w.broker.asked[1] != con.Id {
		t.Errorf("asked for %v", w.broker.asked)
	}

	obj, err := brokerlocal.Marshal(w.broker.records[con.Id])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.BrokerRecord(w.ctx, w.wsp, w.broker.brk, con.Id, obj, core.RecordPlace{}); err != nil {
		t.Fatal(err)
	}
	if ops := w.get(con.Id).StoredCeiling.Ops; len(ops) != 1 || ops[0] != "jira.issue.*" {
		t.Errorf("shown ceiling %v", ops)
	}
	w.refreshPlan(con.Id)
	if err := narrow("jira.issue.get"); err != nil {
		t.Error(err)
	}
}

// An admin disables a connection whose record the gateway lacks: the broker can't be told, and still has it active. Its
// record, asked for by that same try, leaves the connection disabled and says what the broker is to be sent.
func TestAnAnswerDoesNotUndoADisabling(t *testing.T) {
	w := newConfirmWorld(t)
	con, err := w.createJira(jiraBody("jira", cloudHost))
	if err != nil {
		t.Fatal(err)
	}
	rec := w.broker.records[con.Id]
	rec.Ceiling.Ops = []string{"jira.issue.*"}
	w.broker.records[con.Id] = rec // a change whose outcome was lost
	obj, err := brokerlocal.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	d := sha256.Sum256(obj)
	st := routing.NewState(w.st.WithWorkspace, w.clock)
	if _, err := sendReport(st, w.ctx, w.wsp, w.broker.brk, 1, &brokerv1.StateReport{
		Objects: []*brokerv1.ObjectDigest{{Kind: "connection", Id: con.Id, Sha256: d[:]}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.admin.DisableConnection(w.as(), gen.DisableConnectionRequestObject{Connection: con.Id}); err != nil {
		t.Fatal(err)
	}
	if len(w.broker.asked) != 1 || w.broker.records[con.Id].Status != "active" {
		t.Fatalf("asked for %v, the broker has %s", w.broker.asked, w.broker.records[con.Id].Status)
	}
	todo, err := st.BrokerRecord(w.ctx, w.wsp, w.broker.brk, con.Id, obj, core.RecordPlace{})
	if err != nil {
		t.Fatal(err)
	}
	if row := w.row(con.Id); row.Status != "disabled" || !bytes.Equal(row.Record, obj) {
		t.Errorf("status %s after the answer", row.Status)
	}
	if len(todo.Disable) != 1 {
		t.Fatalf("to disable %v", todo.Disable)
	}
	p, _, _, err := st.Disabling(w.ctx, w.wsp, w.broker.brk, con.Id)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := w.broker.Propose(w.ctx, w.wsp, w.broker.brk, p); err != nil || out.GetStatus() != "applied" ||
		w.broker.records[con.Id].Status != "disabled" {
		t.Errorf("the broker: %v, %v", out, err)
	}
}

// The broker's host disabled a connection and enables it again. An admin disables it before that enabling arrives, and the
// broker is away: what the gateway knows of the record isn't the broker's confirmation, so the enabling doesn't undo it.
func TestAKnownRecordDoesNotConfirmADisabling(t *testing.T) {
	w := newConfirmWorld(t)
	con, err := w.createJira(jiraBody("jira", cloudHost))
	if err != nil {
		t.Fatal(err)
	}
	rec := w.broker.records[con.Id]
	rec.Status = "disabled"
	w.reported(con.Id, rec)
	w.broker.Disconnect(w.wsp, w.broker.brk)
	if _, err := w.admin.DisableConnection(w.as(), gen.DisableConnectionRequestObject{Connection: con.Id}); err != nil {
		t.Fatal(err)
	}
	es := w.audit.Entries()
	if last := es[len(es)-1]; last.Event != "connection.disabled" || last.Fields["broker_told"] != false {
		t.Errorf("logged %+v", last)
	}
	rec.Status = "active"
	w.reported(con.Id, rec)
	if st := w.row(con.Id).Status; st != "disabled" {
		t.Errorf("status %s after the host's enabling", st)
	}
}

// failingLog refuses the entries of one event.
type failingLog struct {
	core.AuditLog
	event string
}

func (l failingLog) Append(ctx context.Context, q *store.Queries, e core.AuditEntry) error {
	if e.Event == l.event {
		return errors.New("the log is down")
	}
	return l.AuditLog.Append(ctx, q, e)
}

// If the log takes no entry, the state isn't stored either, and the entry is counted as lost.
func TestABrokerChangeWithoutAnEntryIsCounted(t *testing.T) {
	for _, c := range connectionChanges {
		t.Run(c.event, func(t *testing.T) {
			// Each world has a workspace of its own, so the losses are this test's.
			var log *failingLog
			w := newConfirmWorldWith(t, func(cfg *admin.Config) {
				log = &failingLog{AuditLog: cfg.Audit}
				cfg.Audit, cfg.Log = log, slog.New(slog.DiscardHandler)
			})
			var before store.Connection
			id, got, err := w.change(c, func(id string) { log.event, before = c.event, w.row(id) })
			if kelso.CodeOf(err) != problem.UnknownOutcome || len(got) != 0 {
				t.Errorf("%v, logged %+v", err, got)
			}
			if after := w.row(id); !bytes.Equal(after.Record, before.Record) || after.ConnectorVersion != before.ConnectorVersion || after.Status != before.Status {
				t.Error("the state was stored without its entry")
			}
			real, err := audit.New(w.st, keys.New(w.st, fakes.NewKeyWrapper()), audit.Config{Host: "gw.test", Pins: audit.NewMemoryPins()})
			if err != nil {
				t.Fatal(err)
			}
			if real.LossHealth(w.wsp)(w.ctx) == nil {
				t.Error("the lost entry isn't counted")
			}
		})
	}
}

// The gateway keeps no copy of the broker's settings: without the entry nothing here tells of the change, so the caller
// must learn that it may have been made.
func TestBrokerSettingsWithoutAnEntry(t *testing.T) {
	w := newConfirmWorldWith(t, func(cfg *admin.Config) {
		cfg.Audit, cfg.Log = failingLog{AuditLog: cfg.Audit, event: "broker.settings_narrowed"}, slog.New(slog.DiscardHandler)
	})
	_, err := w.admin.NarrowBrokerSettings(w.as(), gen.NarrowBrokerSettingsRequestObject{Broker: string(w.broker.brk),
		Body: &gen.BrokerSettings{MaxInflight: 4, CreationCap: gen.Ceiling{Access: gen.CeilingAccessRead, Ops: []string{"*"},
			Raw: gen.CeilingRawDeny, Mcp: gen.CeilingMcpDeny}}})
	if w.broker.settings != 1 || kelso.CodeOf(err) != problem.UnknownOutcome {
		t.Errorf("%d changes at the broker, error %v", w.broker.settings, err)
	}
}

// A connection that is disabled on the broker's host or here, or removed here, while its creation finishes stays that way.
func TestALateCreationReactivatesNothing(t *testing.T) {
	created := connectionChanges[1]
	t.Run("disabled", func(t *testing.T) {
		w := newConfirmWorld(t)
		id, _, err := w.change(created, func(id string) {
			rec := w.broker.records[id]
			rec.Status = brokerlocal.StatusDisabled
			w.reported(id, rec)
		})
		if row := w.row(id); err != nil || row.Status != "disabled" {
			t.Errorf("%v, status %s", err, row.Status)
		}
	})
	disable := func(w *confirmWorld, id string) {
		if _, err := w.admin.DisableConnection(w.as(), gen.DisableConnectionRequestObject{Connection: id}); err != nil {
			w.t.Error(err)
		}
	}
	t.Run("disabled here", func(t *testing.T) {
		w := newConfirmWorld(t)
		id, _, err := w.change(created, func(id string) { disable(w, id) })
		if row := w.row(id); err != nil || row.Status != "disabled" {
			t.Errorf("%v, status %s", err, row.Status)
		}
	})
	// The broker's report is stored first, so the late write finds the record it brings.
	t.Run("disabled here after the report", func(t *testing.T) {
		w := newConfirmWorld(t)
		id, _, err := w.change(created, func(id string) {
			w.reported(id, w.broker.records[id])
			w.broker.online = false // it can't be told
			disable(w, id)
			w.broker.online = true
		})
		if row := w.row(id); err != nil || row.Status != "disabled" {
			t.Errorf("%v, status %s", err, row.Status)
		}
	})
	t.Run("removed", func(t *testing.T) {
		w := newConfirmWorld(t)
		id, got, err := w.change(created, func(id string) {
			w.q(func(q *store.Queries) error {
				_, err := q.ConnectionEnd(w.ctx, w.clock.Now(), string(w.wsp), id)
				return err
			})
		})
		if row := w.row(id); kelso.CodeOf(err) != problem.UnknownOutcome || row.Status != "removed" { // never the gateway's own not_found
			t.Errorf("%v, status %s", err, row.Status)
		}
		if len(got) != 1 || got[0].Fields["outcome"] != "unfinished" {
			t.Errorf("logged %+v", got)
		}
	})
}

// The operator moves the connection to another server, or takes its account off, and the broker reports that while the
// answer to a check is on its way. The account of the old server isn't stored beside the new one.
func TestALateAccountKeepsTheNewerRecord(t *testing.T) {
	const checkedAccount = "1234" // what the fake broker's check answers
	for _, tc := range []struct {
		name     string
		change   func(*brokerlocal.ConnectionRecord)
		recorded bool
	}{
		{"nothing changed", nil, true},
		{"another server", func(r *brokerlocal.ConnectionRecord) {
			r.Account, r.Config = "", map[string]string{"host": "other.atlassian.net"}
		}, false},
		{"another account", func(r *brokerlocal.ConnectionRecord) { r.Account = "9" }, false},
		{"another change of the same account", func(r *brokerlocal.ConnectionRecord) {
			r.Account = checkedAccount
			r.Ceiling.Ops = []string{"jira.issue.search"}
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newConfirmWorld(t)
			c, err := w.createJira(jiraBody("jira", cloudHost))
			if err != nil {
				t.Fatal(err)
			}
			want := ""
			w.broker.answered = func() {
				if tc.change == nil {
					return
				}
				rec := w.broker.records[c.Id]
				tc.change(&rec)
				want = rec.Account
				w.reported(c.Id, rec)
			}
			if _, err := w.admin.CheckConnection(w.as(), gen.CheckConnectionRequestObject{Connection: c.Id}); err != nil {
				t.Fatal(err)
			}
			if tc.recorded {
				want = checkedAccount
			}
			row := w.row(c.Id)
			if got := row.AccountID; (got == nil) != (want == "") || got != nil && *got != want {
				t.Errorf("account %q, want %q", str(got), want)
			}
			if (row.AccountLabel != nil) != tc.recorded {
				t.Errorf("label %q", str(row.AccountLabel))
			}
		})
	}
}

// The operator moves the connection to another server and signs in there while the broker is stopped: the broker then
// reports a digest whose record the gateway doesn't have. A check works, but its account isn't stored beside the server
// of the record the gateway still holds, also when it is the account with the same id. It is once the record is there.
func TestAnAccountNeedsTheReportedRecord(t *testing.T) {
	const checkedAccount = "1234" // what the fake broker's check answers
	for _, pinned := range []string{"7", checkedAccount} {
		t.Run(pinned, func(t *testing.T) {
			w := newConfirmWorld(t)
			c, err := w.createJira(jiraBody("jira", cloudHost))
			if err != nil {
				t.Fatal(err)
			}
			check := func() store.Connection {
				t.Helper()
				if _, err := w.admin.CheckConnection(w.as(), gen.CheckConnectionRequestObject{Connection: c.Id}); err != nil {
					t.Fatal(err)
				}
				return w.row(c.Id)
			}
			rec := w.broker.records[c.Id]
			rec.Account = pinned
			w.reported(c.Id, rec)
			rec.Account, rec.Config = checkedAccount, map[string]string{"host": "other.atlassian.net"}
			d, err := brokerlocal.RecordDigest(rec)
			if err != nil {
				t.Fatal(err)
			}
			w.clock.Advance(time.Second)
			if _, err := sendReport(routing.NewState(w.st.WithWorkspace, w.clock), w.ctx, w.wsp, w.broker.brk, 1, &brokerv1.StateReport{
				Objects: []*brokerv1.ObjectDigest{{Kind: "connection", Id: c.Id, Sha256: d.SHA256[:]}}}); err != nil {
				t.Fatal(err)
			}
			row := check()
			if row.AccountID == nil || *row.AccountID != pinned || row.AccountLabel != nil {
				t.Errorf("account %q, label %q beside the old server", str(row.AccountID), str(row.AccountLabel))
			}
			if row.Health != "ok" {
				t.Errorf("health %s", row.Health)
			}
			w.reported(c.Id, rec)
			w.clock.Advance(admin.CheckInterval)
			if row = check(); str(row.AccountID) != checkedAccount || row.AccountLabel == nil {
				t.Errorf("with its record: account %q, label %q", str(row.AccountID), str(row.AccountLabel))
			}
		})
	}
}

func str(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// A connection pinned with its connector's earlier account id moves to the stable one at a check. The audit names both,
// and the op code and the events get the id the service's answers use.
func TestCheckMovesTheAccountID(t *testing.T) {
	w := newWorld(t)
	con := w.create("work", gen.ShortcutReadOnly, nil)
	w.broker.accountWas, w.broker.actsAs = "bot", "bot"
	before := len(w.audit.Entries())
	if _, err := w.admin.CheckConnection(w.as(), gen.CheckConnectionRequestObject{Connection: con.Id}); err != nil {
		t.Fatal(err)
	}
	entries := w.audit.Entries()[before:]
	if len(entries) != 1 || !reflect.DeepEqual(entries[0].Fields["account_id"], map[string]any{"from": "bot", "to": "1234"}) {
		t.Errorf("logged %+v", entries)
	}
	c, err := routing.NewConnections(w.st.WithWorkspace).Get(w.ctx, w.wsp, "work")
	if err != nil || c.AccountID != "bot" {
		t.Errorf("ops act as %q, %v", c.AccountID, err)
	}
	if v := w.get(con.Id); str(v.AccountId) != "1234" {
		t.Errorf("the API shows %q", str(v.AccountId))
	}
}

// The same person signs in through another integration, so the service's answers name another bot. An answer to the old
// credential that comes late doesn't put the old bot back, or kelso would take its own writes for somebody else's.
func TestALateAnswerKeepsTheNewerActsAs(t *testing.T) {
	w := newWorld(t)
	con := w.create("work", gen.ShortcutReadOnly, nil)
	check := func(revision int64, bot, want string) {
		t.Helper()
		w.clock.Advance(admin.CheckInterval)
		w.broker.mu.Lock()
		w.broker.run, w.broker.revision, w.broker.actsAs = 1, revision, bot
		w.broker.mu.Unlock()
		if _, err := w.admin.CheckConnection(w.as(), gen.CheckConnectionRequestObject{Connection: con.Id}); err != nil {
			t.Fatal(err)
		}
		c, err := routing.NewConnections(w.st.WithWorkspace).Get(w.ctx, w.wsp, "work")
		if err != nil || c.AccountID != want {
			t.Errorf("after revision %d with %q ops act as %q, %v; want %q", revision, bot, c.AccountID, err, want)
		}
	}
	check(1, "bot-old", "bot-old")
	check(2, "bot-new", "bot-new")
	check(1, "bot-old", "bot-new")
	check(2, "bot-new", "bot-new")
	check(3, "", "bot-new") // it says nothing of it
	check(3, "bot-3", "bot-3")
}

// A sign-in that took the account's new address has the old and the new one in its audit entry.
func TestANewAddressIsAudited(t *testing.T) {
	w := newWorld(t)
	con := w.create("work", gen.ShortcutReadOnly, nil)
	w.broker.actsAs, w.broker.actsAsWas = "ann.new@example.com", "ann@example.com"
	before := len(w.audit.Entries())
	if _, err := w.admin.CheckConnection(w.as(), gen.CheckConnectionRequestObject{Connection: con.Id}); err != nil {
		t.Fatal(err)
	}
	if es := w.audit.Entries()[before:]; len(es) != 1 || !reflect.DeepEqual(es[0].Fields["account_acts_as"],
		map[string]any{"from": "ann@example.com", "to": "ann.new@example.com"}) {
		t.Errorf("logged %+v", es)
	}
}

// Somebody signs in again with the account's new address, and the broker reports the record that has it while an answer to
// the old credential is on its way. Rules go on comparing with the new address.
func TestALateAnswerKeepsTheRecordsAddress(t *testing.T) {
	const old, renamed = "ann@example.com", "ann.new@example.com"
	w := newConfirmWorld(t)
	c, err := w.createJira(jiraBody("jira", cloudHost))
	if err != nil {
		t.Fatal(err)
	}
	rec := w.broker.records[c.Id]
	rec.Account, rec.AccountActsAs = "1234", old // the account the fake broker's check answers
	w.reported(c.Id, rec)
	w.broker.actsAs = old
	w.broker.answered = func() {
		rec.AccountActsAs = renamed
		w.reported(c.Id, rec)
	}
	if _, err := w.admin.CheckConnection(w.as(), gen.CheckConnectionRequestObject{Connection: c.Id}); err != nil {
		t.Fatal(err)
	}
	if row := w.row(c.Id); str(row.AccountActsAs) != renamed || str(row.AccountID) != "1234" {
		t.Errorf("account %q as %q, want %q", str(row.AccountID), str(row.AccountActsAs), renamed)
	}
}
