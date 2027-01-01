package accounts_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/accounts"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/jobs"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

type world struct {
	*team.T
	t    *testing.T
	db   *testkit.DB
	idn  *store.Identity
	cfg  accounts.Config
	acc  *accounts.Remover
	home string
}

func newWorld(t *testing.T) *world {
	t.Helper()
	db := testkit.NewDB(t, migrations.FS)
	w := &world{T: team.New(t, db), t: t, db: db}
	st, err := store.Open(t.Context(), db.AppDSN, store.Options{MaxConns: 4})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if w.idn, err = store.OpenIdentity(t.Context(), db.IdentityDSN, db.IdentitySchema, store.Options{MaxConns: 4}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.idn.Close)
	w.home = w.workspace("home")
	w.cfg = accounts.Config{Home: core.WorkspaceID(w.home), Store: st, Identity: w.idn}
	if w.acc, err = accounts.New(w.cfg); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) workspace(slug string) string {
	w.t.Helper()
	id := w.Workspace(slug)
	if err := w.idn.AddWorkspace(w.t.Context(), core.WorkspaceID(id)); err != nil {
		w.t.Fatal(err)
	}
	return id
}

func (w *world) round() {
	w.t.Helper()
	if next, err := w.acc.Round(w.t.Context()); err != nil || next != accounts.Every {
		w.t.Fatalf("round: %v, %v", next, err)
	}
}

// pass makes it d since the last look, of which ran counts already.
func (w *world) pass(d, ran time.Duration) {
	w.t.Helper()
	w.Exec(`UPDATE `+w.Ident("unreachable_accounts")+` SET since = since - $1::interval, seen_at = seen_at - $1::interval + $2::interval,
		waited = waited + $2::interval`, d.String(), ran.String())
	w.Exec(`UPDATE users SET left_at = left_at - $1::interval`, d.String())
}

func (w *world) waited(acc string) time.Duration {
	w.t.Helper()
	return time.Duration(w.Scalar(`SELECT extract(epoch FROM waited)::float8 FROM `+w.Ident("unreachable_accounts")+` WHERE account_id = $1`, acc).(float64) * float64(time.Second))
}

func (w *world) counts(acc string) bool {
	w.t.Helper()
	return w.Count(`SELECT count(*) FROM `+w.Ident("unreachable_accounts")+` WHERE account_id = $1`, acc) == 1
}

func (w *world) there(acc string) bool {
	w.t.Helper()
	return w.Count(`SELECT count(*) FROM `+w.Ident("accounts")+` WHERE id = $1`, acc) == 1
}

// leave ends the workspace's side of a membership, as a leave does whose other side has no row to end.
func (w *world) leave(wsp, user, at string) {
	w.t.Helper()
	w.Exec(`UPDATE users SET status = 'left', left_at = `+at+` WHERE workspace_id = $1 AND id = $2`, wsp, user)
}

// passkey gives the account one; idp is the workspace whose provider vouched for it, or "".
func (w *world) passkey(acc, idp, removed string) string {
	w.t.Helper()
	id := team.NewID("pk_")
	w.Exec(`INSERT INTO `+w.Ident("account_passkeys")+` (id, account_id, credential_id, public_key, alg, provenance, idp_workspace, created_at, removed_at)
		VALUES ($1, $2, convert_to($1, 'UTF8'), '\x01', -7, CASE $3 WHEN '' THEN 'account' ELSE 'idp' END, nullif($3, ''), now() - interval '1 year', `+removed+`)`,
		id, acc, idp)
	return id
}

func (w *world) session(acc, revoked, idle, absolute string) {
	w.t.Helper()
	id := team.NewID("wss_")
	w.Exec(`INSERT INTO `+w.Ident("account_sessions")+` (id, id_hash, account_id, revoked_at, idle_expires_at, absolute_expires_at)
		VALUES ($1, convert_to($1, 'UTF8'), $2, `+revoked+`, `+idle+`, `+absolute+`)`, id, acc)
	w.Exec(`INSERT INTO `+w.Ident("session_grants")+` (session_id, workspace_id, method, expires_at) VALUES ($1, $2, 'passkey', now())`, id, w.home)
}

func (w *world) ceremony(acc, used, expires string) {
	w.t.Helper()
	w.Exec(`INSERT INTO `+w.Ident("webauthn_ceremonies")+` (id, kind, challenge, account_id, used_at, expires_at)
		VALUES ($1, 'register', '\x01', $2, `+used+`, `+expires+`)`, team.NewID("wch_"), acc)
}

const (
	long = `now() - interval '60 days'` // before the time that a test lets pass
	past = `now() - interval '1 minute'`
	soon = `now() + interval '1 day'`
)

// An account goes only when it belongs to no workspace and has no way in left. A way in too many in this list, or a missing one,
// takes an account from somebody, or keeps a person's data for good.
func TestOnlyAnAccountNobodyCanReachGoes(t *testing.T) {
	w := newWorld(t)
	other := w.workspace("other")
	keep, gone := map[string]string{}, map[string]string{}
	add := func(to map[string]string, name string, give func(acc string)) {
		acc := w.Account(name)
		give(acc)
		to[name] = acc
	}
	// Its only way in is the workspace's provider, which isn't configured any more: kelso can't tell a mistake of the operator.
	add(keep, "member without a way in", func(acc string) { w.Member(w.home, acc, "a", store.RoleMember) })
	add(keep, "disabled member", func(acc string) { w.Disable(other, w.Member(other, acc, "b", store.RoleMember)) })
	add(keep, "passkey", func(acc string) { w.passkey(acc, "", "NULL") })
	add(keep, "passkey of a provider", func(acc string) { w.passkey(acc, other, "NULL") })
	add(keep, "session", func(acc string) { w.session(acc, "NULL", soon, soon) })
	add(keep, "passkey being registered", func(acc string) { w.ceremony(acc, "NULL", soon) })
	add(keep, "disabled account", func(acc string) {
		w.Exec(`UPDATE `+w.Ident("accounts")+` SET status = 'disabled' WHERE id = $1`, acc)
	})
	add(gone, "nothing", func(string) {})
	add(gone, "all of it ended", func(acc string) {
		w.leave(other, w.Member(other, acc, "c", store.RoleMember), long)
		w.Exec(`UPDATE `+w.Ident("memberships")+` SET status = 'ended', ended_at = `+long+` WHERE account_id = $1`, acc)
		w.passkey(acc, "", long)
		w.passkey(acc, other, long)
		w.session(acc, long, soon, soon)
		w.session(acc, "NULL", long, soon)
		w.session(acc, "NULL", long, long)
		w.ceremony(acc, long, soon)
		w.ceremony(acc, "NULL", long)
		w.Exec(`INSERT INTO `+w.Ident("account_emails")+` (account_id, address) VALUES ($1, 'c@example.com')`, acc)
	})

	w.round()
	for name, acc := range keep {
		if w.counts(acc) { // the operator would be told that it is going to be removed
			t.Errorf("%s: its time began", name)
		}
	}
	w.pass(accounts.Wait-time.Hour, accounts.Wait-time.Hour)
	w.round()
	for name, acc := range gone {
		if !w.there(acc) {
			t.Errorf("%s: removed before its time", name)
		}
	}
	w.pass(time.Hour, time.Hour)
	w.round()
	for name, acc := range keep {
		if !w.there(acc) || w.counts(acc) {
			t.Errorf("%s: removed, or going to be", name)
		}
	}
	for name, acc := range gone {
		if w.there(acc) {
			t.Errorf("%s: still there", name)
		}
	}
	want := slices.Repeat([]string{accounts.EventRemoved}, len(gone))
	if got := storetest.OutboxEvents(t, w.db); !slices.Equal(got, want) {
		t.Errorf("audited: %q, want %q", got, want)
	}
	if n := w.Count(`SELECT count(*) FROM `+w.Ident("audit_outbox")+` WHERE workspace_id = $1 AND entry->'fields'->>'account' = $2`, w.home, gone["nothing"]); n != 1 {
		t.Errorf("%d entries name the account in the home workspace's log", n)
	}
}

// A way in that came back starts the time again, also one that is gone again before kelso looked.
func TestAWayInStartsTheTimeAgain(t *testing.T) {
	for name, back := range map[string]func(w *world, acc string){
		"passkey":    func(w *world, acc string) { w.passkey(acc, "", past) },
		"session":    func(w *world, acc string) { w.session(acc, past, soon, soon) },
		"membership": func(w *world, acc string) { w.Leave(w.home, w.Member(w.home, acc, "a", store.RoleMember)) },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			acc := w.Account("a")
			w.round()
			w.pass(accounts.Wait, accounts.Wait)
			back(w, acc)
			w.round()
			if !w.there(acc) || w.waited(acc) != 0 {
				t.Fatalf("there %v, waited %v: want it to start again", w.there(acc), w.waited(acc))
			}
		})
	}
	t.Run("a session while the clock had been ahead", func(t *testing.T) {
		w := newWorld(t)
		acc := w.Account("a")
		w.round()
		w.pass(-10*24*time.Hour, 0)
		w.session(acc, "NULL", soon, soon) // it ends before the time that the clock showed
		w.Exec(`UPDATE ` + w.Ident("unreachable_accounts") + ` SET waited = '30 days'`)
		w.round()
		if !w.there(acc) || w.counts(acc) {
			t.Fatal("an account with a live session was removed, or still counts")
		}
	})
	t.Run("still there", func(t *testing.T) {
		w := newWorld(t)
		acc := w.Account("a")
		w.round()
		w.pass(accounts.Wait, accounts.Wait)
		w.passkey(acc, "", "NULL")
		w.round()
		if !w.there(acc) || w.counts(acc) {
			t.Fatal("an account with a passkey was removed, or still counts")
		}
	})
}

// Were the time counted by the calendar, a gateway that was off for a month would remove accounts in its first minute, before the
// operator could see that they were about to go.
func TestTimeInWhichKelsoWasOffDoesNotCount(t *testing.T) {
	w := newWorld(t)
	acc := w.Account("a")
	w.round()
	w.pass(accounts.Every, 0)
	w.round()
	first := w.waited(acc)
	if first < accounts.Every || first > accounts.Every+time.Minute {
		t.Fatalf("waited %v after one ordinary pause", first)
	}
	for name, off := range map[string]time.Duration{"off": 2 * accounts.Wait, "a clock set back": -time.Hour} {
		w.pass(off, 0)
		w.round()
		if got := w.waited(acc); got != first {
			t.Errorf("%s: waited %v, want still %v", name, got, first)
		}
	}
	// What a clock that was ahead has covered counts no second time once the clock is right again.
	w.Exec(`UPDATE ` + w.Ident("unreachable_accounts") + ` SET seen_at = now() + interval '20 minutes'`)
	w.round()
	w.pass(accounts.Every, 0)
	w.round()
	if got := w.waited(acc) - first; got < 9*time.Minute || got > 11*time.Minute {
		t.Errorf("30 minutes, of which 20 were counted before, added %v", got)
	}
	if !w.there(acc) {
		t.Fatal("removed")
	}
}

// Time as a member never counts, also when the index lacks the membership, so that the time began while it lasted.
func TestTimeAsAMemberDoesNotCount(t *testing.T) {
	const day = 24 * time.Hour
	for _, c := range []struct {
		name string
		ends []time.Duration // by workspace, when after the beginning the membership there ended
	}{
		{"one", []time.Duration{29 * day}},
		{"the first asked ended later", []time.Duration{29 * day, 5 * day}},
		{"the last asked ended later", []time.Duration{5 * day, 29 * day}},
		{"another had ended before", []time.Duration{-day, 29 * day}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			acc := w.Account("a")
			type member struct{ wsp, user string }
			var in []member
			for n := range c.ends {
				in = append(in, member{w.workspace(fmt.Sprintf("w%d", n)), ""})
			}
			slices.SortFunc(in, func(a, b member) int { return strings.Compare(a.wsp, b.wsp) }) // as they are asked
			for n := range in {
				in[n].user = w.WorkspaceOnly(in[n].wsp, acc, "a", store.RoleMember)
				w.Disable(in[n].wsp, in[n].user) // the repair of the index leaves a disabled member out
			}
			w.round()
			w.pass(30*day, 30*day)
			for n, end := range c.ends {
				w.leave(in[n].wsp, in[n].user, fmt.Sprintf("now() - interval '%d hours'", int((30*day-end).Hours())))
			}
			w.round()
			if !w.there(acc) {
				t.Fatal("removed one day after its last membership ended")
			}
			if got := w.waited(acc); got < day-time.Minute || got > day+time.Minute {
				t.Fatalf("waited %v, want the day since the last membership ended", got)
			}
			w.pass(28*day, 28*day)
			w.round()
			if !w.there(acc) {
				t.Fatal("removed after 29 days")
			}
			w.pass(day, day)
			w.round()
			if w.there(acc) {
				t.Fatal("still there after 30 days")
			}
		})
	}
}

// The workspace's own side says who is a member. The index on the identity side can lack the row, and then only this check stands
// between a member and the removal of their account.
func TestAMemberTheIndexLacksStays(t *testing.T) {
	w := newWorld(t)
	other := w.workspace("other")
	active, disabled, left, none, unknown := w.Account("a"), w.Account("b"), w.Account("c"), w.Account("d"), w.Account("e")
	w.WorkspaceOnly(w.home, active, "a", store.RoleMember)
	w.Disable(other, w.WorkspaceOnly(other, disabled, "b", store.RoleMember))
	w.leave(other, w.WorkspaceOnly(other, left, "c", store.RoleMember), long)
	w.leave(other, w.WorkspaceOnly(other, unknown, "e", store.RoleMember), "NULL")
	w.Exec(`UPDATE users SET created_at = now() - interval '1 year'`) // so when they joined doesn't keep them
	w.round()
	w.pass(accounts.Wait, accounts.Wait)

	w.Exec(`ALTER TABLE users RENAME TO users_away`)
	_, err := w.acc.Round(t.Context())
	w.Exec(`ALTER TABLE users_away RENAME TO users`)
	if err == nil || !strings.Contains(err.Error(), "so they stay; removed before in this round: 0") || !w.there(none) {
		t.Fatalf("no workspace answered: %v, the account is there: %v", err, w.there(none))
	}

	w.round()
	if !w.there(active) || !w.there(disabled) {
		t.Error("a member's account was removed")
	}
	if !w.there(unknown) {
		t.Error("an account was removed though its workspace can't say when the membership ended")
	}
	if w.there(left) || w.there(none) {
		t.Error("an account that no workspace has any more stayed")
	}
	w.round()
	if got := w.waited(active); got > time.Hour {
		t.Errorf("the member's account has waited %v, want its time to start again", got)
	}
}

// More accounts than one read takes can't be removed, and never will be. One that comes after them all goes all the same, and
// those that fail are tried again after pauses that grow to an hour, and are told of all the while.
func TestAccountsThatFailDontKeepTheOthers(t *testing.T) {
	w := newWorld(t)
	const failing = 120
	w.Exec(`INSERT INTO `+w.Ident("accounts")+` (id, display_name)
		SELECT 'acc_' || rpad(translate(n::text, '0123456789', 'abcdefghij'), 26, 'a'), 'Somebody' FROM generate_series(1000, 1000 + $1 - 1) n`, failing)
	const last = "acc_zzzzzzzzzzzzzzzzzzzzzzzzzz"
	w.Exec(`INSERT INTO `+w.Ident("accounts")+` (id, display_name) VALUES ($1, 'Somebody')`, last)
	w.Exec(`CREATE FUNCTION ` + w.Ident("stays") + `() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'it stays'; END $$`)
	w.Exec(`CREATE TRIGGER stays BEFORE DELETE ON ` + w.Ident("accounts") + ` FOR EACH ROW WHEN (OLD.id <> '` + last + `')
		EXECUTE FUNCTION ` + w.Ident("stays") + `()`)
	w.round()
	w.pass(accounts.Wait, accounts.Wait)

	fails := func(when string) time.Duration {
		t.Helper()
		_, err := w.acc.Round(t.Context())
		var p *jobs.Partly
		if !errors.As(err, &p) {
			t.Fatalf("%s: %v, want what failed", when, err)
		}
		if msg := err.Error(); !strings.Contains(msg, "acc_baaa") || !strings.Contains(msg, "due since") || strings.Contains(msg, "Somebody") {
			t.Fatalf("%s: %.300s", when, msg)
		}
		return p.Next
	}
	next := fails("the first try")
	if w.there(last) {
		t.Fatal("the one that can go is still there")
	}
	if next <= 0 || next > accounts.Every {
		t.Errorf("the next round comes in %v", next)
	}
	tries := func() int { return w.Count(`SELECT max(tries) FROM ` + w.Ident("unreachable_accounts")) }
	fails("before the next try")
	if n := tries(); n != 1 {
		t.Errorf("tried %d times without a pause", n)
	}

	one := w.Scalar(`SELECT min(account_id) FROM ` + w.Ident("unreachable_accounts")).(string)
	w.Exec(`DELETE FROM `+w.Ident("unreachable_accounts")+` WHERE account_id <> $1`, one)
	since := w.Scalar(`SELECT due_since FROM `+w.Ident("unreachable_accounts")+` WHERE account_id = $1`, one).(time.Time)
	pause := func() time.Duration {
		return time.Duration(w.Scalar(`SELECT extract(epoch FROM next_try - now())::float8 FROM `+w.Ident("unreachable_accounts")+
			` WHERE account_id = $1`, one).(float64) * float64(time.Second)).Round(time.Minute)
	}
	var pauses []time.Duration
	for range 6 {
		w.Exec(`UPDATE `+w.Ident("unreachable_accounts")+` SET next_try = now() WHERE account_id = $1`, one)
		again, err := accounts.New(w.cfg) // another gateway, or this one after a restart, goes on with the same pauses
		if err != nil {
			t.Fatal(err)
		}
		w.acc = again
		fails("a later try")
		pauses = append(pauses, pause())
	}
	if want := []time.Duration{10 * time.Minute, 20 * time.Minute, 40 * time.Minute, time.Hour, time.Hour, time.Hour}; !slices.Equal(pauses, want) {
		t.Errorf("pauses %v, want %v", pauses, want)
	}
	if got := w.Scalar(`SELECT due_since FROM `+w.Ident("unreachable_accounts")+` WHERE account_id = $1`, one).(time.Time); !got.Equal(since) {
		t.Errorf("due since %v, was %v", got, since)
	}
	w.Exec(`DROP TRIGGER stays ON ` + w.Ident("accounts"))
	w.Exec(`UPDATE `+w.Ident("unreachable_accounts")+` SET next_try = now() WHERE account_id = $1`, one)
	w.round()
	if w.there(one) {
		t.Error("it stays although nothing keeps it any more")
	}
}

// A row that somebody else has locked keeps its account only, and for as long as the lock lasts. The time it was locked counts.
func TestALockedAccountDoesntKeepTheOthers(t *testing.T) {
	w := newWorld(t)
	w.Exec(`INSERT INTO ` + w.Ident("accounts") + ` (id, display_name)
		SELECT 'acc_' || rpad(translate(n::text, '0123456789', 'abcdefghij'), 26, 'a'), 'Somebody' FROM generate_series(1, 5) n`)
	w.round()
	w.pass(accounts.Wait, accounts.Wait)
	locked := w.Scalar(`SELECT min(account_id) FROM ` + w.Ident("unreachable_accounts")).(string)
	release := storetest.HoldUnreachable(t, w.db, locked)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	if _, err := w.acc.Round(ctx); err != nil {
		t.Errorf("a locked row ends the round: %v", err)
	}
	if n := w.Count(`SELECT count(*) FROM ` + w.Ident("accounts")); n != 1 || !w.there(locked) {
		t.Errorf("%d accounts are left, want the locked one", n)
	}
	release()
	w.round()
	if w.there(locked) {
		t.Error("it stays although its lock is gone")
	}
}

// When a workspace can't be asked about the second batch, the error says that the accounts of this batch stay, and how many the
// round had removed before.
func TestAWorkspaceThatCantBeAskedForALaterBatch(t *testing.T) {
	w := newWorld(t)
	w.Exec(`INSERT INTO ` + w.Ident("accounts") + ` (id, display_name)
		SELECT 'acc_' || rpad(translate(n::text, '0123456789', 'abcdefghij'), 26, 'a'), 'Somebody' FROM generate_series(1000, 1099) n`)
	const last = "acc_zzzzzzzzzzzzzzzzzzzzzzzzzz"
	w.Exec(`INSERT INTO `+w.Ident("accounts")+` (id, display_name) VALUES ($1, 'Somebody')`, last)
	w.round()
	w.pass(accounts.Wait, accounts.Wait)
	// What the workspace says about the last one changes since when it waits, which can't be written.
	w.leave(w.home, w.WorkspaceOnly(w.home, last, "a", store.RoleMember), "now()")
	w.Exec(`CREATE FUNCTION ` + w.Ident("stuck") + `() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'stuck'; END $$`)
	w.Exec(`CREATE TRIGGER stuck BEFORE UPDATE OF since ON ` + w.Ident("unreachable_accounts") + ` FOR EACH ROW EXECUTE FUNCTION ` + w.Ident("stuck") + `()`)
	_, err := w.acc.Round(t.Context())
	if err == nil || !strings.Contains(err.Error(), "about the next 1, so they stay; removed before in this round: 100") {
		t.Errorf("%v", err)
	}
	if n := w.Count(`SELECT count(*) FROM ` + w.Ident("accounts")); n != 1 || !w.there(last) {
		t.Errorf("%d accounts are left, want the last one", n)
	}
}
