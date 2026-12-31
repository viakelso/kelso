package state_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/keywrap/localfile"
)

func (e *env) number(con, slot string) []byte {
	e.t.Helper()
	n, err := e.st.EntryNumber(con, slot)
	if err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *env) entry(secret string) numberedEntry {
	e.t.Helper()
	return e.sealWith(e.number(conA, "default"), conA, "default", secret)
}

func (e *env) refused(when string, err error, code, still string) {
	e.t.Helper()
	if grant.RefusalCode(err) != code {
		e.t.Errorf("%s: %v, want %s", when, err, code)
	}
	if got := e.secretIn("default"); got != still {
		e.t.Errorf("%s: the slot holds %q, want %q", when, got, still)
	}
}

// restore puts a copy of the store's file in its place.
func (e *env) restore(copied []byte) {
	e.t.Helper()
	path := e.store.Path()
	if err := e.store.Close(); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(path, copied, 0o600); err != nil { //nolint:gosec // G703: the path is the test store's own
		e.t.Fatal(err)
	}
	kr, err := localfile.New(filepath.Join(filepath.Dir(path), "keyring"))
	if err != nil {
		e.t.Fatal(err)
	}
	if e.store, err = store.Open(context.Background(), store.Options{Path: path, KeyWrapper: kr, Workspace: workspace,
		BrokerGroup: group, Now: e.clock.Now}); err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = e.store.Close() })
}

func (e *env) restart() *env {
	e.t.Helper()
	r := newEnv(e.t, func(c *state.Config) { c.Store, c.Sealing, c.Now = e.store, e.sealing, e.clock.Now })
	r.store, r.sealing, r.clock, r.prober.accounts = e.store, e.sealing, e.clock, e.prober.accounts
	return r
}

// A number is good for one entry, in the slot and on the connection it was given for, and the gateway can't name another one.
func TestNumberIsForOneEntry(t *testing.T) {
	e := newEnv(t)
	consentEnv(t, e, false)
	expectOutcome(t, e.create(e.githubRecord(conB, brokerlocal.DefaultCreationCap())), brokerlocal.OutcomeApplied, "")

	// The slot stays empty until one is stored, so nothing but the number tells these apart.
	_, err := e.send(changeID(), e.sealWith(e.number(conB, "default"), conA, "default", tokenB))
	e.refused("another connection's number", err, grant.RefusalEntryEnded, "")
	_, err = e.send(changeID(), e.sealWith(e.number(conA, "app"), conA, "default", tokenB))
	e.refused("another slot's number", err, grant.RefusalEntryEnded, "")
	first := e.entry("token-unknown")
	_, err = e.send(changeID(), first)
	e.refused("one whose account check fails", err, grant.RefusalAccountProbeFailed, "")
	_, err = e.send(changeID(), e.sealWith(first.number, conA, "default", tokenB))
	e.refused("another entry with the same number", err, grant.RefusalEntryEnded, "")

	first = e.entry(tokenA)
	if _, err := e.send(changeID(), first); err != nil || e.secretIn("default") != tokenA {
		t.Fatalf("%v, the slot holds %q", err, e.secretIn("default"))
	}
	_, err = e.send(changeID(), first)
	e.refused("the same entry as another change", err, grant.RefusalEntryUsed, tokenA)

	other := e.entry(tokenB)
	other.number = e.number(conA, "default")
	_, err = e.send(changeID(), other)
	e.refused("under a number it isn't sealed with", err, grant.RefusalSealMismatch, tokenA)
	other.number = nil
	expectOutcome(t, e.st.Apply(context.Background(), other.change(changeID(), conA, "default")), brokerlocal.OutcomeRefused,
		brokerlocal.CodeInvalidObject)
}

// An entry that arrives after something else happened comes from before it, however late it was handed on: it neither replaces
// what is there now nor ends a withdrawal.
func TestNumberEnds(t *testing.T) {
	ctx := context.Background()
	drop := func(e *env) {
		if err := e.st.LocalDeleteCredential(ctx, conA, "default"); err != nil {
			t.Fatal(err)
		}
	}
	for name, x := range map[string]struct {
		first bool // the slot holds a credential when the number is given
		do    func(e *env) *env
		still string
	}{
		"withdrawal": {true, func(e *env) *env {
			if _, err := e.st.WithdrawConsent(ctx, conA, "default", store.Workspace, 0); err != nil {
				t.Fatal(err)
			}
			return e
		}, tokenC},
		"newer credential": {true, func(e *env) *env { e.paste(tokenB); return e }, tokenB},
		"newer entry": {true, func(e *env) *env {
			if _, err := e.send(changeID(), e.entry(tokenB)); err != nil {
				t.Fatal(err)
			}
			return e
		}, tokenB},
		"deletion":               {true, func(e *env) *env { drop(e); return e }, ""},
		"one that came and went": {false, func(e *env) *env { e.paste(tokenB); drop(e); return e }, ""},
		"time":                   {true, func(e *env) *env { e.clock.Advance(state.NumberTTL); return e }, tokenC},
		"restart":                {true, (*env).restart, tokenC},
		"newer numbers": {true, func(e *env) *env {
			for range 4 {
				e.number(conA, "default")
			}
			return e
		}, tokenC},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			consentEnv(t, e, false)
			if x.first {
				e.paste(tokenC)
			}
			late := e.entry(tokenA)
			e = x.do(e)
			e.t = t
			_, err := e.send(changeID(), late)
			e.refused(name, err, grant.RefusalEntryEnded, x.still)
			if name == "withdrawal" {
				e.mayUse(e.store, name, map[string]bool{grant.ConsumerPrograms: false})
			}
			if _, err := e.send(changeID(), e.entry(tokenA)); err != nil || e.secretIn("default") != tokenA {
				t.Errorf("entered again: %v, the slot holds %q", err, e.secretIn("default"))
			}
			if name == "withdrawal" {
				e.mayUse(e.store, "entered again", map[string]bool{grant.ConsumerPrograms: true})
			}
		})
	}
}

// What a slot is given at once is limited, but nothing that happens to one slot ends the numbers of another, however many are
// given out and used there.
func TestNumbersOfOthersStay(t *testing.T) {
	e := newEnv(t)
	consentEnv(t, e, false)
	expectOutcome(t, e.create(e.githubRecord(conB, brokerlocal.DefaultCreationCap())), brokerlocal.OutcomeApplied, "")
	mine := []numberedEntry{e.entry(tokenA), e.entry(tokenB)}
	for range 10 {
		e.number(conB, "default")
		e.number(conA, "app")
	}
	if _, err := e.st.WithdrawConsent(context.Background(), conB, "default", store.Workspace, 0); err != nil {
		t.Fatal(err)
	}
	app, err := brokerlocal.MarshalAppCredential(brokerlocal.AppCredential{ClientID: "one", Secret: []byte("s-one")})
	if err != nil {
		t.Fatal(err)
	}
	for range 1100 { // more than are kept in all
		if _, err := e.send(changeID(), e.sealWith(e.number(conA, "app"), conA, "app", string(app))); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.send(changeID(), mine[0]); err != nil {
		t.Errorf("the first of two open pages: %v", err)
	}
}

// The person hears before typing that the entry would be refused.
func TestNoNumberWhereNoEntryGoes(t *testing.T) {
	e := newEnv(t)
	consentEnv(t, e, false)
	for name, x := range map[string]struct{ con, slot, code string }{
		"unknown connection": {conC, "default", brokerlocal.CodeConnectionUnknown},
		"unknown slot":       {conA, "stream", brokerlocal.CodeInvalidObject},
	} {
		if n, err := e.st.EntryNumber(x.con, x.slot); state.Code(err) != x.code || n != nil {
			t.Errorf("%s: %x, %v, want %s", name, n, err, x.code)
		}
	}
	p, _ := newPoolEnv(t, "")
	consentEnv(t, p, true)
	if _, err := p.st.EntryNumber(conA, "default"); state.Code(err) != grant.RefusalLocalOnly {
		t.Errorf("a pool: %v, want %s", err, grant.RefusalLocalOnly)
	}
}

// That an entry came isn't that it was stored. One that waits for its grant, or whose check failed, can be stored only while the
// broker itself remembers that it came in time: a row of it in the store says so after any time, and in any copy.
func TestEntryThatWasNeverStoredEnds(t *testing.T) {
	for name, x := range map[string]struct {
		later func(e *env, copied []byte) *env
		still string
	}{
		"restart": {func(e *env, _ []byte) *env { return e.restart() }, tokenC},
		"time":    {func(e *env, _ []byte) *env { e.clock.Advance(state.NumberTTL); return e }, tokenC},
		"restore": {func(e *env, copied []byte) *env { e.restore(copied); return e.restart() }, tokenC},
	} {
		for _, failed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, failed %t", name, failed), func(t *testing.T) {
				e := newEnv(t)
				consentEnv(t, e, false)
				e.paste(tokenC)
				id, entry := changeID(), e.entry("token-late")
				e.propose(id, entry)
				if failed {
					if _, err := e.grant(id, "default"); grant.RefusalCode(err) != grant.RefusalAccountProbeFailed {
						t.Fatalf("%v, want a failed check", err)
					}
				}
				e.prober.set("token-late", "1001")
				copied, err := os.ReadFile(e.store.Path())
				if err != nil {
					t.Fatal(err)
				}
				if name == "restore" { // stored after the copy was made
					if failed {
						e.propose(id, entry)
					}
					if _, err := e.grant(id, "default"); err != nil {
						t.Fatal(err)
					}
				}
				e = x.later(e, copied)
				e.t = t
				_, err = e.send(id, entry)
				e.refused(name, err, grant.RefusalEntryEnded, x.still)
			})
		}
	}
}

// An entry that came at the last moment still has the time that its grant takes, and no more.
func TestLetInAtTheLastMoment(t *testing.T) {
	for wait, want := range map[time.Duration]string{state.LetInTTL - time.Second: "", state.LetInTTL: grant.RefusalEntryEnded} {
		e := newEnv(t)
		consentEnv(t, e, false)
		id, entry := changeID(), e.entry(tokenA)
		e.clock.Advance(state.NumberTTL - time.Second)
		e.propose(id, entry)
		for range 5 { // of other pages
			e.number(conA, "default")
		}
		e.clock.Advance(wait)
		if _, err := e.grant(id, "default"); grant.RefusalCode(err) != want {
			t.Errorf("%s after it came: %v, want %q", wait, err, want)
		}
	}
}

// A withdrawal ends what is still being typed. An entry that came before it is stored, as the act from before it.
func TestWithdrawalWhileAnEntryWaits(t *testing.T) {
	e := newEnv(t)
	consentEnv(t, e, false)
	id, entry := changeID(), e.entry(tokenA)
	e.propose(id, entry)
	if _, err := e.st.WithdrawConsent(context.Background(), conA, "default", store.Workspace, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := e.grant(id, "default"); err != nil {
		t.Fatal(err)
	}
	e.mayUse(e.store, "withdrawn while it waited", map[string]bool{grant.ConsumerPrograms: false})
}

// The gateway stores the credential, loses the answer to a restart of the broker and repeats the change: that is the one act it
// was. A day later the change is no longer known, and then it is refused for its number instead of being done a second time.
func TestRepeatedChangeWithNumber(t *testing.T) {
	e := newEnv(t)
	consentEnv(t, e, false)
	id, entry := changeID(), e.entry(tokenA)
	was, err := e.send(id, entry)
	if err != nil {
		t.Fatal(err)
	}
	e = e.restart()
	got, err := e.send(id, entry)
	if err != nil || got.GetRevision() != was.GetRevision() {
		t.Errorf("after a restart: %+v, %v, want revision %d", got, err, was.GetRevision())
	}

	e.clock.Advance(24*time.Hour + time.Second)
	_, err = e.send(id, entry)
	e.refused("a day later", err, grant.RefusalEntryEnded, tokenA)
	if err := e.store.View(func(tx *store.Tx) error {
		m, _, err := tx.CredentialMeta(conA, "default")
		if m.Revision != was.GetRevision() {
			err = errors.Join(err, errors.New("the credential was stored again"))
		}
		return err
	}); err != nil {
		t.Error(err)
	}

	// One that failed isn't tried again then either.
	id, entry = changeID(), e.entry("token-late")
	if _, err := e.send(id, entry); grant.RefusalCode(err) != grant.RefusalAccountProbeFailed {
		t.Fatalf("%v, want a failed check", err)
	}
	e.prober.set("token-late", "1001")
	e.clock.Advance(24*time.Hour + time.Second)
	_, err = e.send(id, entry)
	e.refused("a failed one, a day later", err, grant.RefusalEntryEnded, tokenA)
}

// No number, open or with an entry that waits for its grant, ends for another connection's. A slot still has room for its own.
func TestNumbersInAllEndNobodyElses(t *testing.T) {
	e := newEnv(t)
	consentEnv(t, e, false)
	expectOutcome(t, e.create(e.githubRecord(conB, brokerlocal.DefaultCreationCap())), brokerlocal.OutcomeApplied, "")
	e.st.SetNumbersInAll(6)
	app, err := brokerlocal.MarshalAppCredential(brokerlocal.AppCredential{ClientID: "one", Secret: []byte("s-one")})
	if err != nil {
		t.Fatal(err)
	}
	id, waiting, open := changeID(), e.entry(tokenA), e.sealWith(e.number(conA, "app"), conA, "app", string(app))
	e.propose(id, waiting)
	for range 4 {
		e.number(conB, "default")
	}
	if n, err := e.st.EntryNumber(conB, "app"); state.Code(err) != grant.RefusalRateLimited || n != nil {
		t.Errorf("a number more than are kept: %x, %v", n, err)
	}
	e.number(conB, "default") // in the place of its own oldest
	if _, err := e.grant(id, "default"); err != nil {
		t.Errorf("the entry that waited: %v", err)
	}
	if _, err := e.send(changeID(), open); err != nil {
		t.Errorf("the open number: %v", err)
	}
	e.clock.Advance(state.NumberTTL)
	e.number(conB, "app")
}
