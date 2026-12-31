package state_test

import (
	"context"
	"errors"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// send brings sealed bytes over the tunnel as change id.
func (e *env) send(id, slot string, sealed []byte) (*brokerv1.CredentialResult, error) {
	e.t.Helper()
	e.propose(id, slot, sealed)
	return e.grant(id, slot)
}

func (e *env) propose(id, slot string, sealed []byte) {
	e.t.Helper()
	if o := e.st.Apply(context.Background(), &brokerv1.ChangeProposal{ChangeId: id, Kind: state.KindCredential, ConnectionId: conA,
		Slot: slot, Sealed: sealed}); o != nil {
		e.t.Fatalf("credential proposal refused at once: %s", o.GetCode())
	}
}

func (e *env) grant(id, slot string) (*brokerv1.CredentialResult, error) {
	return e.st.ExecCredential(context.Background(), grant.Grant{Con: conA, Act: grant.Action{K: grant.ActionCredential, Op: state.OpPut,
		Slot: slot, Change: id, Consumer: grant.ConsumerPrograms}}, &brokerv1.CredentialAction{Op: state.OpPut, Slot: slot, ChangeId: id})
}

func (e *env) secretIn(slot string) string {
	e.t.Helper()
	c, err := e.st.Store().Credential(context.Background(), conA, slot)
	if errors.Is(err, store.ErrNotFound) {
		return ""
	}
	if err != nil {
		e.t.Fatal(err)
	}
	return string(c.SecretUnsent())
}

func (e *env) used(when string, err error, slot, still string) {
	e.t.Helper()
	if grant.RefusalCode(err) != grant.RefusalEntryUsed {
		e.t.Errorf("%s: %v, want %s", when, err, grant.RefusalEntryUsed)
	}
	if got := e.secretIn(slot); got != still {
		e.t.Errorf("%s: the slot holds %q, want %q", when, got, still)
	}
}

// An old entry that comes again doesn't replace the newer credential, whether it was stored then or not.
func TestOldEntryReplacesNoNewerCredential(t *testing.T) {
	e := newEnv(t)
	consentEnv(t, e, false)
	a, b := e.seal(conA, "default", tokenA), e.seal(conA, "default", tokenB)
	first, second := changeID(), changeID()
	if _, err := e.send(first, "default", a); err != nil {
		t.Fatal(err)
	}
	if _, err := e.send(second, "default", b); err != nil {
		t.Fatal(err)
	}
	_, err := e.send(changeID(), "default", a)
	e.used("as another change", err, "default", tokenB)
	_, err = e.send(first, "default", a)
	e.used("as the same change, late", err, "default", tokenB)

	if _, err := e.send(changeID(), "default", e.seal(conA, "default", tokenA)); err != nil || e.secretIn("default") != tokenA {
		t.Errorf("the old token, pasted anew: %v, the slot holds %q", err, e.secretIn("default"))
	}
	if err := e.st.LocalDeleteCredential(context.Background(), conA, "default"); err != nil {
		t.Fatal(err)
	}
	for name, sealed := range map[string][]byte{first: a, second: b, changeID(): a} {
		_, err = e.send(name, "default", sealed)
		e.used("after the credential was deleted", err, "default", "")
	}
	rep, err := e.st.Report()
	if err != nil {
		t.Fatal(err)
	}
	told := 0
	for _, o := range rep.GetChanges() {
		if o.GetStatus() == brokerlocal.OutcomeRefused && o.GetCode() == brokerlocal.CodeEntryUsed {
			told++
		}
	}
	if told == 0 {
		t.Error("no outcome says that an entry was used before")
	}
}

// The newer credential can also have been entered on the host, where no entry says so.
func TestOldEntryReplacesNoCredentialOfTheHost(t *testing.T) {
	for _, token := range []string{tokenA, "token-late"} { // stored the first time, and failed the first time
		e := newEnv(t)
		consentEnv(t, e, false)
		id, sealed := changeID(), e.seal(conA, "default", token)
		if _, err := e.send(id, "default", sealed); (err == nil) != (token == tokenA) {
			t.Fatal(err)
		}
		e.prober.set("token-late", "1001")
		e.paste(tokenB)
		_, err := e.send(id, "default", sealed)
		e.used(token+", its own change again", err, "default", tokenB)
	}
}

// The same for an OAuth app's secret: an old one would send the next sign-in through the app from before.
func TestOldAppSecretDoesNotComeBack(t *testing.T) {
	e := newEnv(t)
	consentEnv(t, e, false)
	sealed := func(client string) []byte {
		b, err := brokerlocal.MarshalAppCredential(brokerlocal.AppCredential{ClientID: client, Secret: []byte("s-" + client)})
		if err != nil {
			t.Fatal(err)
		}
		return e.seal(conA, "app", string(b))
	}
	one, two := sealed("one"), sealed("two")
	id := changeID()
	for _, s := range [][]byte{one, two} {
		if _, err := e.send(id, "app", s); err != nil {
			t.Fatal(err)
		}
		id = changeID()
	}
	_, err := e.send(id, "app", one)
	e.used("an old app secret", err, "app", "s-two")
}

// A change whose answer was lost may come again, also to a restarted broker. It is the one act it was: nothing is stored a second
// time, and it doesn't outdo a withdrawal that came in between.
func TestRepeatedChangeIsOneAct(t *testing.T) {
	e := newEnv(t)
	consentEnv(t, e, false)
	id, sealed := changeID(), e.seal(conA, "default", tokenA)
	was, err := e.send(id, "default", sealed)
	if err != nil {
		t.Fatal(err)
	}
	again := func(when string, e *env) {
		t.Helper()
		got, err := e.send(id, "default", sealed)
		if err != nil || got.GetRevision() != was.GetRevision() || got.GetAccountId() != "1001" {
			t.Errorf("%s: %+v, %v, want revision %d", when, got, err, was.GetRevision())
		}
	}
	again("at once", e)
	restarted := newEnv(t, func(c *state.Config) { c.Store, c.Sealing = e.store, e.sealing })
	restarted.store, restarted.sealing = e.store, e.sealing // its prober doesn't know the token, so the check behind the answer fails
	again("after a restart", restarted)

	withdrawAll(t, e.store, store.Workspace)
	again("after a withdrawal", e)
	e.mayUse(e.store, "withdrawn, then repeated", map[string]bool{grant.ConsumerPrograms: false})
	if _, err := e.send(changeID(), "default", e.seal(conA, "default", tokenA)); err != nil {
		t.Fatal(err)
	}
	e.mayUse(e.store, "pasted anew", map[string]bool{grant.ConsumerPrograms: true})
}

// An entry whose account check failed is used all the same, or it could be kept for later. Its own change may try again, as the act
// from before the withdrawal, until a newer entry has come.
func TestFailedEntryIsUsed(t *testing.T) {
	e := newEnv(t)
	consentEnv(t, e, false)
	id, sealed := changeID(), e.seal(conA, "default", "token-late")
	if _, err := e.send(id, "default", sealed); grant.RefusalCode(err) != grant.RefusalAccountProbeFailed {
		t.Fatalf("%v, want a failed check", err)
	}
	e.prober.set("token-late", "1001")
	withdrawAll(t, e.store, store.Workspace)
	_, err := e.send(changeID(), "default", sealed)
	e.used("as another change", err, "default", "")
	if _, err := e.send(id, "default", sealed); err != nil {
		t.Fatal(err)
	}
	e.mayUse(e.store, "its own change again", map[string]bool{grant.ConsumerPrograms: false})

	e = newEnv(t)
	consentEnv(t, e, false)
	sealed = e.seal(conA, "default", "token-late")
	if _, err := e.send(id, "default", sealed); err == nil {
		t.Fatal("the check passed, so the test shows nothing")
	}
	e.prober.set("token-late", "1001")
	if _, err := e.send(changeID(), "default", e.seal(conA, "default", tokenB)); err != nil {
		t.Fatal(err)
	}
	if err := e.st.LocalDeleteCredential(context.Background(), conA, "default"); err != nil {
		t.Fatal(err)
	}
	_, err = e.send(id, "default", sealed)
	e.used("after a newer entry came and went", err, "default", "")
}

// Another credential that comes while an entry's account is checked is the newer one.
func TestEntryOvertakenDuringItsCheck(t *testing.T) {
	e := newEnv(t)
	consentEnv(t, e, false)
	e.prober.during = func() { e.paste(tokenB) }
	if _, err := e.send(changeID(), "default", e.seal(conA, "default", tokenA)); err == nil {
		t.Error("the overtaken entry was stored")
	}
	if got := e.secretIn("default"); got != tokenB {
		t.Errorf("the slot holds %q, want %q", got, tokenB)
	}

	// A slot that was emptied counts its versions from the start, so the newer credential has the version of the one before.
	e.prober.during = func() {
		if err := e.st.LocalDeleteCredential(context.Background(), conA, "default"); err != nil {
			t.Error(err)
		}
		e.paste(tokenC)
	}
	_, err := e.send(changeID(), "default", e.seal(conA, "default", tokenA))
	e.used("overtaken after a deletion", err, "default", tokenC)
}

// An entry counts from when it came. A grant that the gateway delays doesn't make it a consent after a withdrawal, nor put it
// over a newer credential, and no other change can bring it, whether its own ever got a grant or not.
func TestEntryCountsFromItsProposal(t *testing.T) {
	e := newEnv(t)
	consentEnv(t, e, false)
	id, sealed := changeID(), e.seal(conA, "default", tokenA)
	e.propose(id, "default", sealed)
	withdrawAll(t, e.store, store.Workspace)
	if _, err := e.grant(id, "default"); err != nil {
		t.Fatal(err)
	}
	e.mayUse(e.store, "its grant came after the withdrawal", map[string]bool{grant.ConsumerPrograms: false})

	id, sealed = changeID(), e.seal(conA, "default", tokenA)
	e.propose(id, "default", sealed)
	e.paste(tokenB)
	_, err := e.grant(id, "default")
	e.used("its grant came after a newer credential", err, "default", tokenB)

	sealed = e.seal(conA, "default", tokenA)
	e.propose(changeID(), "default", sealed)
	restarted := newEnv(t, func(c *state.Config) { c.Store, c.Sealing = e.store, e.sealing })
	restarted.store, restarted.sealing = e.store, e.sealing
	_, err = restarted.send(changeID(), "default", sealed)
	restarted.used("another change, after a restart", err, "default", tokenB)
}

// Of two entries on their way at once the newer one ends in the slot, in whichever order their grants come. If its grant never
// comes, the person's next one is stored.
func TestNewerOfTwoEntriesWins(t *testing.T) {
	for _, newerFirst := range []bool{false, true} {
		e := newEnv(t)
		consentEnv(t, e, false)
		one, two := changeID(), changeID()
		e.propose(one, "default", e.seal(conA, "default", tokenA))
		e.propose(two, "default", e.seal(conA, "default", tokenB))
		if newerFirst {
			if _, err := e.grant(two, "default"); err != nil {
				t.Fatal(err)
			}
			_, err := e.grant(one, "default")
			e.used("the older, after the newer", err, "default", tokenB)
			continue
		}
		_, err := e.grant(one, "default")
		e.used("the older, before the newer", err, "default", "")
		if _, err := e.grant(two, "default"); err != nil || e.secretIn("default") != tokenB {
			t.Errorf("the newer: %v, the slot holds %q", err, e.secretIn("default"))
		}
	}

	// The newer one comes while the older one's account is checked.
	e := newEnv(t)
	consentEnv(t, e, false)
	two := changeID()
	e.prober.during = func() { e.propose(two, "default", e.seal(conA, "default", tokenB)) }
	_, err := e.send(changeID(), "default", e.seal(conA, "default", tokenA))
	e.used("the older, during its check", err, "default", "")
	e.clock.Advance(state.PendingTTL + 1)
	if _, err := e.grant(two, "default"); grant.RefusalCode(err) != grant.RefusalChangeRequired {
		t.Fatalf("%v, want a lapsed change", err)
	}
	if _, err := e.send(changeID(), "default", e.seal(conA, "default", tokenC)); err != nil || e.secretIn("default") != tokenC {
		t.Errorf("pasted again after one that lapsed: %v, the slot holds %q", err, e.secretIn("default"))
	}
}

// A change that is repeated while its first run still checks the account is stored once, and both runs say so. A person who
// heard that it was used before would enter a credential again that is there.
func TestSameChangeTwiceAtOnce(t *testing.T) {
	e := newEnv(t)
	consentEnv(t, e, false)
	id, sealed := changeID(), e.seal(conA, "default", tokenA)
	var second *brokerv1.CredentialResult
	e.prober.during = func() {
		var err error
		if second, err = e.send(id, "default", sealed); err != nil {
			t.Errorf("the second run: %v", err)
		}
	}
	first, err := e.send(id, "default", sealed)
	if err != nil || first.GetRevision() != second.GetRevision() || first.GetAccountId() != "1001" || e.secretIn("default") != tokenA {
		t.Errorf("the first run: %+v, %v, the second %+v", first, err, second)
	}
	rep, err := e.st.Report()
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range rep.GetChanges() {
		if o.GetChangeId() == id && o.GetStatus() == brokerlocal.OutcomeRefused {
			t.Errorf("an outcome says %s", o.GetCode())
		}
	}

	// If the credential was deleted since, the first run doesn't bring it back.
	e = newEnv(t)
	consentEnv(t, e, false)
	e.prober.during = func() {
		if _, err := e.send(id, "default", sealed); err != nil {
			t.Error(err)
		}
		if err := e.st.LocalDeleteCredential(context.Background(), conA, "default"); err != nil {
			t.Error(err)
		}
	}
	sealed = e.seal(conA, "default", tokenA)
	_, err = e.send(id, "default", sealed)
	e.used("deleted since", err, "default", "")
}

// What a person deleted on the host isn't followed by an entry from before that. The slot is as empty then as when the entry
// came, so only the deletion can tell.
func TestDeletionEndsOpenEntries(t *testing.T) {
	e := newEnv(t)
	consentEnv(t, e, false)
	replace := func() {
		e.paste(tokenB)
		if err := e.st.LocalDeleteCredential(context.Background(), conA, "default"); err != nil {
			t.Fatal(err)
		}
	}
	id, sealed := changeID(), e.seal(conA, "default", "token-late")
	if _, err := e.send(id, "default", sealed); err == nil {
		t.Fatal("the check passed, so the test shows nothing")
	}
	e.prober.set("token-late", "1001")
	replace()
	_, err := e.send(id, "default", sealed)
	e.used("one whose check had failed", err, "default", "")

	e.prober.during = replace
	_, err = e.send(changeID(), "default", e.seal(conA, "default", tokenA))
	e.used("one being checked", err, "default", "")
	if _, err := e.send(changeID(), "default", e.seal(conA, "default", tokenA)); err != nil {
		t.Errorf("entered after the deletion: %v", err)
	}
}
