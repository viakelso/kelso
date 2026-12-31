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
	if o := e.st.Apply(context.Background(), &brokerv1.ChangeProposal{ChangeId: id, Kind: state.KindCredential, ConnectionId: conA,
		Slot: slot, Sealed: sealed}); o != nil {
		e.t.Fatalf("credential proposal refused at once: %s", o.GetCode())
	}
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
