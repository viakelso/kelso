package store_test

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/testkit/canary"
)

var product = store.Consumer{Kind: store.ConsumerProduct, ID: "product-a"}

func consentNumber(t *testing.T, s *store.Store) uint64 {
	t.Helper()
	n, err := s.NewConsent()
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// agreed stores a sign-in of a consumer as the slot's next credential.
func agreed(t *testing.T, s *store.Store, c store.Consumer, n uint64) store.Credential {
	t.Helper()
	app := store.App{Client: "client-1", ID: "A0KELSOAPP"}
	return storeNext(t, s, store.Credential{Kind: store.KindOAuth2, App: &app, Consents: []store.Consent{{Consumer: c, App: app,
		Account: "T1:U1", Scopes: []string{"repo"}, At: 1, Generation: n}}})
}

func pasted(t *testing.T, s *store.Store) store.Credential {
	t.Helper()
	return storeNext(t, s, store.Credential{Kind: store.KindToken})
}

func storeNext(t *testing.T, s *store.Store, c store.Credential) store.Credential {
	t.Helper()
	var have uint32
	if err := s.View(func(tx *store.Tx) error {
		m, _, err := tx.CredentialMeta(con1, "default")
		have = m.Version
		return err
	}); err != nil {
		t.Fatal(err)
	}
	c.Connection, c.Slot, c.Secret = con1, "default", store.NewSecret([]byte(canary.New("consent")))
	if s.Managed() {
		c.Generation = generation(t, s)
		if len(c.Consents) > 0 {
			c.Generation = c.Consents[0].Generation
		}
	}
	got, err := s.CommitRotated(context.Background(), c, have)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func withdraw(t *testing.T, s *store.Store, c store.Consumer, upTo uint64) {
	t.Helper()
	if err := s.Update(func(tx *store.Tx) error { return tx.WithdrawConsent(con1, "default", c, upTo) }); err != nil {
		t.Fatal(err)
	}
}

// holds reports what the slot says of a consumer: "active", "withdrawn" or "" when it never agreed.
func holds(t *testing.T, s *store.Store, c store.Consumer) (state string) {
	t.Helper()
	cred, err := s.Credential(context.Background(), con1, "default")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *store.Tx) error {
		list, err := tx.Consents(con1, "default", cred.Consents)
		for _, e := range list {
			if e.Consumer != c {
				continue
			}
			if state != "" {
				t.Errorf("%v is listed twice", c)
			}
			if state = "active"; e.Withdrawn {
				state = "withdrawn"
			}
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return state
}

func expectState(t *testing.T, s *store.Store, c store.Consumer, want, when string) {
	t.Helper()
	if got := holds(t, s, c); got != want {
		t.Errorf("%s: the consent of %v is %q, want %q", when, c, got, want)
	}
}

func eachStore(t *testing.T, f func(t *testing.T, s *store.Store, dir string)) {
	t.Run("ordinary", func(t *testing.T) { s, dir := open(t); f(t, s, dir) })
	t.Run("managed", func(t *testing.T) { s, _, dir := managed(t); f(t, s, dir) })
}

func addRecord(t *testing.T, s *store.Store) {
	t.Helper()
	if err := s.Update(func(tx *store.Tx) error { return tx.PutRecord(record(con1)) }); err != nil {
		t.Fatal(err)
	}
}

// App and consents belong to one credential: they read back with it, and what replaces it has neither.
func TestConsentsGoWithTheirCredential(t *testing.T) {
	eachStore(t, func(t *testing.T, s *store.Store, _ string) {
		addRecord(t, s)
		n := consentNumber(t, s)
		app := store.App{Client: "client-1", ID: "A0KELSOAPP"}
		got := agreed(t, s, product, n)
		want := []store.Consent{{Consumer: product, App: app, Account: "T1:U1", Scopes: []string{"repo"}, At: 1, Generation: n}}
		if got.App == nil || *got.App != app || !reflect.DeepEqual(got.Consents, want) {
			t.Fatalf("read back %+v %+v", got.App, got.Consents)
		}
		if got := pasted(t, s); got.App != nil || got.Consents != nil {
			t.Errorf("a pasted token has the app or the consents of the sign-in before it: %+v %+v", got.App, got.Consents)
		}
		expectState(t, s, product, "", "after a pasted token")
	})
}

// An older broker refuses a credential with the new fields: if it dropped them, its next renewal would store the credential
// as one from before there were consents. Every other credential stays readable for it.
func TestOlderBrokerRefusesConsents(t *testing.T) {
	s, _ := open(t)
	addRecord(t, s)
	pasted(t, s)
	if err := s.OpenAsBefore(context.Background(), con1, "default"); err != nil {
		t.Errorf("a pasted token doesn't open in an older broker: %v", err)
	}
	agreed(t, s, store.Workspace, consentNumber(t, s))
	if err := s.OpenAsBefore(context.Background(), con1, "default"); err == nil {
		t.Error("an older broker opens a credential with consents and would lose them")
	}
}

func TestWithdrawnConsentOutlivesItsCredential(t *testing.T) {
	eachStore(t, func(t *testing.T, s *store.Store, _ string) {
		addRecord(t, s)
		late := consentNumber(t, s) // a sign-in that began before the withdrawal and ends after it
		n := consentNumber(t, s)
		if !s.Managed() { // a pool's store takes no sign-in older than the slot's
			defer func() {
				agreed(t, s, product, late)
				expectState(t, s, product, "withdrawn", "after a sign-in from before the withdrawal")
			}()
		}
		agreed(t, s, product, n)
		expectState(t, s, product, "active", "after the sign-in")
		withdraw(t, s, product, n)
		expectState(t, s, product, "withdrawn", "after the withdrawal")
		pasted(t, s)
		expectState(t, s, product, "withdrawn", "after a pasted token")
		expectState(t, s, store.Workspace, "", "another consumer")
		agreed(t, s, store.Workspace, consentNumber(t, s))
		expectState(t, s, product, "withdrawn", "after another consumer's sign-in")
		expectState(t, s, store.Workspace, "active", "after its sign-in")

		agreed(t, s, product, consentNumber(t, s))
		expectState(t, s, product, "active", "after a new consent")
		pasted(t, s)
		expectState(t, s, product, "", "a token pasted after the new consent")
	})
}

// A restored file knows nothing of the withdrawal and gives lower numbers again. Repeating the withdrawal closes both.
func TestWithdrawalRepeatedAfterARestore(t *testing.T) {
	ctx := context.Background()
	s, dir := open(t)
	addRecord(t, s)
	agreed(t, s, product, consentNumber(t, s))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(t.TempDir(), "state.db")
	copyFile(t, filepath.Join(dir, "state.db"), backup)
	reopen := func(path string) *store.Store {
		s, err := store.Open(ctx, store.Options{Path: path, KeyWrapper: keyring(t, dir), Workspace: workspace, BrokerGroup: group})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	s = reopen(filepath.Join(dir, "state.db"))
	consentNumber(t, s)
	n := consentNumber(t, s)
	agreed(t, s, product, n)
	withdraw(t, s, product, n)

	old := reopen(backup)
	expectState(t, old, product, "active", "restored, before the withdrawal is repeated")
	early := consentNumber(t, old) // began in the restored store, under a number the withdrawal covers
	withdraw(t, old, product, n)
	withdraw(t, old, product, n)
	expectState(t, old, product, "withdrawn", "restored, after the withdrawal was repeated")
	agreed(t, old, product, early)
	expectState(t, old, product, "withdrawn", "a sign-in under a number from before")
	if next := consentNumber(t, old); next <= n {
		t.Fatalf("the restored store gives number %d again, the withdrawal goes up to %d", next, n)
	}
	agreed(t, old, product, consentNumber(t, old))
	expectState(t, old, product, "active", "after a new consent")
}

func TestConsentsRefused(t *testing.T) {
	s, _ := open(t)
	addRecord(t, s)
	n := consentNumber(t, s)
	app := store.App{Client: "client-1"}
	one := store.Consent{Consumer: product, App: app, Generation: n}
	for name, c := range map[string]store.Credential{
		"without an app":         {Kind: store.KindOAuth2, Consents: []store.Consent{one}},
		"on a pasted token":      {Kind: store.KindToken, App: &app},
		"without a consumer":     {Kind: store.KindOAuth2, App: &app, Consents: []store.Consent{{App: app, Generation: n}}},
		"twice for one consumer": {Kind: store.KindOAuth2, App: &app, Consents: []store.Consent{one, one}},
		"under a number the store didn't give": {Kind: store.KindOAuth2, App: &app,
			Consents: []store.Consent{{Consumer: product, App: app, Generation: n + 1}}},
	} {
		c.Connection, c.Slot, c.Secret = con1, "default", store.NewSecret([]byte("x"))
		if _, err := s.CommitRotated(context.Background(), c, 0); err == nil {
			t.Errorf("a consent %s was stored", name)
		}
	}
}
