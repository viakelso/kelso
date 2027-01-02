package fake

import (
	"testing"

	"viakelso.com/kelso/conformance/managed"
)

// With a pool that doesn't say what new accounts may do, a product is told nothing, and a new account can only be read.
func TestNothingKnownOfNewAccountsIsNoPermission(t *testing.T) {
	g, err := New(Options{Origin: "https://fake.test", Apps: []App{{ClientID: "app_a"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		order    string
		said     any
		readOnly bool
	}{{readOnly, readOnly, true}, {notKnown, nil, true}, {changes, changes, false}} {
		if _, err := g.Do(managed.Order{Do: managed.NewAccounts, NewAccounts: c.order}); err != nil {
			t.Fatal(err)
		}
		m := map[string]any{}
		g.sayNewAccounts(m)
		if m["new_accounts"] != c.said || g.startsReadOnly(&workspace{}, &session{Connector: "slack"}) != c.readOnly {
			t.Errorf("%s: says %v", c.order, m)
		}
	}
	if _, err := g.Do(managed.Order{Do: managed.NewAccounts, NewAccounts: "anything"}); err == nil {
		t.Error("takes any word")
	}
}

// Why a write is refused after signing in again only to read depends on what the service gave.
func TestWhyAWriteIsRefusedAfterSigningInToRead(t *testing.T) {
	g, err := New(Options{Origin: "https://fake.test"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		k      connection
		reason string
	}{{connection{SignIn: "oauth_user_read"}, "signed_in_to_read"}, {connection{SignIn: "oauth_user_read", Wider: true}, "scopes_not_agreed"}} {
		c.k.Connector = "slack"
		if bad := g.mayWrite(&c.k); bad == nil || bad.reason != c.reason {
			t.Errorf("%+v: %v", c.k, bad)
		}
	}
	if bad := g.mayWrite(&connection{Connector: "slack", SignIn: "oauth_user"}); bad != nil {
		t.Error(bad)
	}
}
