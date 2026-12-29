package ids

import (
	"strings"
	"testing"
)

func TestNewAndCheck(t *testing.T) {
	for _, p := range []Prefix{PrefixWorkspace, PrefixUser, PrefixConnection, PrefixApproval, PrefixSession, PrefixWithheld} {
		id := New(p)
		if err := Check(p, id); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if New(p) == id {
			t.Fatal("ids repeat")
		}
	}
	for _, bad := range []string{"", "usr_", "usr_ABCDEFGHIJKLMNOPQRSTUVWXYZ", "wsp_" + strings.Repeat("a", 26), "usr_" + strings.Repeat("a", 25)} {
		if Check(PrefixUser, bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestBrokerIDFromKey(t *testing.T) {
	id := BrokerIDFromKey(make([]byte, 32))
	if err := Check(PrefixBroker, string(id)); err != nil {
		t.Fatal(err)
	}
	if BrokerIDFromKey(make([]byte, 32)) != id {
		t.Fatal("not deterministic")
	}
}

func TestPrincipalKind(t *testing.T) {
	if PrincipalID(New(PrefixAgent)).Kind() != KindAgent || PrincipalID("con_x").Kind() != "" {
		t.Fatal("kind")
	}
}
