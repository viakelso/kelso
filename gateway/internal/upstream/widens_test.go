package upstream

import (
	"slices"
	"strings"
	"testing"
)

// A claim requirement widens when the new list accepts a value the old one didn't, or accepts anything (empty); it
// narrows when it only drops values or starts requiring some.
func TestWidensClaimRequirements(t *testing.T) {
	for _, c := range []struct {
		cur, next []string
		widens    bool
	}{
		{[]string{"mfa"}, []string{"mfa", "pwd"}, true},
		{[]string{"mfa", "pwd"}, []string{"mfa"}, false},
		{[]string{"mfa"}, nil, true},
		{nil, []string{"mfa"}, false},
		{nil, nil, false},
		{[]string{"mfa"}, []string{"hwk"}, true},
		{[]string{"mfa", "hwk"}, []string{"hwk", "mfa"}, false},
	} {
		cur, next := Provider{}, Provider{}
		cur.Settings.ACRAny, next.Settings.ACRAny = c.cur, c.next
		cur.Settings.AMRAny, next.Settings.AMRAny = c.cur, c.next
		why := widens(cur, next, false)
		if got := slices.Contains(why, "acr_any"); got != c.widens {
			t.Errorf("acr_any %v -> %v: widens %v, want %v", c.cur, c.next, got, c.widens)
		}
		if got := slices.Contains(why, "amr_any"); got != c.widens {
			t.Errorf("amr_any %v -> %v: widens %v, want %v", c.cur, c.next, got, c.widens)
		}
	}
}

// Short intervals are allowed and warned about, as is a client secret not set yet; a client change at the same
// issuer warns that pairwise subjects stop matching.
func TestProviderWarnings(t *testing.T) {
	p := Provider{SecretSet: true}
	p.Settings.RecheckIntervalS, p.Settings.ReauthIntervalS = 3600, 3600
	if w := p.Warnings(); len(w) != 0 {
		t.Fatalf("warnings at an hour: %v", w)
	}
	p.SecretSet = false
	if w := p.Warnings(); len(w) != 1 || !strings.Contains(w[0], "provider_secret_missing") {
		t.Fatalf("no warning without the secret: %v", w)
	}
	p.SecretSet = true
	p.Settings.RecheckIntervalS, p.Settings.ReauthIntervalS = 60, 300
	if w := p.Warnings(); len(w) != 2 {
		t.Fatalf("warnings %v", w)
	}
	cur := Provider{ID: "idp_x", Issuer: "https://idp.example", ClientID: "a"}
	next := cur
	next.ClientID = "b"
	if len(changeWarnings(cur, next)) != 1 {
		t.Fatal("no warning for a new client at the same issuer")
	}
	next.Issuer = "https://other.example"
	if len(changeWarnings(cur, next)) != 0 {
		t.Fatal("a warning for a new issuer (its links are dropped)")
	}
}

// The intervals have no floor: any positive value is a setting; zero or less is refused.
func TestIntervalsHaveNoFloor(t *testing.T) {
	for _, c := range []struct {
		v  int
		ok bool
	}{{1, true}, {60, true}, {0, false}, {-1, false}} {
		in := ProviderInput{Issuer: "https://idp.example", ClientID: "c", ClientAuth: PrivateKeyJWT,
			RecheckSeconds: &c.v, ReauthSeconds: &c.v}
		_, err := apply(Provider{}, in)
		if (err == nil) != c.ok {
			t.Errorf("interval %d: %v", c.v, err)
		}
	}
}
