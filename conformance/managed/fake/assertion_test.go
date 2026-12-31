package fake

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/managed"
)

// The fake accepts and refuses the vectors every implementation is held to (api/testvectors/user-assertion.json), so a
// product that passes against it doesn't meet another rule at a gateway.
func TestAssertionVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../api/testvectors/user-assertion.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Client, Issuer string
		Now            int64
		Keys           []managed.JWK
		ManageKeys     []managed.JWK `json:"manage_keys"`
		Cases          []struct {
			Name, Protected, Payload, Signature, Detail string
			Valid                                       bool
		}
		Replay []struct {
			Case, Detail string
			Valid        bool
		}
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) == 0 || len(v.Replay) == 0 {
		t.Fatal("no vectors")
	}
	gateway := func(t *testing.T) *Gateway {
		g, err := New(Options{Origin: v.Issuer, Apps: []App{{ClientID: v.Client, Manage: v.ManageKeys, Act: v.Keys,
			ReturnURLs: []string{"https://product.example/connected"}}}})
		if err != nil {
			t.Fatal(err)
		}
		g.real = func() time.Time { return time.Unix(v.Now, 0) }
		return g
	}
	jws := map[string]string{}
	check := func(t *testing.T, g *Gateway, name string, valid bool, detail string) {
		j, got := g.assertion(g.app(v.Client), jws[name])
		if j != nil && !g.spend("assertion", v.Client, j.Text("jti"), true) {
			j, got = nil, "jti"
		}
		if (j != nil) != valid || got != detail {
			t.Errorf("%s: accepted %v with detail %q, want %v with %q", name, j != nil, got, valid, detail)
		}
	}
	for _, c := range v.Cases {
		jws[c.Name] = c.Protected + "." + c.Payload + "." + c.Signature
		t.Run(c.Name, func(t *testing.T) { check(t, gateway(t), c.Name, c.Valid, c.Detail) })
	}
	t.Run("replay", func(t *testing.T) {
		g := gateway(t)
		for _, s := range v.Replay {
			check(t, g, s.Case, s.Valid, s.Detail)
		}
	})
}
