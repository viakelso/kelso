package tokens

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"

	"viakelso.com/kelso/gateway/internal/core"
)

func TestGlobCovers(t *testing.T) {
	cases := []struct {
		p, g string
		want bool
	}{
		{"*", "github.issue.get", true},
		{"*", "*", true},
		{"github.*", "github.issue.*", true},
		{"github.*", "github.*", true},
		{"github.issue.*", "github.*", false},
		{"github.*", "gitlab.*", false},
		{"*.get", "github.pull.get", true},
		{"*.get", "github.*", false},
		{"a*a*", "a*a", true},
		{"github.issue.get", "github.issue.get", true},
		{"github.issue.get", "github.issue.*", false},
		{"github.*.get", "github.issue.get", true},
		{"github.*.get", "github.*", false},
	}
	for _, c := range cases {
		if got := globCovers(c.p, c.g); got != c.want {
			t.Errorf("globCovers(%q, %q) = %v", c.p, c.g, got)
		}
	}
}

// globGen draws small globs over a tiny alphabet so containments are frequent.
func globGen() *rapid.Generator[string] {
	return rapid.StringOfN(rapid.SampledFrom([]rune("ab.*")), 0, 6, -1).Filter(func(s string) bool {
		return !strings.Contains(s, "**")
	})
}

// Property: globCovers is sound. If p covers g, every string g matches is matched by p.
func TestGlobCoversSound(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		p, g := globGen().Draw(t, "p"), globGen().Draw(t, "g")
		if !globCovers(p, g) {
			return
		}
		// Instantiate g's stars with random strings.
		var b strings.Builder
		for _, c := range g {
			if c == '*' {
				b.WriteString(rapid.StringOfN(rapid.SampledFrom([]rune("ab.")), 0, 4, -1).Draw(t, "fill"))
			} else {
				b.WriteRune(c)
			}
		}
		s := b.String()
		if !globMatch(g, s) {
			t.Fatalf("instantiation %q doesn't match g %q", s, g)
		}
		if !globMatch(p, s) {
			t.Fatalf("p %q covers g %q but doesn't match %q", p, g, s)
		}
	})
}

func setGen() *rapid.Generator[constraintSet] {
	labels := rapid.SliceOfNDistinct(rapid.SampledFrom([]string{"a", "b", "c", "d"}), 1, 4, rapid.ID[string])
	globs := rapid.SliceOfN(globGen().Filter(func(s string) bool { return s != "" }), 1, 3)
	prefixes := rapid.SliceOfNDistinct(rapid.SampledFrom([]string{"10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24", "192.168.0.0/16", "2001:db8::/32"}), 1, 3, rapid.ID[string])
	return rapid.Custom(func(t *rapid.T) constraintSet {
		var c constraintSet
		if rapid.Bool().Draw(t, "hasConn") {
			c.Connections = labels.Draw(t, "conn")
			slices.Sort(c.Connections)
		}
		if rapid.Bool().Draw(t, "hasOps") {
			c.Ops = globs.Draw(t, "ops")
		}
		if rapid.Bool().Draw(t, "hasIP") {
			c.IPAllow = prefixes.Draw(t, "ip")
		}
		return c
	})
}

// allows reports whether a set allows a connection label, an op string and an address.
func allows(c constraintSet, label, op string, addr netip.Addr) bool {
	cc := c.toCore(time.Time{}, nil)
	connOK := c.Connections == nil || ConnectionAllowed(cc, core.ConnectionID(label))
	opOK := c.Ops == nil || slices.ContainsFunc(c.Ops, func(g string) bool { return g != emptyMark && globMatch(g, op) })
	ipOK := c.IPAllow == nil || IPAllowed(cc, addr)
	return connOK && opOK && ipOK
}

// Property: delegated constraints are always the intersection. Whatever a child asks for, if the mint succeeds,
// everything the child allows is allowed by the parent; and the effective set computed at use time over a chain allows
// only what every member allows.
func TestDelegatedConstraintsAreIntersection(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		parent := setGen().Draw(t, "parent")
		reqSet := setGen().Draw(t, "request")
		req := ConstraintRequest{Connections: reqSet.Connections, Ops: reqSet.Ops, IPAllow: reqSet.IPAllow}
		label := rapid.SampledFrom([]string{"a", "b", "c", "d", "e"}).Draw(t, "label")
		op := rapid.StringOfN(rapid.SampledFrom([]rune("ab.")), 0, 6, -1).Draw(t, "op")
		addr := rapid.SampledFrom([]netip.Addr{
			netip.MustParseAddr("10.1.2.3"), netip.MustParseAddr("10.9.9.9"), netip.MustParseAddr("192.168.1.1"),
			netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("2001:db8::1"),
		}).Draw(t, "addr")

		child, err := narrow(parent, req)
		if err == nil && allows(child, label, op, addr) && !allows(parent, label, op, addr) {
			t.Fatalf("child %+v allows (%s, %s, %s) that parent %+v doesn't", child, label, op, addr, parent)
		}
		// Use time: an ancestor narrowed later (any set at all) bounds the effective set.
		later := setGen().Draw(t, "later")
		eff := intersect(reqSet, later)
		if allows(eff, label, op, addr) && (!allows(reqSet, label, op, addr) || !allows(later, label, op, addr)) {
			t.Fatalf("effective %+v allows (%s, %s, %s) outside %+v ∩ %+v", eff, label, op, addr, reqSet, later)
		}
		// Exactness for labels and prefixes: whatever both allow, the effective set allows.
		if allows(reqSet, label, "", addr) && allows(later, label, "", addr) {
			e2 := intersect(constraintSet{Connections: reqSet.Connections, IPAllow: reqSet.IPAllow}, constraintSet{Connections: later.Connections, IPAllow: later.IPAllow})
			if !allows(e2, label, "", addr) {
				t.Fatalf("intersection lost (%s, %s): %+v", label, addr, e2)
			}
		}
	})
}

// Delegation at creation: a child never asks for more than its parent chain holds; a grandchild is bounded by the whole
// chain. An omitted list inherits the parent's list.
func TestNarrowRefusesWider(t *testing.T) {
	parent := constraintSet{Connections: []string{"work"}, Ops: []string{"github.issue.*"}}
	if _, err := narrow(parent, ConstraintRequest{Connections: []string{"private", "work"}}); !errors.Is(err, errWiderConnections) {
		t.Fatalf("wider connections: %v", err)
	}
	if _, err := narrow(parent, ConstraintRequest{Ops: []string{"github.*"}}); !errors.Is(err, errWiderOps) {
		t.Fatalf("wider ops: %v", err)
	}
	child, err := narrow(parent, ConstraintRequest{})
	if err != nil || !slices.Equal(child.Connections, []string{"work"}) {
		t.Fatalf("omitted list must inherit, not widen: %+v %v", child, err)
	}
	ip := constraintSet{IPAllow: []string{"10.0.0.0/8"}}
	if _, err := narrow(ip, ConstraintRequest{IPAllow: []string{"0.0.0.0/0"}}); !errors.Is(err, errWiderIPs) {
		t.Fatalf("wider ip: %v", err)
	}
	if _, err := narrow(ip, ConstraintRequest{IPAllow: []string{"10.1.0.0/16"}}); err != nil {
		t.Fatalf("narrower ip: %v", err)
	}
}

// Delegation at verification: narrowing the parent later narrows the child; nothing left means emptyMark.
func TestIntersectAfterLaterNarrowing(t *testing.T) {
	child := constraintSet{Connections: []string{"agents-only", "work"}}
	parent := constraintSet{Connections: []string{"agents-only"}}
	if got := intersect(child, parent).Connections; !slices.Equal(got, []string{"agents-only"}) {
		t.Fatalf("got %v", got)
	}
	parent = constraintSet{Connections: []string{"other"}}
	eff := intersect(child, parent)
	if !slices.Equal(eff.Connections, []string{emptyMark}) {
		t.Fatalf("got %v", eff.Connections)
	}
	cc := eff.toCore(time.Now(), nil)
	if ConnectionAllowed(cc, "con_x") || ConnectionAllowed(cc, "") {
		t.Fatal("emptyMark allowed something")
	}
	if !OpAllowed(core.Constraints{}, "github.issue.get", 1) || OpAllowed(core.Constraints{Ops: []string{emptyMark}}, "x", 1) {
		t.Fatal("op defaults")
	}
	if !OpAllowed(core.Constraints{Ops: []string{"github.issue.get@2"}}, "github.issue.get", 2) ||
		OpAllowed(core.Constraints{Ops: []string{"github.issue.get@2"}}, "github.issue.get", 3) {
		t.Fatal("versioned glob")
	}
}

func TestParseConstraintRequest(t *testing.T) {
	r, err := ParseConstraintRequest(`{"connections":["github-org"],"ops":["github.issue.*","github.pull.get"],"ttl":"1h"}`)
	if err != nil || !slices.Equal(r.Connections, []string{"github-org"}) || len(r.Ops) != 2 || r.TTL != time.Hour || r.IPAllow != nil {
		t.Fatalf("%+v %v", r, err)
	}
	bad := []string{
		`{"connections":[]}`, `{"unknown":1}`, `{"ttl":"1s"}`, `{"ttl":"-1h"}`, `{"ops":["GitHub.*"]}`, `{"ops":["a**"]}`,
		`{"ip_allow":["10.1.2.3/8"]}`, `{"ip_allow":["nope"]}`, `{"connections":["a"],"connections":["b"]}`, `[1]`,
		`{"connections":["a"]} {}`, `{"connections":["` + strings.Repeat("a", 201) + `"]}`, strings.Repeat(" ", maxConstraintsLen+1),
	}
	for _, s := range bad {
		if _, err := ParseConstraintRequest(s); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
}

func TestParseScope(t *testing.T) {
	if s, ok := parseScope("ops:write ops:read"); !ok || !slices.Equal(s, []string{"ops:read", "ops:write"}) {
		t.Fatalf("%v", s)
	}
	for _, s := range []string{"ops:read ops:read", "jira:read", "*"} {
		if _, ok := parseScope(s); ok {
			t.Errorf("accepted %q", s)
		}
	}
	if !agentForbidden("admin:policy") || !agentForbidden(core.ScopeApprovalsDecide) || agentForbidden("ops:read") {
		t.Fatal("agent scopes")
	}
}

func FuzzParseConstraintRequest(f *testing.F) {
	f.Add(`{"connections":["a"],"ops":["x.*"],"ttl":"1h","ip_allow":["10.0.0.0/8"]}`)
	f.Fuzz(func(t *testing.T, s string) {
		r, err := ParseConstraintRequest(s)
		if err != nil {
			return
		}
		// Whatever parses narrows an unrestricted parent without error and stays inside itself.
		c, err := narrow(constraintSet{}, r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := narrow(c, r); err != nil {
			t.Fatalf("a set doesn't cover itself: %v", err)
		}
	})
}

// A helper's fixed list or another intersection must never discard the personal-account boundary it inherited.
func TestPersonalReachSurvivesIntersectionAndNarrowing(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		personal := rapid.Bool().Draw(t, "personal")
		fixed := rapid.Bool().Draw(t, "fixed")
		left := constraintSet{Personal: personal}
		right := constraintSet{Personal: !personal}
		if fixed {
			right.Connections = []string{"con_one"}
		}
		got := intersect(left, right)
		if !got.Personal {
			t.Fatal("intersection removed the personal boundary")
		}
		child, err := narrow(got, ConstraintRequest{Connections: []string{"con_one"}})
		if err != nil || !child.Personal {
			t.Fatal("delegation removed the personal boundary")
		}
	})
}

// Moving from all personal accounts to a named account must keep its action caps visible in the signed review.
func TestPersonalReachReviewNamesActionLimits(t *testing.T) {
	lines := yourReach.changed(constraintSet{Personal: true}, constraintSet{Connections: []string{"con_one"}, May: map[string][]string{"con_one": {"read"}}}, false, false, map[string]string{"con_one": `"work" (con_one)`})
	if len(lines) != 2 || !strings.Contains(lines[0], "own accounts") || !strings.Contains(lines[1], `"work" (con_one)`) || !strings.Contains(lines[1], "read") {
		t.Fatalf("review lost an account or its action limit: %q", lines)
	}
}

// Selecting every own account removes named-account caps; the gateway must explicitly show that loss of protection.
func TestPersonalReachReviewShowsRemovedCaps(t *testing.T) {
	lines := yourReach.changed(constraintSet{Connections: []string{"con_one"}, May: map[string][]string{"con_one": {"read"}}}, constraintSet{Personal: true}, false, false, nil)
	if !slices.Contains(lines, "Limits on single connections end") {
		t.Fatal("the review omitted removal of action caps")
	}
}

// The signature covers the JSON the browser sent: false and absent must stay distinct, as must all reach choices.
func TestAgentPairingDecisionHashPreservesExplicitLifetime(t *testing.T) {
	seen := map[[32]byte]bool{}
	for _, tc := range []struct {
		value *bool
		body  string
	}{{nil, `{"verdict":"approve","pairing":{"reach":"personal"}}`}, {new(false), `{"verdict":"approve","pairing":{"reach":"personal","until_ended":false}}`}, {new(true), `{"verdict":"approve","pairing":{"reach":"personal","until_ended":true}}`}} {
		got, err := deviceDecisionHash("wsp_test", "PAIR-CODE", core.DeviceDecision{Verdict: "approve", Pairing: &core.AgentPairingChoice{Reach: "personal", UntilEnded: tc.value}})
		if err != nil {
			t.Fatal(err)
		}
		want, err := StepUpHash("wsp_test", "POST", DeviceDecisionRoute, map[string]string{"user_code": "PAIR-CODE"}, []byte(tc.body), nil)
		if err != nil || got != want || seen[got] {
			t.Fatal("pairing decision changed or collapsed the signed lifetime")
		}
		seen[got] = true
	}
}

// A root agent's built-in CLI binding identifies pairing for its one-way MCP exchange; another client cannot claim it.
func TestAgentPairingRequiresTheBuiltInCLI(t *testing.T) {
	jkt := strings.Repeat("A", 43)
	_, err := startPairing(core.DeviceAuthorizationRequest{Pairing: &core.AgentPairingRequest{Name: "worker", Machine: "local"}}, Client{ID: "another-cli", DeviceBound: true}, &jkt)
	if err == nil {
		t.Fatal("another key-bound client started a built-in CLI pairing")
	}
}

// Handover replaces a person's dynamic account selector without dropping the login's other limits.
func TestHandoverReplacesPersonalReach(t *testing.T) {
	for _, every := range []bool{false, true} {
		t.Run(fmt.Sprint(every), func(t *testing.T) {
			raw, err := json.Marshal(constraintSet{Personal: true, Ops: []string{"github.issue.*"}})
			if err != nil {
				t.Fatal(err)
			}
			out, err := handoverLimits(raw, every, map[string][]string{"con_aaaaaaaaaaaaaaaaaaaaaaaaaa": {"read"}})
			if err != nil {
				t.Fatal(err)
			}
			reach := "fixed"
			if every {
				reach = "all"
			}
			got, err := reached(out, reach, nil)
			if err != nil || got.Personal || !slices.Equal(got.Ops, []string{"github.issue.*"}) {
				t.Fatalf("handover kept personal reach or changed other limits: %v", err)
			}
		})
	}
}
