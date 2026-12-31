package policy

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
)

// The protection against steering (30 Protection against steering): permissions.steering, off by default, ask, or set
// per service.

func TestSteeringWrittenOut(t *testing.T) {
	doc, err := documentNamed([]byte("version: 1\nconnections: { github-org: {}, slack: {} }\n"))
	if err != nil {
		t.Fatal(err)
	}
	if doc.Permissions.Steering != SteeringOff {
		t.Fatalf("default steering: %q", doc.Permissions.Steering)
	}
	doc, err = documentNamed([]byte(`version: 1
connections: { github-org: {}, slack: {} }
permissions: { shortcut: trusted-writes, steering: ask, services: { slack: { steering: off } } }
`))
	if err != nil {
		t.Fatal(err)
	}
	if doc.Permissions.Steering != SteeringAsk || doc.Permissions.Services[string(conID("slack"))].Steering != SteeringOff {
		t.Fatalf("steering: %+v", doc.Permissions)
	}
	for name, src := range map[string]string{
		"workspace": "permissions: { shortcut: trusted-writes, steering: maybe }",
		"service":   "permissions: { shortcut: trusted-writes, services: { slack: { steering: block } } }",
	} {
		_, err := documentNamed([]byte("version: 1\nconnections: { github-org: {}, slack: {} }\n" + src + "\n"))
		if err == nil || !strings.Contains(err.Error(), "must be off or ask") {
			t.Errorf("%s: invalid steering accepted: %v", name, err)
		}
	}
	// A service entry that only sets steering is kept.
	doc, err = documentNamed([]byte(`version: 1
connections: { github-org: {}, slack: {} }
permissions: { shortcut: trusted-writes, services: { slack: { steering: ask } } }
`))
	if err != nil {
		t.Fatal(err)
	}
	if doc.Permissions.Services[string(conID("slack"))].Steering != SteeringAsk {
		t.Fatalf("service steering dropped: %+v", doc.Permissions.Services)
	}
}

func TestSteeringDecides(t *testing.T) {
	sink := func(o ...func(*core.Descriptor)) core.Descriptor {
		return desc(append([]func(*core.Descriptor){op("slack.chat.post", "write", 3, "outward"), flow("public_sink")}, o...)...)
	}
	pol := func(perms string) *Policy {
		return mustPolicy(t, "version: 1\nconnections: { github-org: {}, slack: {} }\npermissions: "+perms+"\n")
	}
	off := pol("{ shortcut: full-access }")
	on := pol("{ shortcut: full-access, steering: ask }")
	onForGithub := pol("{ shortcut: full-access, services: { github-org: { steering: ask } } }")
	offForGithub := pol("{ shortcut: full-access, steering: ask, services: { github-org: { steering: off } } }")
	onSlack := conn("slack")
	for _, c := range []struct {
		name string
		p    *Policy
		d    core.Descriptor
		want core.Outcome
		rule string
	}{
		{"off: base sink as the settings say", off, sink(taint(core.TaintBase)), core.OutcomeAllow, "permissions.outward"},
		{"off: high write as the settings say", off, desc(write, taint(core.TaintHigh)), core.OutcomeAllow, "permissions.write"},
		{"on: base sink asks", on, sink(taint(core.TaintBase)), core.OutcomeAsk, "taint.public_sink"},
		{"on: high write asks", on, desc(write, taint(core.TaintHigh)), core.OutcomeAsk, "taint.high_write"},
		{"on: clean sink allowed", on, sink(), core.OutcomeAllow, "permissions.outward"},
		{"on for the service: asks there", onForGithub, sink(taint(core.TaintBase)), core.OutcomeAsk, "taint.public_sink"},
		{"on for another service: off here", onForGithub, sink(taint(core.TaintBase), onSlack), core.OutcomeAllow, "permissions.outward"},
		{"off for the service: allowed there", offForGithub, sink(taint(core.TaintBase)), core.OutcomeAllow, "permissions.outward"},
		{"off for another service: asks here", offForGithub, sink(taint(core.TaintBase), onSlack), core.OutcomeAsk, "taint.public_sink"},
	} {
		x := Evaluate(c.p, c.d, core.DecisionContext{})
		got := x.Decision
		if got.Outcome != c.want || len(got.Rules) == 0 || got.Rules[0] != c.rule {
			t.Errorf("%s: %s %v, want %s %s", c.name, got.Outcome, got.Rules, c.want, c.rule)
		}
		// Taint is computed and kept on the decision either way.
		if got.Taint != effectiveTaint(c.d.Session.Taint) {
			t.Errorf("%s: decision taint %q", c.name, got.Taint)
		}
	}
	// Off, the explanation says the gate raised nothing; a highly tainted ask is still kept out of a group.
	x := Evaluate(off, desc(write, taint(core.TaintHigh)), core.DecisionContext{})
	if len(x.Taint) == 0 || !strings.Contains(x.Taint[0], "protection against steering is off") {
		t.Fatalf("explanation: %v", x.Taint)
	}
	askOff := pol("{ shortcut: approve-writes }")
	if got := decide(askOff, desc(write, taint(core.TaintHigh))); got.Outcome != core.OutcomeAsk || !got.NoBatch {
		t.Fatalf("settings' ask in a highly tainted session, steering off: %+v", got)
	}
	// Off, an opaque write after untrusted input is not refused by the gate: it asks, as an unknown write does.
	rawOff := mustPolicy(t, `version: 1
connections: { github-org: {} }
permissions: { shortcut: trusted-writes, unknown: reads_ask }
rules: [{id: raw, match: {tier: [http]}, outcome: allow}]
`)
	if got := decide(rawOff, desc(raw("POST", "/x"), taint(core.TaintBase))); got.Outcome != core.OutcomeAsk || got.DenyCode != "" {
		t.Fatalf("raw write after untrusted input, steering off: %+v", got)
	}
}

// An ask of the protection is the person's, whatever else asks and lets a reviewer confirm: a rule, a setting, or one of
// them on an op that the call covers or is covered by. Where the protection doesn't ask, the reviewer still may.
func TestSteeringAskIsThePersons(t *testing.T) {
	ix := NewCoverIndex(demo(demoOp("github.a.reply", "write", 2, "github.b.send"), demoOp("github.b.send", "write", 2)))
	sink := func(id string) manifest.Op {
		o := demoOp(id, "write", 2)
		o.Flow = []string{"public_sink"}
		return o
	}
	covering := NewCoverIndex(demo(demoOp("github.a.reply", "write", 2, "github.b.send"), sink("github.b.send")))
	const (
		ruleOn  = "rules: [ { id: r, match: { op: { id: [%s] } }, outcome: ask, approvers: { reviewers: true } } ]\n"
		setting = "permissions: { read: allow, write: ask, outward: ask, high_risk: ask, steering: %s, confirm_by: { write: [person, reviewer] } }\n"
		allows  = "permissions: { shortcut: full-access, steering: %s }\n"
	)
	reply := op("github.a.reply", "write", 2)
	for _, c := range []struct {
		name, src string
		ix        *CoverIndex
		d         core.Descriptor
	}{
		{"a rule", allows + fmt.Sprintf(ruleOn, "github.a.reply"), ix, desc(reply, flow("public_sink"), taint(core.TaintBase))},
		{"a setting", setting, ix, desc(reply, flow("public_sink"), taint(core.TaintBase))},
		{"every write after a hit", setting, ix, desc(reply, taint(core.TaintHigh))},
		{"the rule on the covered op, the protection on the call's", allows + fmt.Sprintf(ruleOn, "github.b.send"), ix,
			desc(reply, flow("public_sink"), taint(core.TaintBase))},
		{"the rule on the call's op, the protection on the covered one", allows + fmt.Sprintf(ruleOn, "github.a.reply"), covering,
			desc(reply, taint(core.TaintBase))},
	} {
		for _, steering := range []string{"ask", "off"} {
			p := coversPolicy(t, c.ix, "version: 1\nconnections: { github-org: {} }\n"+strings.Replace(c.src, "%s", steering, 1))
			got := decide(p, c.d)
			if got.Outcome != core.OutcomeAsk || got.Approvers.Reviewers != (steering == "off") || got.Approvers.HumanOnly {
				t.Errorf("%s, steering %s: %s, approvers %+v", c.name, steering, got.Outcome, got.Approvers)
			}
		}
	}
}

// With the protection on, a high-risk call the settings allow that the gate makes ask is a person's, one per touch.
func TestSteeringRaisedHighRiskAskIsHuman(t *testing.T) {
	p := mustPolicy(t, `
version: 1
connections: { github-org: {} }
permissions: { shortcut: reviewer-assisted, high_risk: allow, high_risk_touch: group, services: { github-org: { steering: ask } } }
`)
	got := decide(p, desc(deleteW, taint(core.TaintHigh)))
	if got.Outcome != core.OutcomeAsk || !got.Approvers.HumanOnly || got.Approvers.Reviewers || got.Approvers.AllowSelf ||
		!got.NoBatch {
		t.Fatalf("steering-raised high-risk ask: %+v", got)
	}
}

func TestSteeringWidening(t *testing.T) {
	base := `version: 1
connections: { github-org: {}, mail: {} }
permissions:
  shortcut: approve-writes
  steering: ask
  services:
    mail: { steering: ask }
`
	cases := []struct {
		name string
		edit func(string) string
		want bool
	}{
		{"unchanged", func(s string) string { return s }, false},
		{"workspace off", func(s string) string {
			return strings.Replace(s, "  steering: ask\n", "  steering: off\n", 1)
		}, true},
		{"workspace off, written by omission", func(s string) string {
			return strings.Replace(s, "  steering: ask\n", "", 1)
		}, true},
		{"service off", func(s string) string {
			return strings.Replace(s, "mail: { steering: ask }", "mail: { steering: off }", 1)
		}, true},
		{"service entry removed, workspace still ask", func(s string) string {
			return strings.Replace(s, "  services:\n    mail: { steering: ask }\n", "", 1)
		}, false},
		{"new connection under ask", func(s string) string {
			return strings.Replace(s, "mail: {} }", "mail: {}, slack: { shortcut: read-only } }", 1)
		}, true}, // a new connection is widening anyway (its read permission)
	}
	prev, err := documentNamed([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		next, err := documentNamed([]byte(c.edit(base)))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := IsWidening(prev, next); got != c.want {
			t.Errorf("%s: widening %v, want %v: %v", c.name, got, c.want, WideningReasons(prev, next))
		}
	}
	// Turning it on is never widening.
	off, err := documentNamed([]byte("version: 1\nconnections: { github-org: {} }\npermissions: { shortcut: approve-writes }\n"))
	if err != nil {
		t.Fatal(err)
	}
	on, err := documentNamed([]byte("version: 1\nconnections: { github-org: {} }\npermissions: { shortcut: approve-writes, steering: ask }\n"))
	if err != nil {
		t.Fatal(err)
	}
	if IsWidening(off, on) {
		t.Fatalf("turning the protection on is widening: %v", WideningReasons(off, on))
	}
	if r := WideningReasons(on, off); len(r) != 2 || !strings.Contains(strings.Join(r, "; "), "steering") {
		t.Fatalf("turning it off: %v", r)
	}
	// Only for one service: the reason names it.
	oneOff, err := documentNamed([]byte("version: 1\nconnections: { github-org: {} }\npermissions: { shortcut: approve-writes, steering: ask, services: { github-org: { steering: off } } }\n"))
	if err != nil {
		t.Fatal(err)
	}
	if r := WideningReasons(on, oneOff); len(r) != 1 || !strings.Contains(byLabel(r[0]), "github-org") {
		t.Fatalf("one service off: %v", r)
	}
}

// A version stored before the setting existed has no steering in its canonical JSON; it still loads (its hash
// matches) and is off. Turning the protection on changes the hash; writing off out changes nothing.
func TestSteeringKeepsStoredHashes(t *testing.T) {
	src := byID([]byte(`{"version":1,"defaults":{"unmatched":"deny"},"connections":{"github-org":{}},"permissions":{"read":"allow","write":"allow","outward":"allow","high_risk":"allow","high_risk_touch":"each"}}`))
	p, err := parseStored(src, sha256.Sum256(src), formatCurrent)
	if err != nil {
		t.Fatalf("a version stored before the setting: %v", err)
	}
	if p.perms.Steering != SteeringOff {
		t.Fatalf("steering: %q", p.perms.Steering)
	}
	hash := func(s string) [32]byte {
		doc, err := documentNamed([]byte("version: 1\nconnections: { github-org: {} }\npermissions: { read: allow, write: allow, outward: allow, high_risk: allow" + s + " }\n"))
		if err != nil {
			t.Fatal(err)
		}
		h, err := doc.Hash()
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	if hash("") != p.Hash() || hash(", steering: off") != p.Hash() {
		t.Fatal("off changes the hash")
	}
	if hash(", steering: ask") == p.Hash() {
		t.Fatal("ask doesn't change the hash")
	}
}
