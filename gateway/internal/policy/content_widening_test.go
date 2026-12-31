package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
)

func mustDoc(t testing.TB, src string) *Document {
	t.Helper()
	d, err := documentNamed([]byte("version: 1\n" + src))
	if err != nil {
		t.Fatalf("%v\n%s", err, src)
	}
	return d
}

func TestContentWideningFixtures(t *testing.T) {
	const base = `
masking:
  rules:
    - { name: cards, match: { detector: card }, action: mask }
    - { name: mails, match: { detector: email }, action: withhold, ttl: 48h }
    - { name: keep-own, match: { detector: email, from: ["*@corp.example"] }, action: keep }
    - { name: note, match: { detector: phone }, action: flag }
  locks:
    - { connection: work-mail, scope: { mailbox: "me@corp.example" }, never_pass: [otp, auth_link] }
trust:
  connectors: { github: { orgs: [acme] } }
  connections: { work-mail: { domains: [corp.example] } }
modes:
  default: audit
  connections:
    work-mail: { mode: enforce, scopes: { "labels:public": audit } }
`
	cases := []struct {
		name, from, to string
		widening       bool
		reason         string
	}{
		{"unchanged", base, base, false, ""},
		{"add drop", base, strings.Replace(base, "  locks:", "    - { name: x, match: { detector: iban }, action: drop }\n  locks:", 1), false, ""},
		{"add keep", base, strings.Replace(base, "  locks:", "    - { name: x, match: { detector: iban }, action: keep }\n  locks:", 1), true, "masking rule x (keep) is new"},
		{"add flag", base, strings.Replace(base, "  locks:", "    - { name: x, match: { detector: iban }, action: flag }\n  locks:", 1), true, "masking rule x (flag) is new"},
		{"remove restricting", base, strings.Replace(base, "    - { name: cards, match: { detector: card }, action: mask }\n", "", 1), true, "masking rule cards (mask) was removed"},
		{"remove keep", base, strings.Replace(base, "    - { name: keep-own, match: { detector: email, from: [\"*@corp.example\"] }, action: keep }\n", "", 1), false, ""},
		{"remove flag", base, strings.Replace(base, "    - { name: note, match: { detector: phone }, action: flag }\n", "", 1), false, ""},
		{"raise action", base, strings.Replace(base, "action: mask", "action: drop", 1), false, ""},
		{"lower action", base, strings.Replace(base, "action: withhold, ttl: 48h", "action: mask", 1), true, "the action moved down"},
		{"to keep", base, strings.Replace(base, "{ detector: card }, action: mask", "{ detector: card }, action: keep", 1), true, "the action moved down"},
		{"keep turned drop", base, strings.Replace(base, "action: keep", "action: drop", 1), false, ""},
		{"wider unit", base, strings.Replace(base, "action: mask }", "action: mask, unit: item }", 1), false, ""},
		{"narrower unit", strings.Replace(base, "action: mask }", "action: mask, unit: item }", 1), base, true, "the unit is narrower"},
		{"marker kind", base, strings.Replace(base, "action: mask }", "action: mask, marker: kind }", 1), false, ""},
		{"marker full", strings.Replace(base, "action: mask }", "action: mask, marker: kind }", 1), base, true, "the marker shows more"},
		{"fewer sinks", base, strings.Replace(base, "action: mask }", "action: mask, sinks: [log] }", 1), true, "fewer sinks"},
		{"longer ttl", base, strings.Replace(base, "ttl: 48h", "ttl: 96h", 1), true, "kept longer"},
		{"shorter ttl", base, strings.Replace(base, "ttl: 48h", "ttl: 24h", 1), false, ""},
		{"match changed", base, strings.Replace(base, "{ detector: card }", "{ detector: card, from: [\"*@x.example\"] }", 1), true, "masking rule cards (mask) was removed or its match changed"},
		{"remove lock", base, strings.Replace(base, "  locks:\n    - { connection: work-mail, scope: { mailbox: \"me@corp.example\" }, never_pass: [otp, auth_link] }\n", "", 1), true, "the lock of connection work-mail is removed: sign-in links and one-time codes may reach agents"},
		{"lock loses a class", base, strings.Replace(base, "never_pass: [otp, auth_link]", "never_pass: [otp]", 1), true, "the lock of connection work-mail is narrowed: sign-in links may reach agents"},
		{"lock gains a class", base, strings.Replace(base, "never_pass: [otp, auth_link]", "never_pass: [otp, auth_link, auth_mail]", 1), false, ""},
		{"lock on every mailbox", base, strings.Replace(base, `mailbox: "me@corp.example"`, `mailbox: "*"`, 1), false, ""},
		{"lock on another mailbox", base, strings.Replace(base, `mailbox: "me@corp.example"`, `mailbox: "you@corp.example"`, 1), true, "the lock of connection work-mail covers less of the connection"},
		{"add lock", base, strings.Replace(base, "  locks:\n", "  locks:\n    - { connection: \"*\", never_pass: [auth_mail] }\n", 1), false, ""},
		{"profiles", base, strings.Replace(base, "masking:\n", "masking:\n  profiles: { agents: [] }\n", 1), true, "masking.profiles"},
		{"trusted domain", base, strings.Replace(base, "domains: [corp.example]", "domains: [corp.example, partner.example]", 1), true, "adds a trusted domain"},
		{"trusted author", base, strings.Replace(base, "{ domains: [corp.example] }", "{ domains: [corp.example], authors: [bot] }", 1), true, "adds a trusted author"},
		{"trusted org", base, strings.Replace(base, "orgs: [acme]", "orgs: [acme, other]", 1), true, "adds a trusted org"},
		{"collaborators", base, strings.Replace(base, "orgs: [acme] }", "orgs: [acme], collaborators: true }", 1), true, "trusts collaborators"},
		{"own chats", base, strings.Replace(base, "orgs: [acme] }", "orgs: [acme], own_chats: true }", 1), true, "trusts own chats"},
		{"untrust domain", base, strings.Replace(base, "domains: [corp.example]", "domains: [x.example]", 1), true, "adds a trusted domain"},
		{"drop a trusted org", base, strings.Replace(base, "orgs: [acme]", "collaborators: false", 1), false, ""},
		{"add an empty connector entry", base, strings.Replace(base, "{ github: { orgs: [acme] } }", "{ github: { orgs: [acme] }, gitlab: {} }", 1), false, ""},
		{"remove connection trust", base, strings.Replace(base, "  connections: { work-mail: { domains: [corp.example] } }\n", "", 1), true, "trust.connections.work-mail was removed"},
		{"enforce to audit", base, strings.Replace(base, "mode: enforce", "mode: audit", 1), true, "modes.connections.work-mail moved towards audit"},
		{"enforce to permissive", base, strings.Replace(base, "mode: enforce", "mode: permissive", 1), true, "moved towards permissive"},
		{"scope to permissive", base, strings.Replace(base, `"labels:public": audit`, `"labels:public": permissive`, 1), true, "a scope moved towards permissive"},
		{"scope to enforce", base, strings.Replace(base, `"labels:public": audit`, `"labels:public": enforce`, 1), false, ""},
		{"default to permissive", base, strings.Replace(base, "default: audit", "default: permissive", 1), true, "modes.default"},
		{"default to enforce", base, strings.Replace(base, "default: audit", "default: enforce", 1), false, ""},
		{"connection entry removed", base, strings.Replace(base, "  connections:\n    work-mail: { mode: enforce, scopes: { \"labels:public\": audit } }\n", "", 1), true, "modes.connections.work-mail moved towards audit"},
		{"taint off", base, strings.Replace(base, "{ mode: enforce,", "{ mode: enforce, taint: false,", 1), true, "switches taint off"},
		{"taint on", strings.Replace(base, "{ mode: enforce,", "{ mode: enforce, taint: false,", 1), base, false, ""},
		// An unset mode is enforce (DefaultMode), as FilterConnection applies it.
		{"add modes.default audit", "connections: { work: {} }\n", "connections: { work: {} }\nmodes: { default: audit }\n", true, "modes.default moved towards audit"},
		{"add a connection in audit", "connections: { work: {} }\n", "connections: { work: {} }\nmodes: { connections: { work: { mode: audit } } }\n", true, "modes.connections.work moved towards audit"},
		{"a scope to audit, default unset", "modes: { connections: { work: { mode: enforce } } }\n", "modes: { connections: { work: { mode: enforce, scopes: { \"labels:public\": audit } } } }\n", true, "a scope moved towards audit"},
		{"add a connection in enforce", "connections: { work: {} }\n", "connections: { work: {} }\nmodes: { connections: { work: { mode: enforce } } }\n", false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.from == c.to && c.name != "unchanged" {
				t.Fatal("the edit did not apply")
			}
			ch := Classify(mustDoc(t, c.from), mustDoc(t, c.to))
			ch.Reasons = allByLabel(ch.Reasons)
			if ch.Widening != c.widening {
				t.Fatalf("widening %v, want %v (%v)", ch.Widening, c.widening, ch.Reasons)
			}
			if c.reason != "" && !slices.ContainsFunc(ch.Reasons, func(r string) bool { return strings.Contains(r, c.reason) }) {
				t.Fatalf("reasons %v, want one containing %q", ch.Reasons, c.reason)
			}
		})
	}
	if ch := Classify(nil, mustDoc(t, base)); !ch.Widening {
		t.Fatal("no active policy: widening")
	}
}

// ---------------------------------------------------------------------------------------------------------------
// Property: a change the classification lets through without step-up never returns a value the old configuration
// hid, on a corpus of mail list outputs.

var wideningPlanted = []string{"alice@corp.example", "bob@other.example", "4111 1111 1111 1111", "+1 202 555 0143",
	"482913", "plainwordone", "plainwordtwo", "DE89370400440532013000", "TCK-123456"}

func wideningOutput(t *rapid.T) []byte {
	n := rapid.IntRange(1, 3).Draw(t, "items")
	items := make([]any, n)
	words := append(slices.Clone(wideningPlanted), "your verification code is", "hello", "reset your password")
	for i := range items {
		items[i] = map[string]any{
			"id": fmt.Sprint(i),
			"from": map[string]any{"name": rapid.SampledFrom([]string{"Ann", "Bank", "plainwordtwo"}).Draw(t, "name"),
				"address": rapid.SampledFrom([]string{"ann@corp.example", "alerts@bank.example", "noreply@accounts.example"}).Draw(t, "from")},
			"subject": strings.Join(rapid.SliceOfN(rapid.SampledFrom(words), 0, 3).Draw(t, "subject"), " "),
			"snippet": strings.Join(rapid.SliceOfN(rapid.SampledFrom(words), 0, 5).Draw(t, "snippet"), " "),
			"date":    "2026-12-01",
			"labels":  []any{rapid.SampledFrom([]string{"INBOX", "WORK", "BANK"}).Draw(t, "label")},
		}
	}
	b, _ := json.Marshal(map[string]any{"items": items})
	return b
}

var docActions = []DataAction{ActionDrop, ActionWithhold, ActionMask, ActionFlag, ActionKeep}

func genDataRule(t *rapid.T, name string) DataRule {
	var m DataRuleMatch
	switch rapid.IntRange(0, 6).Draw(t, name+"-kind") {
	case 0:
		m.Detector = &DetectorMatch{Name: rapid.SampledFrom([]string{"email", "card", "phone", "otp", "iban", "auth_link"}).Draw(t, name+"-det")}
	case 1:
		m.Value = &ValueMatch{Regex: rapid.SampledFrom([]string{`plainword\w+`, `\d{6}`, `corp`}).Draw(t, name+"-re")}
	case 2:
		m.From = List{rapid.SampledFrom([]string{"*@corp.example", "*@bank.example", "*"}).Draw(t, name+"-from")}
	case 3:
		m.Path = rapid.SampledFrom([]string{"items[*].snippet", "items[*].subject", "items[*].from.address", "items[*].from"}).Draw(t, name+"-path")
	case 4:
		m.Item = screen.ItemAuthMail
	case 5:
		m.Scope = map[string]string{rapid.SampledFrom([]string{"labels", "mailbox"}).Draw(t, name+"-part"): rapid.SampledFrom([]string{"WORK", "BANK", "*", "me@corp.example"}).Draw(t, name+"-scope")}
	default:
		m.Detector = &DetectorMatch{Name: "ticket", Regex: `TCK-[0-9]{6}`}
	}
	if rapid.IntRange(0, 3).Draw(t, name+"-and") == 0 {
		m.From = List{rapid.SampledFrom([]string{"*@corp.example", "*@accounts.example"}).Draw(t, name+"-from2")}
	}
	r := DataRule{Name: name, Match: m, Action: rapid.SampledFrom(docActions).Draw(t, name+"-action"),
		Unit: rapid.SampledFrom([]string{"", "span", "field", "item"}).Draw(t, name+"-unit")}
	if m.Item != "" && r.Unit == "span" {
		r.Unit = "item"
	}
	if rapid.Bool().Draw(t, name+"-kindonly") {
		r.Marker = "kind"
	}
	if rapid.IntRange(0, 4).Draw(t, name+"-sinks") == 0 {
		r.Sinks = List{rapid.SampledFrom([]string{"log", "response"}).Draw(t, name+"-sink")}
	}
	if r.Action == ActionWithhold && rapid.Bool().Draw(t, name+"-ttl") {
		r.TTL = Duration(time.Duration(rapid.IntRange(1, 72).Draw(t, name+"-hours")) * time.Hour)
	}
	return r
}

func genLock(t *rapid.T, name string) Lock {
	return Lock{Connection: rapid.SampledFrom([]string{"work-mail", "*", "other"}).Draw(t, name+"-con"),
		Scope:     map[string]string{"labels": rapid.SampledFrom([]string{"*", "BANK", "WORK"}).Draw(t, name+"-scope")},
		NeverPass: rapid.SliceOfNDistinct(rapid.SampledFrom([]string{"otp", "auth_link", "auth_mail"}), 1, 3, rapid.ID[string]).Draw(t, name+"-classes")}
}

func genMasking(t *rapid.T) *Masking {
	m := &Masking{}
	for i := range rapid.IntRange(0, 4).Draw(t, "rules") {
		m.Rules = append(m.Rules, genDataRule(t, fmt.Sprintf("r%d", i)))
	}
	for i := range rapid.IntRange(0, 2).Draw(t, "locks") {
		m.Locks = append(m.Locks, genLock(t, fmt.Sprintf("l%d", i)))
	}
	return m
}

func cloneMasking(m *Masking) *Masking {
	b, _ := json.Marshal(m)
	var out Masking
	_ = json.Unmarshal(b, &out)
	return &out
}

// mutate applies one random edit, narrowing or not.
func mutateMasking(t *rapid.T, m *Masking) *Masking {
	n := cloneMasking(m)
	pick := func() *DataRule {
		if len(n.Rules) == 0 {
			return nil
		}
		return &n.Rules[rapid.IntRange(0, len(n.Rules)-1).Draw(t, "which")]
	}
	switch rapid.IntRange(0, 9).Draw(t, "edit") {
	case 0:
		name := fmt.Sprintf("new%d", rapid.IntRange(0, 1<<20).Draw(t, "newname"))
		if !slices.ContainsFunc(n.Rules, func(r DataRule) bool { return r.Name == name }) {
			n.Rules = append(n.Rules, genDataRule(t, name))
		}
	case 1:
		if len(n.Rules) > 0 {
			i := rapid.IntRange(0, len(n.Rules)-1).Draw(t, "del")
			n.Rules = slices.Delete(n.Rules, i, i+1)
		}
	case 2:
		if r := pick(); r != nil {
			r.Action = rapid.SampledFrom(docActions).Draw(t, "action")
			if r.Action != ActionWithhold {
				r.TTL = 0
			}
		}
	case 3:
		if r := pick(); r != nil {
			r.Unit = rapid.SampledFrom([]string{"", "span", "field", "item"}).Draw(t, "unit")
			if r.Match.Item != "" && r.Unit == "span" {
				r.Unit = "item"
			}
		}
	case 4:
		if r := pick(); r != nil {
			r.Marker = rapid.SampledFrom([]string{"", "full", "kind"}).Draw(t, "marker")
		}
	case 5:
		if r := pick(); r != nil {
			r.Sinks = rapid.SampledFrom([]List{nil, {"log"}, {"response"}, {"log", "response"}}).Draw(t, "sinks")
		}
	case 6:
		n.Locks = append(n.Locks, genLock(t, "newlock"))
	case 7:
		if len(n.Locks) > 0 {
			i := rapid.IntRange(0, len(n.Locks)-1).Draw(t, "dellock")
			n.Locks = slices.Delete(n.Locks, i, i+1)
		}
	case 8:
		if r := pick(); r != nil {
			r.Match.From = List{rapid.SampledFrom([]string{"*@corp.example", "*@bank.example", "*"}).Draw(t, "from")}
		}
	default:
		if r := pick(); r != nil && r.Action == ActionWithhold {
			r.TTL = Duration(time.Duration(rapid.IntRange(1, 72).Draw(t, "ttl")) * time.Hour)
		}
	}
	return n
}

// docWith returns a normalised, compiled document with the masking section m.
func docWith(t *rapid.T, m *Masking) (*Document, *Policy) {
	for i := range m.Rules {
		// A keep without a detector acts on the field; unit span is refused at save.
		if r := &m.Rules[i]; r.Action == ActionKeep && r.Unit == "span" && r.Match.Detector == nil {
			r.Unit = "field"
		}
	}
	doc := &Document{Version: 1, Masking: m}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	d, p, err := parseNamed(b)
	if err != nil {
		t.Fatalf("generated document: %v\n%s", err, b)
	}
	return d, p
}

func shown(p *Policy, fm *manifest.ContentMap, out []byte, mailbox string) []string {
	r := p.ScreenContent(context.Background(), contentConn, contentOp, fm, map[string]string{"mailbox": mailbox}, out)
	var v []string
	for _, s := range wideningPlanted {
		if strings.Contains(string(r.Response.JSON), s) {
			v = append(v, s)
		}
	}
	return v
}

func TestNotWideningNeverShowsMore(t *testing.T) {
	fm := firstPartyIndex(t).FieldMap("google.message.list")
	rapid.Check(t, func(t *rapid.T) {
		old := genMasking(t)
		next := old
		for range rapid.IntRange(1, 3).Draw(t, "edits") {
			next = mutateMasking(t, next)
		}
		od, op := docWith(t, old)
		nd, np := docWith(t, next)
		if IsWidening(od, nd) {
			return
		}
		out := wideningOutput(t)
		mailbox := rapid.SampledFrom([]string{"me@corp.example", "you@corp.example"}).Draw(t, "mailbox")
		was := shown(op, fm, out, mailbox)
		for _, s := range shown(np, fm, out, mailbox) {
			if !slices.Contains(was, s) {
				t.Fatalf("not classified as widening, yet %q is now shown", s)
			}
		}
	})
}

// Property: inside a locked scope no data rule set, keeps and flags written by an admin included, lets a one-time
// code, an auth link or an auth-mail item through.
func TestLockedScopeNeverPasses(t *testing.T) {
	ix := firstPartyIndex(t)
	fm := ix.FieldMap("google.message.list")
	const code = "482913"
	const link = "https://accounts.example/reset?token=Zk3q9TnVb2Lw8Rx4Hc6Jm1Pa5Ys7Ue0D"
	rapid.Check(t, func(t *rapid.T) {
		m := genMasking(t)
		for i := range rapid.IntRange(0, 3).Draw(t, "keeps") {
			r := genDataRule(t, fmt.Sprintf("k%d", i))
			r.Action = rapid.SampledFrom([]DataAction{ActionKeep, ActionFlag, ActionMask}).Draw(t, "loose")
			r.TTL = 0
			m.Rules = append(m.Rules, r)
		}
		m.Locks = append(m.Locks, Lock{Connection: "work-mail", Scope: map[string]string{"mailbox": "*"},
			NeverPass: List{"otp", "auth_link", "auth_mail"}})
		_, p := docWith(t, m)
		items := []any{
			map[string]any{"id": "1", "from": map[string]any{"address": "ann@corp.example"}, "subject": "hi",
				"snippet": "Your verification code is " + code + ".", "labels": []any{"INBOX"}},
			map[string]any{"id": "2", "from": map[string]any{"address": "ann@corp.example"}, "subject": "link",
				"snippet": "Open " + link + " to continue", "labels": []any{"INBOX"}},
			map[string]any{"id": "3", "from": map[string]any{"name": "plainwordauthmail", "address": "noreply@accounts.example"},
				"subject": "Your sign-in code", "snippet": "Your verification code is " + code, "labels": []any{"INBOX"}},
		}
		out, _ := json.Marshal(map[string]any{"items": items})
		r := p.ScreenContent(context.Background(), contentConn, contentOp, fm, nil, out)
		for _, s := range []string{code, "Zk3q9TnVb2Lw8Rx4Hc6Jm1Pa5Ys7Ue0D", "plainwordauthmail"} {
			if strings.Contains(string(r.Response.JSON), s) || strings.Contains(string(r.Log), s) {
				t.Fatalf("%q passed a locked scope: %s", s, r.Response.JSON)
			}
			// Nor is it withheld, where an approval could release it: a lock drops.
			for _, w := range r.Response.Withheld {
				if strings.Contains(string(w.Value), s) {
					t.Fatalf("%q was withheld inside a locked scope (%s)", s, w.Path)
				}
			}
		}
	})
}

// Property: random trust and modes changes are widening exactly when something is added to a trust list or flag,
// a connection's trust entry is removed while connector entries exist, a mode moves away from enforce, or taint is
// switched off.
func TestTrustAndModesWideningProperty(t *testing.T) {
	labels := []string{string(conID("a")), string(conID("b"))}
	genSpec := func(t *rapid.T, l string) TrustSpec {
		return TrustSpec{
			Domains:       rapid.SliceOfNDistinct(rapid.SampledFrom([]string{"x.example", "y.example"}), 0, 2, rapid.ID[string]).Draw(t, l+"d"),
			Authors:       rapid.SliceOfNDistinct(rapid.SampledFrom([]string{"bot", "ann"}), 0, 2, rapid.ID[string]).Draw(t, l+"a"),
			Collaborators: rapid.Bool().Draw(t, l+"c"),
		}
	}
	modes := []Mode{"", ModeEnforce, ModeAudit, ModePermissive}
	gen := func(t *rapid.T, p string) (*Trust, *Modes) {
		tr := &Trust{Connections: map[string]TrustSpec{}, Connectors: map[string]TrustSpec{}}
		md := &Modes{Default: rapid.SampledFrom(modes).Draw(t, p+"def"), Connections: map[string]ModeSpec{}}
		for _, l := range labels {
			if rapid.Bool().Draw(t, p+l+"t") {
				tr.Connections[l] = genSpec(t, p+l)
			}
			if rapid.Bool().Draw(t, p+l+"m") {
				s := ModeSpec{Mode: rapid.SampledFrom(modes[1:]).Draw(t, p+l+"mode")}
				if rapid.Bool().Draw(t, p+l+"taint") {
					off := false
					s.Taint = &off
				}
				md.Connections[l] = s
			}
		}
		if rapid.Bool().Draw(t, p+"gh") {
			tr.Connectors["github"] = genSpec(t, p+"gh")
		}
		return tr, md
	}
	rapid.Check(t, func(t *rapid.T) {
		pt, pm := gen(t, "p")
		nt, nm := gen(t, "n")
		prev, err := normalisedDoc(&Document{Version: 1, Trust: pt, Modes: pm})
		if err != nil {
			t.Fatal(err)
		}
		next, err := normalisedDoc(&Document{Version: 1, Trust: nt, Modes: nm})
		if err != nil {
			t.Fatal(err)
		}
		want := referenceWidening(prev, next, labels)
		if got := IsWidening(prev, next); got != want {
			t.Fatalf("IsWidening %v, reference %v: %v", got, want, WideningReasons(prev, next))
		}
	})
}

func normalisedDoc(d *Document) (*Document, error) {
	b, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	return documentNamed(b)
}

// referenceWidening is the plain reading of the rules for trust and modes.
func referenceWidening(p, n *Document, labels []string) bool {
	trust := func(d *Document) *Trust {
		if d.Trust == nil {
			return &Trust{}
		}
		return d.Trust
	}
	md := func(d *Document) *Modes {
		if d.Modes == nil {
			return &Modes{}
		}
		return d.Modes
	}
	adds := func(o, x TrustSpec) bool {
		return !subset(x.Domains, o.Domains) || !subset(x.Authors, o.Authors) || !subset(x.Orgs, o.Orgs) ||
			(x.Collaborators && !o.Collaborators) || (x.OwnChats && !o.OwnChats)
	}
	pt, nt := trust(p), trust(n)
	for k, x := range nt.Connectors {
		if adds(pt.Connectors[k], x) {
			return true
		}
	}
	for k, x := range nt.Connections {
		if adds(pt.Connections[k], x) {
			return true
		}
	}
	if len(nt.Connectors) > 0 {
		for k := range pt.Connections {
			if _, ok := nt.Connections[k]; !ok {
				return true
			}
		}
	}
	// Modes: what the runtime applies (FilterConnection's mode, which the taint package reads), not the classifier's
	// ranking, for every label and for a connection the section doesn't name.
	runtime := func(d *Document, label string) string {
		pol, err := Compile(d)
		if err != nil {
			panic(err)
		}
		c, _ := pol.FilterConnection(core.ConnectionRef{ID: conID(label), Label: label, Connector: "github"})
		return c.Mode
	}
	rank := map[string]int{"enforce": 2, "audit": 1, "permissive": 0}
	pm, nm := md(p), md(n)
	for _, l := range append(slices.Clone(labels), "unnamed") {
		if rank[runtime(n, l)] < rank[runtime(p, l)] {
			return true
		}
		taint := func(m *Modes) bool {
			s, ok := m.Connections[l]
			return !ok || s.Taint == nil || *s.Taint
		}
		if taint(pm) && !taint(nm) {
			return true
		}
	}
	return false
}

// Removing a lock is one line in plain words: the files sections' binary default, which the lock set for its
// connection, isn't listed again per connection.
func TestLockRemovalIsOneLine(t *testing.T) {
	const withLock = `
connections:
  github: {}
  google-2: {}
  slack: {}
masking:
  locks:
    - { connection: google-2, scope: { mailbox: "*" }, never_pass: [auth_link, auth_mail, otp] }
`
	prev := mustDoc(t, withLock)
	next := mustDoc(t, strings.Replace(withLock, "masking:\n  locks:\n    - { connection: google-2, scope: { mailbox: \"*\" }, never_pass: [auth_link, auth_mail, otp] }\n", "", 1))
	r := allByLabel(WideningReasons(prev, next))
	want := "the lock of connection google-2 is removed: sign-in links, sign-in mail and one-time codes may reach agents, " +
		"and its binary files no longer need approval by default"
	if len(r) != 1 || r[0] != want {
		t.Fatalf("reasons %q, want [%q]", r, want)
	}
}
