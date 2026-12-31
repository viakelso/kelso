package policy

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
)

// firstPartyIndex indexes the field maps of the first-party manifests.
func firstPartyIndex(t testing.TB) *FieldMapIndex {
	t.Helper()
	var ms []*manifest.Manifest
	for _, id := range []string{"github", "slack", "google"} {
		mf, err := manifests.Get(id, 1)
		if err != nil {
			t.Fatal(err)
		}
		m, err := manifest.Decode(mf.JSON)
		if err != nil {
			t.Fatal(err)
		}
		ms = append(ms, &m)
	}
	return NewFieldMapIndex(ms...)
}

var contentDoc = `
version: 1
connections:
  work-mail: { shortcut: read-only }
  github-org: {}
masking:
  rules:
    - name: bank-mail
      match: { connection: work-mail, path: "items[*].from.address", value: { glob: "*@bank.example" } }
      action: drop
      unit: item
    - name: cards
      match: { detector: card }
      action: mask
      marker: kind
    - name: tickets
      match: { detector: { name: ticket, regex: "TCK-[0-9]{6}" }, min_score: 0.5 }
      action: withhold
      ttl: 72h
    - name: legal-box
      match: { connection: ` + string(conID("work-mail")) + `, scope: { mailbox: "legal@corp.example" } }
      action: withhold
  locks:
    - { connection: work-mail, scope: { mailbox: "*" }, never_pass: [otp, auth_mail, auth_link] }
  profiles: { agents: [] }
trust:
  connectors:
    github: { orgs: [acme], collaborators: true }
  connections:
    work-mail: { domains: [Corp.Example] }
modes:
  default: audit
  connections:
    work-mail: { mode: enforce, scopes: { "labels:public": permissive }, taint: true }
`

func TestContentSectionsParseAndRoundTrip(t *testing.T) {
	doc, p, err := parseNamed([]byte(contentDoc), WithFieldMaps(firstPartyIndex(t)))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(doc.Masking.Rules); n != 4 {
		t.Fatalf("%d rules", n)
	}
	if d := doc.Masking.Rules[2].Match.Detector; d == nil || d.Name != "ticket" || d.Regex == "" {
		t.Fatalf("detector %+v", d)
	}
	if got := doc.Trust.Connections[string(conID("work-mail"))].Domains; !slices.Equal(got, List{"corp.example"}) {
		t.Fatalf("domains not normalised: %v", got)
	}
	if doc.Modes.Connections[string(conID("work-mail"))].Mode != ModeEnforce {
		t.Fatal("mode")
	}
	// The canonical JSON reads back to the same document and hash (stored versions load).
	canon, err := doc.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	doc2, p2, err := parseNamed(canon)
	if err != nil {
		t.Fatalf("canonical form does not parse: %v\n%s", err, canon)
	}
	if p.Hash() != p2.Hash() {
		t.Fatalf("hash changed through the canonical form\n%s", canon)
	}
	c2, _ := doc2.Canonical()
	if string(c2) != string(canon) {
		t.Fatalf("canonical form not stable:\n%s\n%s", canon, c2)
	}
}

// An absent and an empty masking section are the same document, with one hash.
func TestEmptyContentSectionsHashAsAbsent(t *testing.T) {
	base := "version: 1\nconnections: { github-org: {} }\n"
	_, a, err := parseNamed([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	for _, extra := range []string{"masking: {}\n", "masking: { rules: [], locks: [] }\n", "trust: {}\n", "modes: {}\n"} {
		_, b, err := parseNamed([]byte(base + extra))
		if err != nil {
			t.Fatalf("%q: %v", extra, err)
		}
		if a.Hash() != b.Hash() {
			t.Errorf("%q changes the hash", extra)
		}
	}
}

func TestContentSectionErrors(t *testing.T) {
	secret := canary.New("masking")
	cases := []struct{ name, yaml, path string }{
		{"no name", `masking: { rules: [ { match: { detector: otp }, action: drop } ] }`, "masking.rules[0].name"},
		{"dup name", `masking: { rules: [ { name: a, match: { detector: otp }, action: drop }, { name: a, match: { detector: card }, action: drop } ] }`, "masking.rules[1].name"},
		{"hash is refused", `masking: { rules: [ { name: a, match: { detector: email }, action: hash } ] }`, "masking.rules[0].action"},
		{"pseudonymize is refused", `masking: { rules: [ { name: a, match: { detector: email }, action: pseudonymize } ] }`, "masking.rules[0].action"},
		{"unknown action", `masking: { rules: [ { name: a, match: { detector: email }, action: shred } ] }`, "masking.rules[0].action"},
		{"unit", `masking: { rules: [ { name: a, match: { detector: email }, action: drop, unit: page } ] }`, "masking.rules[0].unit"},
		{"span keep", `masking: { rules: [ { name: a, match: { value: { regex: "x+" } }, action: keep, unit: span } ] }`, "masking.rules[0].unit"},
		{"marker", `masking: { rules: [ { name: a, match: { detector: email }, action: drop, marker: none } ] }`, "masking.rules[0].marker"},
		{"sink", `masking: { rules: [ { name: a, match: { detector: email }, action: drop, sinks: [stdout] } ] }`, "masking.rules[0].sinks[0]"},
		{"detokenize", `masking: { rules: [ { name: a, match: { detector: email }, action: drop, detokenize: allow } ] }`, "masking.rules[0].detokenize"},
		{"ttl range", `masking: { rules: [ { name: a, match: { detector: email }, action: withhold, ttl: 8760h } ] }`, "masking.rules[0].ttl"},
		{"ttl not withhold", `masking: { rules: [ { name: a, match: { detector: email }, action: drop, ttl: 1h } ] }`, "masking.rules[0].ttl"},
		{"bad path", `masking: { rules: [ { name: a, match: { path: "items[" }, action: drop } ] }`, "masking.rules[0].match.path"},
		{"scope partition", `masking: { rules: [ { name: a, match: { scope: { folder: x } }, action: drop } ] }`, "masking.rules[0].match.scope.folder"},
		{"value two", `masking: { rules: [ { name: a, match: { value: { glob: "a*", regex: "b" } }, action: drop } ] }`, "masking.rules[0].match.value"},
		{"value empty equals", `masking: { rules: [ { name: a, match: { value: { equals: "" } }, action: drop } ] }`, "masking.rules[0].match.value.equals"},
		{"value regex", `masking: { rules: [ { name: a, match: { value: { regex: "(` + secret + `" } }, action: drop } ] }`, "masking.rules[0].match.value.regex"},
		{"value regex long", `masking: { rules: [ { name: a, match: { value: { regex: "` + strings.Repeat("a", 1025) + `" } }, action: drop } ] }`, "masking.rules[0].match.value.regex"},
		{"detector unknown", `masking: { rules: [ { name: a, match: { detector: person }, action: drop } ] }`, "masking.rules[0].match.detector.name"},
		{"detector regex builtin name", `masking: { rules: [ { name: a, match: { detector: { name: otp, regex: "x" } }, action: drop } ] }`, "masking.rules[0].match.detector.name"},
		{"detector regex bad", `masking: { rules: [ { name: a, match: { detector: { name: mine, regex: "[` + secret + `" } }, action: drop } ] }`, "masking.rules[0].match.detector.regex"},
		{"detector and item", `masking: { rules: [ { name: a, match: { detector: otp, item: auth_mail }, action: drop } ] }`, "masking.rules[0].match.detector"},
		{"item class", `masking: { rules: [ { name: a, match: { item: newsletter }, action: drop } ] }`, "masking.rules[0].match.item"},
		{"item span", `masking: { rules: [ { name: a, match: { item: auth_mail }, action: drop, unit: span } ] }`, "masking.rules[0].unit"},
		{"min_score alone", `masking: { rules: [ { name: a, match: { min_score: 0.5 }, action: drop } ] }`, "masking.rules[0].match.min_score"},
		{"min_score range", `masking: { rules: [ { name: a, match: { detector: otp, min_score: 2 }, action: drop } ] }`, "masking.rules[0].match.min_score"},
		{"principal kind", `masking: { rules: [ { name: a, match: { principal: { kinds: [robot] } }, action: drop } ] }`, "masking.rules[0].match.principal.kinds[0]"},
		{"connection", `masking: { rules: [ { name: a, match: { connection: "a b" }, action: drop } ] }`, "masking.rules[0].match.connection"},
		{"op glob", `masking: { rules: [ { name: a, match: { op: "***" }, action: drop } ] }`, "masking.rules[0].match.op[0]"},
		{"lock class", `masking: { locks: [ { connection: m, never_pass: [card] } ] }`, "masking.locks[0].never_pass[0]"},
		{"lock no class", `masking: { locks: [ { connection: m } ] }`, "masking.locks[0].never_pass"},
		{"lock connection", `masking: { locks: [ { never_pass: [otp] } ] }`, "masking.locks[0].connection"},
		{"unknown field", `masking: { rules: [ { name: a, match: { detector: otp }, action: drop, colour: red } ] }`, ""},
		{"trust connector", `trust: { connectors: { "GitHub!": { orgs: [a] } } }`, "trust.connectors.<invalid>"},
		{"trust domain", `trust: { connections: { m: { domains: ["` + secret + `@x"] } } }`, "trust.connections.m.domains[0]"},
		{"mode", `modes: { default: strict }`, "modes.default"},
		{"connection mode", `modes: { connections: { m: { mode: off } } }`, "modes.connections.m.mode"},
		{"mode scope key", `modes: { connections: { m: { mode: audit, scopes: { "folder:x": audit } } } }`, "modes.connections.m.scopes"},
		{"mode scope value", `modes: { connections: { m: { mode: audit, scopes: { "project:x": loud } } } }`, "modes.connections.m.scopes"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := documentNamed([]byte("version: 1\n" + c.yaml + "\n"))
			var pe *ParseError
			if !errors.As(err, &pe) {
				t.Fatalf("got %v, want a ParseError", err)
			}
			if c.path != "" && pe.Path != c.path {
				t.Errorf("path %q, want %q (%v)", pe.Path, c.path, err)
			}
			if strings.Contains(err.Error(), canary.Marker) {
				t.Errorf("the error echoes a value: %v", err)
			}
		})
	}
}

func TestFieldMapChecks(t *testing.T) {
	ix := firstPartyIndex(t)
	ok := []string{
		`{ name: a, match: { op: "google.message.*", path: "items[*].from.address" }, action: drop }`,
		`{ name: a, match: { op: "google.message.list", path: "items[3].headers[name=From].value" }, action: drop }`,
		`{ name: a, match: { op: "google.message.list", path: "items" }, action: drop }`,
		`{ name: a, match: { path: "body" }, action: drop }`,
		`{ name: a, match: { scope: { labels: "INBOX" } }, action: drop }`,
		`{ name: a, match: { scope: { mailbox: "me@corp.example" } }, action: drop }`,
		`{ name: a, match: { scope: { repo: "*" } }, action: drop }`,
	}
	for _, r := range ok {
		if _, _, err := parseNamed([]byte("version: 1\nmasking: { rules: [ "+r+" ] }\n"), WithFieldMaps(ix)); err != nil {
			t.Errorf("%s: %v", r, err)
		}
	}
	bad := map[string]string{
		`{ name: a, match: { op: "google.message.get", path: "payload.secret" }, action: drop }`: "masking.rules[0].match.path",
		`{ name: a, match: { op: "nothing.*" }, action: drop }`:                                  "masking.rules[0].match.op",
		`{ name: a, match: { op: "google.message.get", scope: { repo: "x" } }, action: drop }`:   "masking.rules[0].match.scope.repo",
	}
	for r, path := range bad {
		_, _, err := parseNamed([]byte("version: 1\nmasking: { rules: [ "+r+" ] }\n"), WithFieldMaps(ix))
		var pe *ParseError
		if !errors.As(err, &pe) || pe.Path != path {
			t.Errorf("%s: got %v, want an error at %s", r, err, path)
		}
		// A stored version that fails the check still loads, with a warning.
		var warned []error
		_, p, err := parseNamed([]byte("version: 1\nmasking: { rules: [ "+r+" ] }\n"), WithFieldMaps(ix), loading(func(e error) { warned = append(warned, e) }))
		if err != nil || len(warned) != 1 || len(p.Warnings()) != 1 {
			t.Errorf("%s: loading gave %v, warnings %v", r, err, warned)
		}
	}
}

func TestFilterConnectionSelection(t *testing.T) {
	_, p, err := parseNamed([]byte(contentDoc))
	if err != nil {
		t.Fatal(err)
	}
	mail := core.ConnectionRef{ID: conID("work-mail"), Label: "work-mail", Connector: "google"}
	c, ok := p.FilterConnection(mail)
	if !ok {
		t.Fatal("work-mail is configured")
	}
	var names []string
	for _, r := range c.Rules {
		names = append(names, r.Name)
		if !r.AdminOnly {
			t.Errorf("rule %s is not marked admin-written", r.Name)
		}
	}
	if !slices.Equal(names, []string{"bank-mail", "cards", "tickets", "legal-box"}) {
		t.Fatalf("rules %v", names)
	}
	// the document's lock only: no lock comes from anywhere else
	if len(c.Locks) != 1 || c.Locks[0].Connection != string(mail.ID) {
		t.Fatalf("locks %+v", c.Locks)
	}
	if c.Mode != "enforce" {
		t.Fatalf("mode %q", c.Mode)
	}
	gh := core.ConnectionRef{ID: conID("github-org"), Label: "github-org", Connector: "github"}
	c, ok = p.FilterConnection(gh)
	if !ok || len(c.Rules) != 2 || len(c.Locks) != 0 || c.Mode != "audit" {
		t.Fatalf("github-org: ok %v, %+v", ok, c)
	}
	// Nothing configured: the default.
	_, p, err = parseNamed([]byte("version: 1\nconnections: { github-org: {} }\n"))
	if err != nil {
		t.Fatal(err)
	}
	c, ok = p.FilterConnection(mail)
	// No lock the document doesn't list: a connector's default locks are written into it when a connection is added.
	if ok || c.Mode != "enforce" || len(c.Locks) != 0 {
		t.Fatalf("default: ok %v, %+v", ok, c)
	}
}

func sameLock(a, b screen.Lock) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}

func TestDataRulesForExplain(t *testing.T) {
	_, p, err := parseNamed([]byte(contentDoc))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range p.DataRules(core.ConnectionRef{ID: conID("github-org"), Label: "github-org"}) {
		names = append(names, r.Name)
	}
	if !slices.Equal(names, []string{"cards", "tickets"}) {
		t.Fatalf("%v", names)
	}
}

var (
	contentConn = core.ConnectionRef{ID: conID("work-mail"), Label: "work-mail", Connector: "google"}
	contentOp   = screen.Op{ID: "google.message.list", PrincipalKind: "agent"}
)

func jsonString(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// With several majors of a connector declaring an op in different versions, FieldMap gives the newest version's map
// whatever the order, and FieldMapAt a given one.
func TestFieldMapIndexVersions(t *testing.T) {
	v1 := &manifest.Manifest{Ops: []manifest.Op{{ID: "x.thing.list", Version: 1, Content: &manifest.ContentMap{FreeText: []string{"old"}}}}}
	v2 := &manifest.Manifest{Ops: []manifest.Op{{ID: "x.thing.list", Version: 2, Content: &manifest.ContentMap{FreeText: []string{"new"}}}}}
	for _, ms := range [][]*manifest.Manifest{{v1, v2}, {v2, v1}} {
		ix := NewFieldMapIndex(ms...)
		if m := ix.FieldMap("x.thing.list"); m == nil || m.FreeText[0] != "new" {
			t.Fatalf("newest: %+v", m)
		}
		if m := ix.FieldMapAt("x.thing.list", 1); m == nil || m.FreeText[0] != "old" {
			t.Fatalf("v1: %+v", m)
		}
		if ix.FieldMapAt("x.thing.list", 3) != nil || ix.FieldMap("x.other.list") != nil {
			t.Fatal("unknown op or version")
		}
	}
}
