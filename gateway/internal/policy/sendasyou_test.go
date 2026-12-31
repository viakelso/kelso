package policy

import (
	"crypto/sha256"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

// "Send as you" (30 Send as you): messages and edits sent as a person on a connection whose
// service tells people from bots; the strictest of it and outward decides.

var (
	post   = op("slack.message.post", "write", 3, "outward")
	react  = op("slack.reaction.add", "write", 2, "outward")
	onChat = conn("slack")
	person = func(d *core.Descriptor) { d.Connection.AsPerson = true }
)

func TestSendAsYouDecides(t *testing.T) {
	pol := func(perms string) *Policy {
		return mustPolicy(t, "version: 1\nconnections: { github-org: {}, slack: {} }\npermissions: "+perms+"\n")
	}
	outwardAllowed := pol("{ shortcut: trusted-writes, outward: allow }")
	full := pol("{ shortcut: full-access }")
	fullAsk := pol("{ shortcut: full-access, send_as_you: ask }")
	slackAllows := pol("{ shortcut: trusted-writes, outward: allow, services: { slack: { send_as_you: allow } } }")
	slackFull := pol("{ shortcut: trusted-writes, services: { slack: { shortcut: full-access } } }")
	for _, c := range []struct {
		name string
		p    *Policy
		d    core.Descriptor
		want core.Outcome
		rule string
	}{
		{"outward allowed: a person's post asks", outwardAllowed, desc(post, onChat, person), core.OutcomeAsk, "permissions.send_as_you"},
		{"outward allowed: the bot posts", outwardAllowed, desc(post, onChat), core.OutcomeAllow, "permissions.outward"},
		{"a reaction is not sending as you", outwardAllowed, desc(react, onChat, person), core.OutcomeAllow, "permissions.write"},
		{"full access means full", full, desc(post, onChat, person), core.OutcomeAllow, "permissions.outward"},
		{"full access, send as you ask", fullAsk, desc(post, onChat, person), core.OutcomeAsk, "permissions.send_as_you"},
		{"a service's own allow", slackAllows, desc(post, onChat, person), core.OutcomeAllow, "permissions.outward"},
		{"a service's full-access shortcut", slackFull, desc(post, onChat, person), core.OutcomeAllow, "permissions.services.slack.outward"},
		{"outward's ask still decides", pol("{ shortcut: trusted-writes }"), desc(post, onChat, person), core.OutcomeAsk, "permissions.outward"},
	} {
		got := decide(c.p, c.d)
		if got.Outcome != c.want || len(got.Rules) == 0 || got.Rules[0] != c.rule {
			t.Errorf("%s: %s %v, want %s %s", c.name, got.Outcome, got.Rules, c.want, c.rule)
		}
	}
	// A message sent as a person is the person's to confirm, even where reviewers confirm outward.
	rev := pol("{ shortcut: reviewer-assisted, outward: allow }")
	if got := decide(rev, desc(post, onChat, person)); got.Outcome != core.OutcomeAsk || got.Approvers.Reviewers {
		t.Fatalf("reviewer-assisted: %+v", got)
	}
	if got := decide(pol("{ shortcut: reviewer-assisted }"), desc(post, onChat)); !got.Approvers.Reviewers {
		t.Fatalf("the bot's post under reviewer-assisted: %+v", got)
	}
}

func TestSendAsYouSettings(t *testing.T) {
	parse := func(perms string) *Document {
		t.Helper()
		doc, err := documentNamed([]byte("version: 1\nconnections: { github-org: {}, slack: {} }\npermissions: " + perms + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	for perms, want := range map[string]core.Outcome{
		"{ shortcut: full-access }":                    core.OutcomeAllow,
		"{ shortcut: read-only }":                      core.OutcomeDeny,
		"{ shortcut: trusted-writes }":                 core.OutcomeAsk,
		"{ shortcut: approve-writes }":                 core.OutcomeAsk,
		"{ shortcut: trusted-writes, outward: allow }": core.OutcomeAsk,
		"{ shortcut: full-access, send_as_you: deny }": core.OutcomeDeny,
	} {
		if got := parse(perms).Permissions.sendAsYou(""); got != want {
			t.Errorf("%s: %s, want %s", perms, got, want)
		}
	}
	// A value equal to what the four imply is dropped, so equal settings hash equally, and the shortcut still shows.
	doc := parse("{ shortcut: full-access, send_as_you: allow }")
	if doc.Permissions.SendAsYou != "" || shortcutOrCustom(doc.Permissions.CategoryPermissions, doc.Permissions.ConfirmBy, doc.Permissions.reach(""), doc.Permissions.sendAsYou("")) != ShortcutFullAccess {
		t.Fatalf("full-access with allow: %+v", doc.Permissions)
	}
	doc = parse("{ shortcut: full-access, send_as_you: ask }")
	if shortcutOrCustom(doc.Permissions.CategoryPermissions, doc.Permissions.ConfirmBy, doc.Permissions.reach(""), doc.Permissions.sendAsYou("")) != ShortcutCustom {
		t.Fatal("full-access asking before sending as you is a shortcut")
	}
	// A service inherits the workspace's unless it sets its own or all four.
	doc = parse("{ shortcut: full-access, send_as_you: ask, services: { slack: { outward: allow }, github-org: { shortcut: trusted-writes } } }")
	if doc.Permissions.sendAsYou("slack") != core.OutcomeAsk || doc.Permissions.sendAsYou("github-org") != core.OutcomeAsk {
		t.Fatalf("services: %+v", doc.Permissions.Services)
	}
	_, err := documentNamed([]byte("version: 1\nconnections: { slack: {} }\npermissions: { shortcut: full-access, send_as_you: maybe }\n"))
	if err == nil || !strings.Contains(err.Error(), "send_as_you") {
		t.Fatalf("invalid value: %v", err)
	}
}

func TestSendAsYouWidening(t *testing.T) {
	doc := func(perms string) *Document {
		t.Helper()
		d, err := documentNamed([]byte("version: 1\nconnections: { github-org: {}, slack: {} }\npermissions: " + perms + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	ask := doc("{ shortcut: trusted-writes, outward: allow }")
	for perms, want := range map[string]bool{
		"{ shortcut: trusted-writes, outward: allow, send_as_you: allow }":                          true,
		"{ shortcut: trusted-writes, outward: allow, services: { slack: { send_as_you: allow } } }": true,
		"{ shortcut: trusted-writes, outward: allow, send_as_you: deny }":                           false,
	} {
		r := WideningReasons(ask, doc(perms))
		if got := strings.Contains(strings.Join(r, "; "), "send_as_you is looser"); got != want {
			t.Errorf("%s: %v", perms, r)
		}
	}
}

// A version stored before the setting keeps its hash: the value its shortcut implies is left out.
func TestSendAsYouKeepsStoredHashes(t *testing.T) {
	src := byID([]byte(`{"version":1,"defaults":{"unmatched":"deny"},"connections":{"github-org":{}},"permissions":{"read":"allow","write":"allow","outward":"allow","high_risk":"allow","high_risk_touch":"each"}}`))
	p, err := parseStored(src, sha256.Sum256(src), formatCurrent)
	if err != nil {
		t.Fatalf("a version stored before the setting: %v", err)
	}
	if p.perms.sendAsYou("") != core.OutcomeAllow {
		t.Fatalf("full access: send as you %q", p.perms.sendAsYou(""))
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
	if hash(", send_as_you: allow") != p.Hash() || hash(", send_as_you: ask") == p.Hash() {
		t.Fatal("send_as_you and the stored hash")
	}
}

// A `kelso policy test` fixture says as_person for what the catalog derives from the identity probe and never puts
// in a descriptor's JSON: "Send as you" then decides a person's post, and the same fixture without it is the bot's.
func TestSendAsYouFixtures(t *testing.T) {
	p := mustPolicy(t, "version: 1\nconnections: { slack: {} }\npermissions: { shortcut: trusted-writes, outward: allow }\n")
	const d = `
  descriptor:
    connection: { label: slack, connector: slack, scope: shared }
    tier: op
    op: { id: slack.message.post, kind: write, risk: 3, effects: [outward] }`
	src := `
- name: a person's post asks` + d + `
  as_person: true
  expect: ask
  rules: [permissions.send_as_you]
- name: the bot's post is allowed` + d + `
  expect: allow
  rules: [permissions.outward]
`
	res, err := RunFixtures(p, []byte(src), testConnections)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res {
		if !r.Passed {
			t.Errorf("%s: %s", r.Name, r.Message)
		}
	}
	if len(res) != 2 {
		t.Fatalf("%d results", len(res))
	}
	if _, err := RunFixtures(p, []byte("- name: c\n  as_person: true\n  content: { op: slack.message.list@1, output: {} }\n"), testConnections); err == nil ||
		!strings.Contains(err.Error(), "as_person") {
		t.Fatalf("a content fixture with as_person: %v", err)
	}
}
