package policy

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
)

// accountCtx is the Ctx the gateway's Describe gives op code: no requests, but the connection's pinned account.
type accountCtx struct {
	offlineCtx
	account string
}

func (c accountCtx) Connection() kit.Connection {
	return kit.Connection{ID: "con_cal", Label: "mail", Connector: "google", Account: c.account}
}

// A calendar has two spellings, "primary" and the account's address. A rule on the address covers calls that say
// "primary" (and the other way round), since both canonicalise to the pinned account; a rule can't be written on
// "primary", which has no canonical form without a connection.
func TestCalendarPrimaryAndAddressAreOneTarget(t *testing.T) {
	canon := NewTargetCanon(google.Connector())
	const account = "alice.tester@example.com"
	call := func(t *testing.T, calendar string) core.Descriptor {
		t.Helper()
		in := `{"calendar":"` + calendar + `","event":"ev1"}`
		described, err := google.EventGet.Describe(accountCtx{offlineCtx{context.Background()}, account}, json.RawMessage(in))
		if err != nil {
			t.Fatalf("describe %s: %v", calendar, err)
		}
		return desc(op("google.calendar.event.get", "read", 1), func(d *core.Descriptor) {
			d.Connection.Connector = "google"
			d.Targets = described.Targets
			d.Args = described.Args
		})
	}
	for _, spelling := range []string{"primary", "Alice.Tester@Example.com", account} {
		d := call(t, spelling)
		if got := d.Targets["calendar"]; len(got) != 1 || got[0] != account {
			t.Fatalf("%s: targets %v", spelling, d.Targets)
		}
		for _, ruleValue := range []string{"Alice.Tester@EXAMPLE.com", account} {
			src := "version: 1\nrules:\n  - {id: all, match: {op: {kind: read}}, outcome: allow}\n" +
				"  - {id: cal, match: {targets: {calendar: [\"" + ruleValue + "\"]}}, outcome: deny}\n"
			_, p, err := parse([]byte(src), WithTargetCanon(canon))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if p.conns["github-org"] == nil {
				p.conns["github-org"] = &compiledConn{topDirect: map[string]bool{}}
			}
			if got := decide(p, d); got.Outcome != core.OutcomeDeny {
				t.Errorf("call on %q, rule on %q: %s %v", spelling, ruleValue, got.Outcome, got.Rules)
			}
		}
	}
	// Another calendar is not covered.
	other := call(t, "team.kelso@group.calendar.google.com")
	if other.Targets["calendar"][0] == account {
		t.Fatalf("another calendar canonicalised to the account: %v", other.Targets)
	}
	// Without a pinned account "primary" is unresolved, never guessed.
	if _, err := google.EventGet.Describe(accountCtx{offlineCtx{context.Background()}, ""}, json.RawMessage(`{"calendar":"primary","event":"ev1"}`)); err == nil {
		t.Fatal("primary resolved without an account")
	}
	// A rule on "primary" is refused when the policy is saved: it would name no calendar.
	_, err := ParseDocument([]byte(`{version: 1, rules: [{id: r, match: {targets: {calendar: [primary]}}, outcome: deny}]}`),
		WithTargetCanon(canon))
	var pe *ParseError
	if !errors.As(err, &pe) || !strings.HasPrefix(pe.Path, "rules[0].match.targets.") {
		t.Fatalf("rule on primary: %v", err)
	}
}

// googleCall is the descriptor of a google op call as Describe builds it, with the kind, risk, effects and flow of the
// op's manifest entry, on the connection github-org (so the policy's permission settings for it apply).
func googleCall(t *testing.T, id, input string) core.Descriptor {
	t.Helper()
	mf, err := manifests.Get("google", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	for _, mo := range m.Ops {
		if mo.ID != id {
			continue
		}
		for _, o := range google.Connector().Ops {
			if o.Definition().ID != id {
				continue
			}
			d, err := o.Describe(accountCtx{offlineCtx{context.Background()}, "alice.tester@example.com"}, json.RawMessage(input))
			if err != nil {
				t.Fatalf("describe %s %s: %v", id, input, err)
			}
			return desc(op(id, mo.Kind, mo.Risk, mo.Effects...), flow(mo.Flow...), func(c *core.Descriptor) {
				c.Connection.Connector = "google"
				c.Args = d.Args
				maps.Copy(c.Targets, d.Targets)
			})
		}
	}
	t.Fatalf("no google op %s", id)
	return core.Descriptor{}
}

// Under trusted-writes, saving and changing a draft runs at once (risk 2, nothing leaves the mailbox), sending a draft
// and trash or untrash ask (risk 3, as a mail send and a label change), and deleting a draft or an event asks a person
// (floor: destructive). Recipient rules hold for drafts as for mail: a deny of a recipient refuses saving or sending a
// draft to them under any spelling, in any of to, cc and bcc. (A call without the target counts as every value, 07, so
// the rules are scoped to the ops that name it.)
func TestGoogleDraftTrashAndDeletePolicy(t *testing.T) {
	allow, ask, deny := core.OutcomeAllow, core.OutcomeAsk, core.OutcomeDeny
	draft := `{"to":["ann@example.com"],"subject":"s","body":"b"}`
	calls := []struct {
		id, input string
		want      core.Outcome
		human     bool
	}{
		{"google.draft.list", `{}`, allow, false},
		{"google.draft.get", `{"id":"r1"}`, allow, false},
		{"google.draft.create", draft, allow, false},
		{"google.draft.update", `{"id":"r1","to":["ann@example.com"],"subject":"s","body":"b"}`, allow, false},
		{"google.draft.send", `{"id":"r1","version":"m1","to":["ann@example.com"]}`, ask, false},
		{"google.draft.delete", `{"id":"r1"}`, ask, true},
		{"google.message.trash", `{"id":"m1"}`, ask, false},
		{"google.message.untrash", `{"id":"m1"}`, ask, false},
		{"google.calendar.event.delete", `{"calendar":"primary","event":"ev1"}`, ask, true},
		{"google.calendar.event.delete", `{"calendar":"primary","event":"ev1","send_updates":"all","attendees":["bob@example.com"]}`, ask, true},
	}
	p := mustPolicy(t, "version: 1\nconnections: { github-org: { shortcut: trusted-writes } }\n")
	for _, c := range calls {
		dec := decide(p, googleCall(t, c.id, c.input))
		if dec.Outcome != c.want || c.human && !dec.Approvers.HumanOnly {
			t.Errorf("%s %s: %s %+v, want %s (human %v)", c.id, c.input, dec.Outcome, dec.Approvers, c.want, c.human)
		}
	}

	canon := NewTargetCanon(google.Connector())
	_, rp, err := parse([]byte(`version: 1
connections: { github-org: { shortcut: trusted-writes } }
rules:
  - { id: no-mallory, match: { op: { id: ["google.draft.*"] }, targets: { recipient: ["Mallory@Outside.example.net"] } }, outcome: deny }
  - { id: no-carol, match: { op: { id: ["google.calendar.*"] }, targets: { attendee: ["carol@example.com"] } }, outcome: deny }
`), WithTargetCanon(canon))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		id, input string
		want      core.Outcome
	}{
		{"google.draft.create", draft, allow},
		{"google.draft.create", `{"to":["ann@example.com"],"bcc":["\"Ann\" <MALLORY@outside.example.net>"],"subject":"s","body":"b"}`, deny},
		{"google.draft.update", `{"id":"r1","cc":["mallory@outside.example.net"],"subject":"s","body":"b"}`, deny},
		{"google.draft.send", `{"id":"r1","version":"m1","to":["ann@example.com"]}`, ask},
		{"google.draft.send", `{"id":"r1","version":"m1","to":["ann@example.com"],"bcc":["mallory@outside.example.net"]}`, deny},
		{"google.calendar.event.delete", `{"calendar":"primary","event":"ev1","send_updates":"all","attendees":["bob@example.com"]}`, ask},
		{"google.calendar.event.delete", `{"calendar":"primary","event":"ev1","send_updates":"all","attendees":["bob@example.com","Carol@Example.com"]}`, deny},
	} {
		if got := decide(rp, googleCall(t, c.id, c.input)); got.Outcome != c.want {
			t.Errorf("%s %s: %s %v, want %s", c.id, c.input, got.Outcome, got.Rules, c.want)
		}
	}
}

// google.draft.send is a send of its own, not google.message.send: a recipient rule scoped to google.message.send
// doesn't cover it. Both ops name every recipient in the rule field recipient, so one rule scoped to both (the
// documented form) holds for mail and drafts alike, in any of to, cc and bcc.
func TestGoogleRecipientRulesCoverBothSends(t *testing.T) {
	canon := NewTargetCanon(google.Connector())
	policy := func(ops string) *Policy {
		t.Helper()
		_, p, err := parse([]byte(`version: 1
connections: { github-org: { shortcut: trusted-writes } }
rules:
  - { id: no-mallory, match: { op: { id: [`+ops+`] }, targets: { recipient: ["mallory@outside.example.net"] } }, outcome: deny }
`), WithTargetCanon(canon))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	send := googleCall(t, "google.message.send", `{"to":["ann@example.com"],"cc":["Mallory@Outside.example.net"],"subject":"s","body":"b"}`)
	draftSend := googleCall(t, "google.draft.send", `{"id":"r1","version":"m1","to":["ann@example.com"],"bcc":["MALLORY@outside.example.net"]}`)

	only := policy(`"google.message.send"`)
	if got := decide(only, send).Outcome; got != core.OutcomeDeny {
		t.Errorf("message.send under a message.send rule: %s", got)
	}
	if got := decide(only, draftSend).Outcome; got == core.OutcomeDeny {
		t.Errorf("a message.send rule covers draft.send (%s): the docs say it doesn't", got)
	}
	both := policy(`"google.message.send", "google.draft.*"`)
	for _, d := range []core.Descriptor{send, draftSend} {
		if got := decide(both, d); got.Outcome != core.OutcomeDeny || !slices.Contains(got.Rules, "no-mallory") {
			t.Errorf("%s under the shared rule: %s %v", d.Op.ID, got.Outcome, got.Rules)
		}
	}
	if got := decide(both, googleCall(t, "google.draft.send", `{"id":"r1","version":"m1","to":["ann@example.com"]}`)).Outcome; got != core.OutcomeAsk {
		t.Errorf("draft.send to others under the shared rule: %s", got)
	}
}
