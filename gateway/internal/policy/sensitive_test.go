package policy

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/screen"
)

var mailLock = core.DefaultLock{Scope: map[string]string{"mailbox": "*"}, NeverPass: []string{"otp", "auth_link", "auth_mail"}}

func locksOn(doc *Document, label string) int {
	n := 0
	if doc.Masking != nil {
		for _, l := range doc.Masking.Locks {
			if l.Connection == string(conID(label)) {
				n++
			}
		}
	}
	return n
}

// The connector's own lock of a shared connection goes when somebody lets sensitive text through, named in the preview and in
// the confirmation before, and is back with hold; one that a person wrote stays, and the view names it.
func TestOwnLockFollowsTheSetting(t *testing.T) {
	e := newPersonalEnv(t, nil)
	ctx := context.Background()
	e.s.UseConnectorLocks(map[string][]core.DefaultLock{"github": {mailLock}})
	e.activate(t, `connections: { mine: {}, team: {} }
permissions: { shortcut: trusted-writes }
masking:
  locks:
    - { connection: team, scope: { mailbox: "*" }, never_pass: [auth_mail, otp, auth_link] }
    - { connection: mine, scope: { mailbox: "*" }, never_pass: [auth_mail, otp, auth_link] }
    - { connection: team, scope: { mailbox: "a@example.com" }, never_pass: [otp] }
`, true)
	const mark, hold = `{"shortcut": "trusted-writes", "sensitive": "mark"}`, `{"shortcut": "trusted-writes"}`
	lost := "the lock of connection " + string(e.team)
	named := func(rs []string) bool {
		return slices.ContainsFunc(rs, func(r string) bool { return strings.Contains(r, lost) }) && slices.ContainsFunc(rs, func(r string) bool { return strings.Contains(r, "reach agents, marked") })
	}
	pv, err := e.s.PreviewPermissions(ctx, e.ta, json.RawMessage(mark), nil, "en")
	if err != nil || !named(pv.WideningReasons) {
		t.Fatalf("the preview: %v %q", err, pv.WideningReasons)
	}
	view, err := e.s.Permissions(ctx, e.ta, nil, "en")
	if err != nil {
		t.Fatal(err)
	}
	lines, err := e.s.PermissionsStepUpDetails(ctx, e.ta, json.RawMessage(mark), view.ETag)
	if err != nil || !named(lines) {
		t.Fatalf("the confirmation: %v %q", err, lines)
	}
	if _, err := e.s.PutPermissions(ctx, e.ta, e.admin, json.RawMessage(mark), nil, view.ETag, false, "en"); code(err) != problem.StepUpRequired {
		t.Fatalf("let through without a confirmation: %v", err)
	}
	if view, err = e.s.PutPermissions(ctx, e.ta, e.admin, json.RawMessage(mark), nil, view.ETag, true, "en"); err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(view.Services, func(s core.PermissionService) bool { return s.ConnectionID == string(e.team) }); i < 0 || !view.Services[i].SensitiveHeldByRule {
		t.Error("the view doesn't name the lock that a person wrote")
	}
	doc := func() *Document {
		_, d, err := e.s.activeState(ctx, e.ta)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if d := doc(); locksOn(d, "team") != 1 || locksOn(d, "mine") != 1 {
		t.Fatalf("let through: %+v", d.Masking.Locks)
	}
	// The other person's connection goes on holding it back, with the lock.
	p, err := e.s.ActivePolicy(ctx, e.ta)
	if err != nil {
		t.Fatal(err)
	}
	for label, want := range map[string]string{"mine": "", "team": screen.SensitiveMark} {
		if c, _ := p.FilterConnection(core.ConnectionRef{ID: conID(label)}); c.Sensitive != want || len(c.Locks) != 1 {
			t.Errorf("%s: %+v", label, c)
		}
	}
	if view, err = e.s.PutPermissions(ctx, e.ta, e.admin, json.RawMessage(hold), nil, view.ETag, false, "en"); err != nil {
		t.Fatal(err)
	}
	if d := doc(); locksOn(d, "team") != 2 {
		t.Fatalf("held back again: %+v", d.Masking.Locks)
	}
}

// On a person's own connection the lock stays in the document and is set aside while its owner lets sensitive text through:
// the confirmation names it, and it holds again once the owner holds the text back.
func TestOwnersEntrySetsTheOwnLockAside(t *testing.T) {
	doc := mustDoc(t, `connections: { mine: {}, team: {} }
permissions: { shortcut: trusted-writes }
masking:
  locks:
    - { connection: mine, scope: { mailbox: "*" }, never_pass: [otp, auth_link, auth_mail] }
    - { connection: team, scope: { mailbox: "*" }, never_pass: [otp, auth_link, auth_mail] }
`)
	con := func(entry string) PersonalConnection {
		c := mine(nil)
		if entry != "" {
			c.Entry = mustEntry(t, entry)
		}
		c.own = []Lock{{Scope: mailLock.Scope, NeverPass: mailLock.NeverPass}}
		return c
	}
	locks := func(d *Document, c PersonalConnection) int {
		return locksOn(mergePersonal(d, []PersonalConnection{c}), "mine")
	}
	open := con(`{"shortcut": "trusted-writes", "sensitive": "mark"}`)
	if locks(doc, con("")) != 1 || locks(doc, con(`{"shortcut": "full-access"}`)) != 1 || locks(doc, open) != 0 {
		t.Error("the lock doesn't follow the owner's entry")
	}
	if m := mergePersonal(doc, []PersonalConnection{open}); locksOn(m, "team") != 1 || locksOn(doc, "mine") != 1 {
		t.Error("another connection's lock, or the document's, went")
	}
	rs := personalReasons(mergePersonal(doc, []PersonalConnection{con("")}), mergePersonal(doc, []PersonalConnection{open}), nil, open)
	if !slices.ContainsFunc(rs, func(r string) bool {
		return strings.Contains(r, "the lock of connection "+string(mineID)+" is removed")
	}) {
		t.Errorf("the owner's confirmation doesn't name the lock: %q", rs)
	}
	capped := mustDoc(t, `connections: { mine: {} }
permissions: { shortcut: trusted-writes, services: { mine: { sensitive: hold } } }
masking: { locks: [{ connection: mine, scope: { mailbox: "*" }, never_pass: [otp, auth_link, auth_mail] }] }
`)
	if locks(capped, open) != 1 {
		t.Error("the admin's hold doesn't hold")
	}
	other := mustDoc(t, `connections: { mine: {} }
masking: { locks: [{ connection: mine, scope: { mailbox: "*" }, never_pass: [otp] }] }
`)
	if m := mergePersonal(other, []PersonalConnection{open}); locksOn(m, "mine") != 1 || !heldByRule(m, core.ConnectionRef{ID: mineID}) {
		t.Error("a lock that a person wrote went, or isn't named")
	}
}

// A new shared connection gets its connector's lock unless it lets sensitive text through from the start; a person's own
// always gets it, as its owner may hold the text back later.
func TestNewConnectionsOwnLock(t *testing.T) {
	for _, c := range []struct {
		name, scope, shortcut string
		perms                 string
		want                  int
	}{
		{"balanced", "shared", ShortcutTrustedWrites, "", 1},
		{"full access", "shared", ShortcutFullAccess, "", 0},
		{"as a workspace with full access", "shared", "", "permissions: { shortcut: full-access }", 0},
		{"balanced under full access", "shared", ShortcutTrustedWrites, "permissions: { shortcut: full-access }", 1},
		{"a person's own", scopePersonal, ShortcutFullAccess, "", 1},
	} {
		doc, _, err := ensureDoc(mustDoc(t, "connections: { x: {} }\n"+c.perms+"\n"), core.ConnectionRef{ID: conID("mail"), Label: "mail", Scope: c.scope}, c.shortcut, []core.DefaultLock{mailLock})
		if err != nil || locksOn(doc, "mail") != c.want {
			t.Errorf("%s: %v %+v", c.name, err, doc)
		}
	}
}

// A service's own tools open only where nothing holds sensitive text back: neither the setting nor what a person wrote, a
// rule on whole sign-in mails included.
func TestHoldsSensitive(t *testing.T) {
	const mark = "connections: { team: {} }\npermissions: { shortcut: trusted-writes, sensitive: mark }\n"
	for name, c := range map[string]struct {
		doc  string
		want bool
	}{
		"the default":           {"connections: { team: {} }\npermissions: { shortcut: trusted-writes }\n", true},
		"let through":           {mark, false},
		"a lock":                {mark + "masking: { locks: [{ connection: team, scope: { mailbox: '*' }, never_pass: [otp] }] }\n", true},
		"another one's lock":    {mark + "masking: { locks: [{ connection: other, scope: { mailbox: '*' }, never_pass: [otp] }] }\n", false},
		"a rule on codes":       {mark + "masking: { rules: [{ name: r, match: { connection: team, detector: otp }, action: drop }] }\n", true},
		"a rule on whole mails": {mark + "masking: { rules: [{ name: r, match: { connection: team, item: auth_mail }, action: drop }] }\n", true},
		"a rule that only marks": {mark + "masking: { rules: [{ name: r, match: { connection: team, item: auth_mail }, action: flag }] }\n",
			false},
	} {
		t.Run(name, func(t *testing.T) {
			e := newPersonalEnv(t, nil)
			e.activate(t, c.doc, true)
			p, err := e.s.ActivePolicy(context.Background(), e.ta)
			if err != nil {
				t.Fatal(err)
			}
			if got := p.HoldsSensitive(core.ConnectionRef{ID: e.team, Label: "team"}); got != c.want {
				t.Errorf("held %v, want %v", got, c.want)
			}
		})
	}
}
