package main

import (
	"bytes"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/authn"
)

// admin enrol-code names the account a recovery code is for and, when spending it removes passkeys (and ends the
// sessions), says how many and asks before issuing it unless --yes.
func TestConfirmRecovery(t *testing.T) {
	fresh := authn.RecoveryTarget{User: "usr_a", Account: "acc_a", Handle: "alice", Name: "Alice\x1b[2J", Workspaces: 1}
	used := fresh
	used.Passkeys, used.Sessions, used.Workspaces = 2, 3, 2
	for _, c := range []struct {
		name        string
		t           authn.RecoveryTarget
		yes, tty    bool
		answer      string
		ok          bool
		warn, asked bool
	}{
		{name: "nothing to remove", t: fresh, ok: true},
		// Without passkeys a code is a first enrolment, which ends no session.
		{name: "sessions, no passkeys", t: authn.RecoveryTarget{Account: "acc_a", Handle: "alice", Sessions: 3, Workspaces: 1}, ok: true},
		{name: "removes, no terminal", t: used, warn: true},
		{name: "removes, --yes", t: used, yes: true, ok: true, warn: true},
		{name: "removes, answered yes", t: used, tty: true, answer: "yes\n", ok: true, warn: true, asked: true},
		{name: "removes, answered no", t: used, tty: true, answer: "n\n", warn: true, asked: true},
		{name: "removes, no answer", t: used, tty: true, warn: true, asked: true},
		{name: "no display name", t: authn.RecoveryTarget{Account: "acc_a", Handle: "alice"}, ok: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var out bytes.Buffer
			err := confirmRecovery(c.t, c.yes, c.tty, strings.NewReader(c.answer), &out)
			if (err == nil) != c.ok {
				t.Fatalf("err %v, want ok %v\n%s", err, c.ok, out.String())
			}
			s := out.String()
			if !strings.Contains(s, "@alice") || !strings.Contains(s, "acc_a") || strings.Contains(s, "\x1b") || strings.Contains(s, "for  ") {
				t.Fatalf("doesn't name the account safely:\n%q", s)
			}
			if warned := strings.Contains(s, "removes 2 passkeys and ends 3 web sessions") &&
				strings.Contains(s, "2 workspaces"); warned != c.warn {
				t.Fatalf("warning %v, want %v:\n%s", warned, c.warn, s)
			}
			if asked := strings.Contains(s, "Type yes"); asked != c.asked {
				t.Fatalf("asked %v, want %v:\n%s", asked, c.asked, s)
			}
			if !c.ok && c.warn && !c.tty && (err == nil || !strings.Contains(err.Error(), "--yes")) {
				t.Fatalf("the refusal doesn't name --yes: %v", err)
			}
		})
	}
}
