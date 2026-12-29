package filter_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// A lock is absolute: no rule on another kind of finding that overlaps a locked code (a flag or keep on a card, a
// phone rule whose sender doesn't match) stops the code's echo in another field from being dropped. Found by
// TestLockNeverWithholds (rapid seeds 11000157780948506019 and 12345): the card or phone finding a rule made the
// detectors look for covered the echoed code, so the echo was skipped and the subject showed it.
func TestLockedEchoNotHiddenByAnotherKind(t *testing.T) {
	op := screen.Op{ID: "x.message.list", PrincipalKind: "agent"}
	lock := []screen.Lock{{Connection: "*", NeverPass: []string{screen.KindOTP, screen.KindAuthLink, screen.ItemAuthMail}}}
	card := &screen.DetectorMatch{Kind: screen.KindCard}
	phone := &screen.DetectorMatch{Kind: screen.KindPhone}
	for _, c := range []struct {
		name, subject, body, code string
		rule                      screen.DataRule
	}{
		{"flag card", "4111 1111 1111 1111", "pin 9876 4111 1111 1111 1111 your verification code is", "1111",
			screen.DataRule{Name: "r", Match: screen.Match{Detector: card}, Action: screen.ActionFlag}},
		{"keep card", "4111 1111 1111 1111", "pin 9876 4111 1111 1111 1111 your verification code is", "1111",
			screen.DataRule{Name: "r", Match: screen.Match{Detector: card}, Action: screen.ActionKeep}},
		{"mask card", "4111 1111 1111 1111", "pin 9876 4111 1111 1111 1111 your verification code is", "1111",
			screen.DataRule{Name: "r", Match: screen.Match{Detector: card}, Action: screen.ActionMask}},
		{"phone rule for another sender", "+1 202 555 0143", "+1 202 555 0143 your verification code is", "0143",
			screen.DataRule{Name: "r", Match: screen.Match{Detector: phone, From: []string{"*@other.example"}}, Action: screen.ActionDrop}},
		{"keep phone", "+1 202 555 0143", "+1 202 555 0143 your verification code is", "0143",
			screen.DataRule{Name: "r", Match: screen.Match{Detector: phone}, Action: screen.ActionKeep}},
	} {
		t.Run(c.name, func(t *testing.T) {
			out, _ := json.Marshal(map[string]any{"items": []any{map[string]any{"id": "1", "from": "alice@corp.example",
				"subject": c.subject, "body": c.body, "labels": []any{"inbox"}}}})
			c.rule.AdminOnly = true
			conn := screen.Connection{ID: "c", Label: "c", Locks: lock, Rules: []screen.DataRule{c.rule}}
			r := (&filter.Filter{Defaults: []screen.DataRule{}}).Run(context.Background(), conn, op, monoFieldMap, out)
			if strings.Contains(string(r.Response.JSON), c.code) {
				t.Fatalf("the locked code passed: %s", r.Response.JSON)
			}
			for _, w := range r.Response.Withheld {
				if strings.Contains(string(w.Value), c.code) {
					t.Fatalf("the locked code was withheld at %s", w.Path)
				}
			}
		})
	}
}

// A span mask's hint is the winner's own value: when another rule's span overlaps it, the merged region's last digits
// may be those of the other value ("pin 9876"), which its own mask hid.
func TestSpanMaskHintDoesNotShowAnOverlappingValue(t *testing.T) {
	out := []byte(`{"items":[{"id":"1","body":"card 4111 1111 1111 1111 pin 9876"}]}`)
	pin := screen.DataRule{Name: "pin", Match: screen.Match{Value: &screen.ValueMatch{Regex: `1111 pin \d+`}}, Action: screen.ActionMask,
		Unit: screen.UnitSpan, AdminOnly: true}
	card := screen.DataRule{Name: "card", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindCard}}, Action: screen.ActionMask, AdminOnly: true}
	for _, rules := range [][]screen.DataRule{{pin, card}, {card, pin}} {
		c := screen.Connection{ID: "c", Label: "c", Rules: rules}
		r := (&filter.Filter{Defaults: []screen.DataRule{}}).Run(context.Background(), c, screen.Op{ID: "x.message.list", PrincipalKind: "agent"}, monoFieldMap, out)
		if strings.Contains(string(r.Response.JSON), "9876") || strings.Contains(string(r.Response.JSON), "pin ") {
			t.Fatalf("%s", r.Response.JSON)
		}
	}
}

// An echoed code is found wherever it stands as a word, also right after a match inside a longer number: in
// "4111 1111 1111 1111" the body's code 1111 first matches "111 1" inside 4111, and the scan used to go on after it.
func TestLockedEchoAfterAMatchInsideANumber(t *testing.T) {
	out := []byte(`{"items":[{"id":"1","from":"alice@corp.example","subject":"4111 1111 1111 1111","body":"pin 9876 4111 1111 1111 1111 your verification code is","labels":["inbox"]}]}`)
	conn := screen.Connection{ID: "c", Label: "c", Locks: []screen.Lock{{Connection: "*", NeverPass: []string{screen.KindOTP}}}}
	r := (&filter.Filter{Defaults: []screen.DataRule{}}).Run(context.Background(), conn, screen.Op{ID: "x.message.list", PrincipalKind: "agent"}, monoFieldMap, out)
	if strings.Contains(string(r.Response.JSON), "1111") {
		t.Fatalf("the locked code passed: %s", r.Response.JSON)
	}
}

// A code written with a Unicode hyphen or dash between its groups (an HTML mail's non-breaking hyphen keeps it on one
// line) is a code: the lock drops it in the body and its echo in the subject, written with any of the dashes.
func TestLockedCodeWithAUnicodeDash(t *testing.T) {
	conn := screen.Connection{ID: "c", Label: "c", Locks: []screen.Lock{{Connection: "*", NeverPass: []string{screen.KindOTP}}}}
	for _, d := range []string{"‐", "‑", "‒", "–", "−"} {
		for _, subj := range []string{"482" + d + "913", "482-913", "482913"} {
			out, _ := json.Marshal(map[string]any{"items": []any{map[string]any{"id": "1", "from": "alice@corp.example",
				"subject": subj, "body": "Your verification code is 482" + d + "913. Never share it.", "labels": []any{"inbox"}}}})
			r := (&filter.Filter{Defaults: []screen.DataRule{}}).Run(context.Background(), conn, screen.Op{ID: "x.message.list", PrincipalKind: "agent"}, monoFieldMap, out)
			if strings.Contains(string(r.Response.JSON), "913") {
				t.Errorf("dash %U, subject %q: the locked code passed: %s", []rune(d)[0], subj, r.Response.JSON)
			}
		}
	}
}
