package pollspec

import (
	"strings"
	"testing"
)

func mustMessage(t *testing.T, s string) any {
	t.Helper()
	v, err := DecodeMessage([]byte(s))
	if err != nil {
		t.Fatalf("%s: %v", s, err)
	}
	return v
}

func TestStreamTarget(t *testing.T) {
	envelope := `{"envelope_id":"e1","payload":{"api_app_id":"A1","team_id":"T9","authorizations":[{"team_id":"T1"}],` +
		`"event":{"type":"message","channel":"C1"}}}`
	update := `{"update_id":7,"message":{"chat":{"id":-1001234567890,"type":"supergroup"},"text":"hi"}}`
	for _, tc := range []struct {
		name, msg, ptr, want string
		ok                   bool
	}{
		{"string", envelope, "/payload/event/channel", "C1", true},
		{"array index", envelope, "/payload/authorizations/0/team_id", "T1", true},
		{"missing", envelope, "/payload/event/thread", "", false},
		{"object, not a value", envelope, "/payload/event", "", false},
		{"wildcard member", update, "/*/chat/id", "-1001234567890", true},
		{"wildcard, two members", `{"message":{"chat":{"id":1}},"edited_message":{"chat":{"id":1}}}`, "/*/chat/id", "", false},
		{"wildcard, no member", `{"update_id":1,"poll":{"id":"x"}}`, "/*/chat/id", "", false},
		{"wildcard over an array", `{"a":[{"x":"1"},{"y":"2"}]}`, "/a/*/x", "1", true},
		{"two wildcards", update, "/*/*/id", "", false},
		{"fraction", `{"c":1.5}`, "/c", "", false},
		{"exponent", `{"c":1e3}`, "/c", "", false},
		{"bool", `{"c":true}`, "/c", "", false},
		{"empty", `{"c":""}`, "/c", "", false},
		{"too long", `{"c":"` + strings.Repeat("x", MaxTargetBytes+1) + `"}`, "/c", "", false},
		{"escaped key", `{"a/b":{"c~d":"v"}}`, "/a~1b/c~0d", "v", true},
	} {
		got, ok := StreamTarget(mustMessage(t, tc.msg), tc.ptr)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s: %q %v", tc.name, got, ok)
		}
	}
}

func TestTargetsMatch(t *testing.T) {
	msg := mustMessage(t, `{"payload":{"authorizations":[{"team_id":"T1"}],"event":{"channel":"C1"}}}`)
	targets := map[string]string{"channel": "/payload/event/channel", "team": "/payload/authorizations/0/team_id"}
	vals, ok := StreamTargets(msg, targets)
	if !ok {
		t.Fatal("targets not read")
	}
	for _, tc := range []struct {
		args map[string]any
		want bool
	}{
		{map[string]any{"channel": "C1", "team": "T1"}, true},
		{map[string]any{"channel": "C1", "team": "T2"}, false}, // another workspace
		{map[string]any{"channel": "C1"}, false},               // a target the source doesn't name never matches
		{map[string]any{"channel": "c1", "team": "T1"}, false}, // exact, no case folding
		{nil, false},
	} {
		if got := TargetsMatch(vals, tc.args); got != tc.want {
			t.Errorf("%v: %v", tc.args, got)
		}
	}
	if _, ok := StreamTargets(mustMessage(t, `{"payload":{"event":{"channel":"C1"}}}`), targets); ok {
		t.Error("a message without authorizations has a target")
	}
	// A numeric chat id matches the canonical argument by its decimal text, whatever the argument's type.
	upd, _ := StreamTargets(mustMessage(t, `{"update_id":1,"channel_post":{"chat":{"id":-100123}}}`), map[string]string{"chat_id": "/*/chat/id"})
	for _, a := range []any{"-100123", int64(-100123), int(-100123)} {
		if !TargetsMatch(upd, map[string]any{"chat_id": a}) {
			t.Errorf("chat id %T did not match", a)
		}
	}
	if TargetsMatch(upd, map[string]any{"chat_id": 1.5}) || TargetsMatch(map[string]string{}, map[string]any{}) {
		t.Error("a float argument, or no targets, matched")
	}
}

// FuzzStreamTarget: no message or pointer makes target reading panic, and a target is never empty or oversized.
func FuzzStreamTarget(f *testing.F) {
	f.Add([]byte(`{"update_id":7,"message":{"chat":{"id":-1001}}}`), "/*/chat/id")
	f.Add([]byte(`{"payload":{"authorizations":[{"team_id":"T1"}]}}`), "/payload/authorizations/0/team_id")
	f.Add([]byte(`[[[{"a":"b"}]]]`), "/*/*/0/a")
	f.Fuzz(func(t *testing.T, b []byte, ptr string) {
		msg, err := DecodeMessage(b)
		if err != nil {
			return
		}
		v, ok := StreamTarget(msg, ptr)
		if ok && (v == "" || len(v) > MaxTargetBytes) {
			t.Fatalf("target %q", v)
		}
	})
}
