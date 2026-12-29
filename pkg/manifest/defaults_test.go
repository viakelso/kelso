package manifest

import (
	"slices"
	"testing"
)

// A manifest's defaults can only suggest never_pass locks of the known classes, each naming at least one, with a
// scope of partition names to globs.
func TestLintDefaults(t *testing.T) {
	m := load(t, "github")
	m.Defaults = &Defaults{Locks: []DefaultLock{{Scope: map[string]string{"mailbox": "*"}, NeverPass: []string{"otp", "auth_link", "auth_mail"}}}}
	if fs := Lint(m); len(fs) != 0 {
		t.Fatalf("a valid lock: %v", fs)
	}
	for _, bad := range []DefaultLock{
		{NeverPass: nil},
		{NeverPass: []string{"secret"}},
		{Scope: map[string]string{"bad key!": "*"}, NeverPass: []string{"otp"}},
		{Scope: map[string]string{"mailbox": ""}, NeverPass: []string{"otp"}},
	} {
		m.Defaults = &Defaults{Locks: []DefaultLock{bad}}
		if !slices.Contains(codes(Lint(m)), "defaults_invalid") {
			t.Errorf("%+v: not refused", bad)
		}
	}
}

// A value with a space or a character outside base64's alphabets can't be the encoding; base64 (either alphabet,
// padded or wrapped in lines) can.
func TestNotEncoding(t *testing.T) {
	for s, want := range map[string]bool{
		"aGVsbG8=": false, "aGVs\r\nbG8": false, "a-_b": false, "": false,
		"Your code is 482913": true, "482913!": true, "abc\tdef": true, "код": true,
	} {
		if got := NotEncoding(s); got != want {
			t.Errorf("NotEncoding(%q) = %v", s, got)
		}
	}
}
