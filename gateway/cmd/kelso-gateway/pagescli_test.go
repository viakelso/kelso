package main

import "testing"

// TestPagesCLI: the pages show the CLI's path only to who can only be on this host, and only one that stays one word in a
// shell.
func TestPagesCLI(t *testing.T) {
	const path = "/home/me/kelso/kelso"
	for _, c := range []struct{ path, origin, want string }{
		{path, "https://localhost:8443", path},
		{path, "https://kelso.localhost:8443", path},
		{path, "https://127.0.0.1:8443", path},
		{path, "https://[::1]:8443", path},
		{path, "https://kelso.example.org", ""},
		{path, "https://192.0.2.7:8443", ""},
		{"", "https://localhost:8443", ""},
		{"kelso", "https://localhost:8443", ""},
		{"/home/my name/kelso", "https://localhost:8443", ""},
		{"/home/me/kelso;id", "https://localhost:8443", ""},
		{"/home/me/$(id)/kelso", "https://localhost:8443", ""},
		{"/home/me/kelso\nid", "https://localhost:8443", ""},
	} {
		if got := pagesCLI(c.path, c.origin); got != c.want {
			t.Errorf("%q at %s: %q, want %q", c.path, c.origin, got, c.want)
		}
	}
}
