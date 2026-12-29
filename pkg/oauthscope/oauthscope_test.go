package oauthscope

import "testing"

func TestSessionOnly(t *testing.T) {
	for s, want := range map[string]bool{
		"admin:users": true, "admin:policy": true, "admin:audit": true, "admin:personal_connections": true,
		"approvals:decide": true, "admin:propose": false, "approvals:wait": false, "ops:read": false,
		"events:watch": false, "audit:read": false, "": false,
	} {
		if got := SessionOnly(s); got != want {
			t.Errorf("%q: %v, want %v", s, got, want)
		}
	}
}
