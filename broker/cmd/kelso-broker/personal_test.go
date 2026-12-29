package main

import (
	"encoding/json"
	"testing"
)

// A personal connection added locally carries root_principals: [owner] (14 Shared and personal connections).
func TestLocalPersonalConnection(t *testing.T) {
	h := newHost(t)
	h.join()
	const owner = "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	var rec recordJSON
	if err := json.Unmarshal([]byte(h.ok("", "connection", "add", "--connector", "github", "--scope", "personal",
		"--owner", owner)), &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Scope != "personal" || rec.Owner != owner || len(rec.Ceiling.RootPrincipals) != 1 || rec.Ceiling.RootPrincipals[0] != owner {
		t.Fatalf("record %+v", rec)
	}
}
