package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPoolSignInServersCommandPreservesProductsAndReportsAdmission(t *testing.T) {
	_, h := newPool(t)
	apply := func(command, input string) (string, error) {
		t.Helper()
		file := filepath.Join(t.TempDir(), "policy.json")
		if err := os.WriteFile(file, []byte(input), 0o600); err != nil {
			t.Fatal(err)
		}
		return h.cmd("pool", command, "apply", "--file", file)
	}
	initial := h.ok("pool", "sign-in-servers", "show")
	if !strings.Contains(initial, "mail: closed") || !strings.Contains(initial, "mattermost: closed") || !strings.Contains(initial, "gitlab: closed") {
		t.Fatalf("no clear closed defaults: %s", initial)
	}
	if out, err := apply("host-list", `{"products":[{"id":"planner","managing_app":"app_1"}],"own_apps":[{"service":"slack","use":"history","rests_on":"operator's policy"}]}`); err != nil {
		t.Fatalf("%s: %v", out, err)
	}
	policy := `{"sign_in_servers":[{"service":"mail","mode":"public","servers":["imap://private.example:993"]},{"service":"gitlab","mode":"list","servers":["https://code.example:443"]}]}`
	out, err := apply("sign-in-servers", policy)
	if err != nil || !strings.Contains(out, "mail: any public address on the usual ports of mail (imap 993 and 143, submission 465 and 587), plus these trusted origins (private addresses included): imap://private.example:993") || !strings.Contains(out, "gitlab: only these trusted origins") || !strings.Contains(out, "mattermost: closed") {
		t.Fatalf("policy is unclear: %s, %v", out, err)
	}
	var shown signInServersArgs
	before := h.ok("pool", "sign-in-servers", "show", "--json")
	if err := json.Unmarshal([]byte(before), &shown); err != nil || len(shown.SignInServers) != 2 {
		t.Fatalf("show JSON can't be applied: %s, %v", before, err)
	}
	full := h.ok("pool", "host-list", "show")
	if !strings.Contains(full, "planner") || !strings.Contains(full, "own_apps") || !strings.Contains(full, "sign_in_servers") {
		t.Fatalf("admission discarded other settings: %s", full)
	}
	if _, err := apply("sign-in-servers", before); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`{}`, `{"sign_in_servers":null}`, `{"sign_in_servers":[],"products":[]}`, `{"sign_in_servers":[{"service":"mail","mode":"anything"}]}`, `{"sign_in_servers":[{"service":"mail","mode":"public","unknown":true}]}`} {
		if _, err := apply("sign-in-servers", bad); err == nil {
			t.Errorf("invalid policy accepted: %s", bad)
		}
		if after := h.ok("pool", "sign-in-servers", "show", "--json"); after != before {
			t.Errorf("refused input changed admission: %s", after)
		}
	}
	h.start(t)
	if after := h.ok("pool", "sign-in-servers", "show", "--json"); after != before {
		t.Errorf("running pool lost admission: %s", after)
	}
	h.stop(t)
	if after := h.ok("pool", "sign-in-servers", "show", "--json"); after != before {
		t.Errorf("restart lost admission: %s", after)
	}
	if out, err := apply("sign-in-servers", `{"sign_in_servers":[]}`); err != nil || !strings.Contains(out, "mail: closed") {
		t.Fatalf("closing: %s, %v", out, err)
	}
	if after := h.ok("pool", "host-list", "show"); !strings.Contains(after, "planner") || !strings.Contains(after, "own_apps") {
		t.Fatalf("closing admission changed product/app list: %s", after)
	}
}
