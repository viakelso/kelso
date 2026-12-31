package main

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/fakes"
)

func (h *host) consents(args ...string) []slotConsentsJSON {
	h.t.Helper()
	var out []slotConsentsJSON
	if err := json.Unmarshal([]byte(h.ok("", append([]string{"consent", "list"}, args...)...)), &out); err != nil {
		h.t.Fatal(err)
	}
	return out
}

// An operator withdraws on the host and sees it there, also when the credential doesn't open. A command that leaves out whose
// consent it means withdraws nothing.
func TestConsentCommands(t *testing.T) {
	h := newHost(t)
	h.join()
	var rec recordJSON
	if err := json.Unmarshal([]byte(h.ok(wideCeiling, "connection", "add", "--connector", "github", "--ceiling", "-")), &rec); err != nil {
		t.Fatal(err)
	}
	if got := h.ok("", "consent", "list"); strings.TrimSpace(got) != "[]" {
		t.Errorf("nothing to list: %s", got)
	}
	h.ok(fakes.GitHubToken+"\n", "credential", "set", "--connection", rec.ID)
	h.ok(`{"products":[{"id":"planner","apps":["app_1"]}]}`, "host-list", "apply")
	if got := h.consents(); len(got) != 1 || got[0].Credential != "token" || !strings.Contains(got[0].Note, "a pasted token") {
		t.Fatalf("listed %+v", got)
	}

	for _, bad := range [][]string{{}, {"--connection", rec.ID}, {"--workspace"}, {"--connection", rec.ID, "--workspace", "--product", "planner"},
		{"--connection", rec.ID, "--workspace", "--up-to", "0"}, {"--connection", "con_unknown", "--workspace"}} {
		want := 2 // wrong usage
		if slices.Contains(bad, "con_unknown") {
			want = 1
		}
		if _, _, code := h.cmd("", append([]string{"consent", "withdraw"}, bad...)...); code != want {
			t.Errorf("consent withdraw %v: exit code %d, want %d", bad, code, want)
		}
	}
	if got := h.consents(); len(got) != 1 || len(got[0].Consents) != 0 {
		t.Errorf("a refused command withdrew: %+v", got)
	}

	out := h.ok("", "consent", "withdraw", "--connection", rec.ID, "--product", "planner")
	_, again, found := strings.Cut(out, "withdraw again: kelso-broker ")
	if !found || strings.Contains(out, "WARNING") {
		t.Fatalf("withdrew: %s", out)
	}
	if got := h.consents("--connection", rec.ID)[0].Consents; len(got) != 1 || got[0].Product != "planner" || got[0].State != "withdrawn" {
		t.Errorf("listed %+v", got)
	}
	h.ok("", strings.Fields(again)...) // as after a restore

	if out := h.ok("", "consent", "withdraw", "--connection", rec.ID, "--product", "planer"); !strings.Contains(out, "no product planer") {
		t.Errorf("a misspelt product: %s", out)
	}

	db, err := bolt.Open(filepath.Join(h.dir, "state.db"), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte("credentials")).Put([]byte(rec.ID+"\x00default"), []byte("damaged"))
	})
	if cerr := db.Close(); err != nil || cerr != nil {
		t.Fatal(err, cerr)
	}
	h.ok("", "consent", "withdraw", "--connection", rec.ID, "--workspace")
	got := h.consents()
	if len(got) != 1 || got[0].Credential != "unreadable" || got[0].Note == "" || len(got[0].Consents) != 3 {
		t.Errorf("listed %+v", got)
	}
}

// What the operator reads must not claim more than the withdrawal did.
func TestWithdrawnText(t *testing.T) {
	const refused = "is refused this credential"
	for name, tc := range map[string]struct {
		w         state.Withdrawal
		listed    bool
		want, not string
	}{
		"held":          {state.Withdrawal{UpTo: 3, Had: true}, true, refused, "WARNING"},
		"a newer one":   {state.Withdrawal{UpTo: 3, Had: true, Newer: true}, true, "newer consent", refused},
		"unreadable":    {state.Withdrawal{UpTo: 3, Unreadable: true}, true, "isn't known", refused},
		"had none":      {state.Withdrawal{UpTo: 3}, true, "had no consent", "WARNING"},
		"not in a list": {state.Withdrawal{UpTo: 3, Had: true}, false, "no product planner", "had no consent"},
	} {
		for _, given := range []uint64{0, 3} { // --up-to; the answer names the number either way
			in := consentWithdrawArgs{Connection: "con_1", Slot: "default", Product: "planner", UpTo: given}
			if got := withdrawnText(in, tc.w, tc.listed); !strings.Contains(got, tc.want) || strings.Contains(got, tc.not) || !strings.Contains(got, "--product planner --up-to 3") {
				t.Errorf("%s, --up-to %d: %s", name, given, got)
			}
		}
	}
}

// A token that is nobody's consent is stored, and whoever entered it must not take that for the end of a withdrawal.
func TestPasteThatIsNobodysConsentSaysSo(t *testing.T) {
	if got := committed("con_1", "default", state.Committed{}).Note; got != "" {
		t.Errorf("an ordinary token: %s", got)
	}
	got := committed("con_1", "default", state.Committed{NoConsent: true}).Note
	if !strings.Contains(got, "nobody's consent") || strings.Contains(got, "withdrawal") {
		t.Errorf("nobody's: %s", got)
	}
	got = committed("con_1", "default", state.Committed{NoConsent: true, StillWithdrawn: true}).Note
	if !strings.Contains(got, "is stored") || !strings.Contains(got, "withdrawal goes on") || !strings.Contains(got, "enter the token again") {
		t.Errorf("withdrawn before: %s", got)
	}
}

// Scopes that aren't known and no scopes are different answers to what a consumer may do.
func TestConsentScopesListed(t *testing.T) {
	of := func(e store.Consent) string {
		e.Consumer = store.Workspace
		b, err := json.Marshal(slotConsentsOf(state.SlotConsents{Kind: store.KindOAuth2, Consents: []store.ConsentState{{Consent: e}}}))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if got := of(store.Consent{NoScopes: true}); !strings.Contains(got, `"scopes":[]`) {
		t.Errorf("no scopes: %s", got)
	}
	if got := of(store.Consent{}); strings.Contains(got, `"scopes"`) {
		t.Errorf("not known: %s", got)
	}
}
