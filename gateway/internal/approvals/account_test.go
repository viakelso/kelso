package approvals_test

import (
	"fmt"
	"testing"
)

// An approval's summary names the account it runs on, with the identity its broker reported, cleaned; the approval
// statement is unchanged (statement_test.go checks its exact fields).
func TestHoldSummaryNamesTheAccount(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(fmt.Sprintf(`UPDATE connections SET account_id = '1234', account_label = E'octo\u202ework\n' WHERE id = '%s'`, w.con))
	a := w.hold(w.comment("Ship it"))
	if want := `Comment on acme/api#412: "Ship it" · on github@github (octowork)`; a.Summary != want {
		t.Fatalf("summary %q, want %q", a.Summary, want)
	}
	// Without a label, the account id is the identity.
	w.exec(fmt.Sprintf(`UPDATE connections SET account_label = NULL WHERE id = '%s'`, w.con))
	if a := w.hold(w.comment("Again")); a.Summary != `Comment on acme/api#412: "Again" · on github@github (1234)` {
		t.Fatalf("summary %q", a.Summary)
	}
	// A person's account says the call speaks as them, with where.
	w.exec(fmt.Sprintf(`UPDATE connections SET account_label = 'alex', account_kind = 'person', account_context = 'Acme' WHERE id = '%s'`, w.con))
	if a := w.hold(w.comment("Third")); a.Summary != `Comment on acme/api#412: "Third" · on github@github as you (alex, Acme)` {
		t.Fatalf("summary %q", a.Summary)
	}
	w.exec(fmt.Sprintf(`UPDATE connections SET account_kind = 'bot' WHERE id = '%s'`, w.con))
	if a := w.hold(w.comment("Fourth")); a.Summary != `Comment on acme/api#412: "Fourth" · on github@github (alex, Acme)` {
		t.Fatalf("summary %q", a.Summary)
	}
	// The call's effective kind wins over the stored probe, as it does for "Send as you": a connector whose manifest
	// fixes the kind (account.kind.constant, Telegram's bots) gives the descriptor a bot although an old probe stored
	// a person, and the summary doesn't say "as you"; the other way round it does.
	w.exec(fmt.Sprintf(`UPDATE connections SET account_kind = 'person' WHERE id = '%s'`, w.con))
	req := w.holdRequest(w.comment("Fifth"))
	req.Descriptor.Connection.AccountKind = "bot"
	if a, err := w.svc.Hold(w.ctx, req); err != nil || a.Summary != `Comment on acme/api#412: "Fifth" · on github@github (alex, Acme)` {
		t.Fatalf("a bot by the manifest, a person by the probe: summary %q, %v", a.Summary, err)
	}
	w.exec(fmt.Sprintf(`UPDATE connections SET account_kind = NULL WHERE id = '%s'`, w.con))
	req = w.holdRequest(w.comment("Sixth"))
	req.Descriptor.Connection.AccountKind = "person"
	if a, err := w.svc.Hold(w.ctx, req); err != nil || a.Summary != `Comment on acme/api#412: "Sixth" · on github@github as you (alex, Acme)` {
		t.Fatalf("a person by the descriptor, none stored: summary %q, %v", a.Summary, err)
	}
}
