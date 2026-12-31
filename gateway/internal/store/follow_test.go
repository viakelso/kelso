package store_test

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// notFollowed are the columns of a token family that one which goes on after a reset doesn't take over, with the reason.
var notFollowed = map[string]string{
	"revoked_at":     "the one before is revoked, this one isn't",
	"revoked_reason": "as revoked_at",
	"end_seen_at":    "only for an access that ended by itself",
	"counts_for":     "the trigger sets it, for the new access",
	"with_access":    "the trigger sets it",
	"last_used_at":   "FollowUse, since the trigger writes a new one's",
	"use_lag_s":      "FollowUse",
}

// An agent that gets a new key keeps every limit of its access. A new column would else have its default there: the person's choice,
// or a limit, would be gone without a word.
func TestAResetTakesEveryColumnOver(t *testing.T) {
	db, _ := open(t, 1)
	b, err := os.ReadFile("queries/tokens.sql")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)-- name: FollowFamily .*?INSERT INTO token_families \((.*?)\)`).FindSubmatch(b)
	if m == nil {
		t.Fatal("no FollowFamily")
	}
	taken := strings.FieldsFunc(string(m[1]), func(r rune) bool { return r == ',' || r == ' ' || r == '\n' })
	cols := removalStrings(t, db, `SELECT column_name::text FROM information_schema.columns WHERE table_schema = $1 AND table_name = 'token_families'`, db.Schema)
	if len(cols) < 20 {
		t.Fatalf("only %d columns found", len(cols))
	}
	for _, c := range cols {
		if _, not := notFollowed[c]; not == slices.Contains(taken, c) {
			t.Errorf("token_families.%s: FollowFamily has to take it over, or notFollowed has to say why not", c)
		}
	}
}
