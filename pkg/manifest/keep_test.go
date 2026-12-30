package manifest

import (
	"slices"
	"testing"
)

// Keep lint (slack 1.23.0): a write op keeps what it made through a renew op of the manifest, a write that keeps
// what it makes in turn and ends the item it renewed; the fields are plain output field names, the id among the
// renew op's input, released (optional) none of them; unkeep names such a renew op, on a write.
func TestLintKeep(t *testing.T) {
	// with is a keep with the parts no case is about: github.pull.review ends what github.repo.delete keeps.
	with := func(k Keep) *Keep {
		k.End, k.Acts = "github.pull.review", "acts_at"
		k.Input = append(k.Input, "acts_at")
		return &k
	}
	changed := func(k *Keep, change func(k *Keep)) *Keep { c := *k; change(&c); return &c }
	keep := with(Keep{Renew: "github.repo.delete", ID: "id", Input: []string{"id", "repo"}, At: "renews_at"})
	cases := []struct {
		name, code   string
		create, renw *Keep  // github.issue.comment.create, github.repo.delete (the renew op)
		unkeep       string // on github.pull.merge
		getKeep      *Keep  // on github.issue.get (a read)
	}{
		{"valid", "", keep, keep, "github.repo.delete", nil},
		{"on a read", "op_keep_read", keep, keep, "", keep},
		{"unknown renew op", "op_keep_renew", with(Keep{Renew: "github.issue.renew", ID: "id", Input: []string{"id"}, At: "at"}), keep, "", nil},
		{"renew op is a read", "op_keep_renew", with(Keep{Renew: "github.issue.get", ID: "id", Input: []string{"id"}, At: "at"}), keep, "", nil},
		{"renew op doesn't keep", "op_keep_renew", keep, nil, "", nil},
		{"renew op keeps through another", "op_keep_renew", keep, with(Keep{Renew: "github.issue.comment.create", ID: "id", Input: []string{"id"}, At: "at"}), "", nil},
		{"no id", "op_keep_fields", with(Keep{Renew: "github.repo.delete", Input: []string{"id"}, At: "at"}), keep, "", nil},
		{"id not in input", "op_keep_fields", with(Keep{Renew: "github.repo.delete", ID: "id", Input: []string{"repo"}, At: "at"}), keep, "", nil},
		{"bad field", "op_keep_fields", with(Keep{Renew: "github.repo.delete", ID: "id", Input: []string{"id", "a/b"}, At: "at"}), keep, "", nil},
		{"no at", "op_keep_fields", with(Keep{Renew: "github.repo.delete", ID: "id", Input: []string{"id"}}), keep, "", nil},
		{"released", "", with(Keep{Renew: "github.repo.delete", ID: "id", Input: []string{"id"}, At: "at", Released: "released"}), keep, "", nil},
		{"released is an input", "op_keep_fields", with(Keep{Renew: "github.repo.delete", ID: "id", Input: []string{"id"}, At: "at", Released: "id"}), keep, "", nil},
		{"bad released", "op_keep_fields", with(Keep{Renew: "github.repo.delete", ID: "id", Input: []string{"id"}, At: "at", Released: "A b"}), keep, "", nil},
		{"no end op", "op_keep_end", changed(keep, func(k *Keep) { k.End = "" }), keep, "", nil},
		{"end op is a read", "op_keep_end", changed(keep, func(k *Keep) { k.End = "github.issue.get" }), keep, "", nil},
		{"end op ends nothing", "op_keep_end", changed(keep, func(k *Keep) { k.End = "github.pull.merge" }), keep, "", nil},
		{"end op keeps", "op_keep_end", changed(keep, func(k *Keep) { k.End = "github.repo.delete" }), keep, "", nil},
		{"no acts", "op_keep_fields", changed(keep, func(k *Keep) { k.Acts = "" }), keep, "", nil},
		{"acts not in input", "op_keep_fields", changed(keep, func(k *Keep) { k.Acts = "renews_at" }), keep, "", nil},
		{"acts is the id", "op_keep_fields", changed(keep, func(k *Keep) { k.Acts = "id" }), keep, "", nil},
		{"unkeep of a non-renew op", "op_unkeep", keep, keep, "github.issue.comment.create", nil},
		{"unkeep unknown", "op_unkeep", keep, keep, "github.nothing", nil},
	}
	for _, c := range cases {
		m := load(t, "github")
		create, upd := opByID(t, &m, "github.issue.comment.create"), opByID(t, &m, "github.repo.delete")
		merge, get := opByID(t, &m, "github.pull.merge"), opByID(t, &m, "github.issue.get")
		end := *merge
		end.ID = "github.pull.review"
		create.Keep, upd.Keep, get.Keep, merge.Unkeep = c.create, c.renw, c.getKeep, c.unkeep
		if c.renw != nil {
			upd.Unkeep = "github.repo.delete"
			end.Unkeep = "github.repo.delete"
		}
		m.Ops = append(m.Ops, end)
		got := codes(Lint(m))
		switch {
		case c.code == "" && len(got) != 0:
			t.Errorf("%s: findings %v", c.name, got)
		case c.code != "" && !slices.Contains(got, c.code):
			t.Errorf("%s: want %s, findings %v", c.name, c.code, got)
		}
	}
	// A renew op that keeps through itself must also end what it renewed.
	m := load(t, "github")
	upd := opByID(t, &m, "github.repo.delete")
	upd.Keep = keep
	if got := codes(Lint(m)); !slices.Contains(got, "op_keep_renew") {
		t.Errorf("a renew op without unkeep: findings %v", got)
	}
}
