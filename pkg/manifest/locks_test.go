package manifest

import (
	"slices"
	"testing"
)

// Locks lint (google 1.6.0): a dotted name, a bind field, held only by a write, and a lock an op waits on is held by
// some op of the manifest; LockKeys takes the held or the waited-on keys on the target values.
func TestLintLocks(t *testing.T) {
	cases := []struct {
		code  string
		merge []Lock // github.pull.merge
		get   []Lock // github.issue.get
	}{
		{"", []Lock{{Name: "github.pull", Field: "number", Hold: true}}, []Lock{{Name: "github.pull", Field: "number"}}},
		{"op_lock_name", []Lock{{Name: "Pull", Field: "number", Hold: true}}, nil},
		{"op_lock_field", []Lock{{Name: "github.pull", Field: "body", Hold: true}}, nil},
		{"op_lock_hold_read", nil, []Lock{{Name: "github.pull", Field: "number", Hold: true}}},
		{"op_lock_unheld", []Lock{{Name: "github.pull", Field: "number"}}, nil},
		{"op_lock_self", []Lock{{Name: "github.pull", Field: "number", Hold: true}, {Name: "github.pull", Field: "number"}}, nil},
		{"op_locks_count", slices.Repeat([]Lock{{Name: "github.pull", Field: "number", Hold: true}}, MaxLocks+1), nil},
	}
	for _, c := range cases {
		m := load(t, "github")
		merge, get := opByID(t, &m, "github.pull.merge"), opByID(t, &m, "github.issue.get")
		merge.Locks, get.Locks = c.merge, c.get
		merge.Bind, get.Bind = []string{"number"}, []string{"number"}
		got := codes(Lint(m))
		switch {
		case c.code == "" && len(got) != 0:
			t.Errorf("valid locks: findings %v", got)
		case c.code != "" && !slices.Contains(got, c.code):
			t.Errorf("%s: findings %v", c.code, got)
		}
	}
	locks := []Lock{{Name: "a.draft", Field: "id", Hold: true}, {Name: "a.thread", Field: "thread"}}
	targets := map[string][]string{"id": {"d1", "d1", ""}, "thread": {"t1"}}
	if got := LockKeys(locks, targets, true); !slices.Equal(got, []string{"a.draft:d1"}) {
		t.Errorf("held keys %v", got)
	}
	if got := LockKeys(locks, targets, false); !slices.Equal(got, []string{"a.thread:t1"}) {
		t.Errorf("waited-on keys %v", got)
	}
}
