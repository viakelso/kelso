package manifest

import (
	"fmt"
	"regexp"
	"slices"
)

// Locks (google 1.6.0). A write approved by a person can run later than its approval: until it has run, another
// write to the same service resource can change what the approver saw. An op declares Locks to keep such writes
// apart: a lock with Hold set is held by every call of the op that is approved or executing, on the canonical values
// of its target field Field; a lock without Hold makes the op wait on that lock, so the gateway refuses its call
// (conflict) while another call holds the same lock on one of the same values, before the call is decided and again
// before an approved one runs. google.draft.send holds google.mail.draft on its draft id; google.draft.update and
// google.draft.delete wait on it, so an approved send isn't overwritten or deleted before it runs.
type Lock struct {
	Name  string `json:"name"`           // the resource kind the lock is on, like google.mail.draft
	Field string `json:"field"`          // the target field whose values name the locked resources; one of Bind
	Hold  bool   `json:"hold,omitempty"` // an approved or executing call holds the lock; else the op waits on it
}

// MaxLocks bounds the locks of one op.
const MaxLocks = 4

var lockName = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`)

// LockKey is the key of a lock on one target value, as an approval records it and the gateway looks it up.
func LockKey(name, value string) string { return name + ":" + value }

// LockKeys returns the keys an op's locks take on targets (canonical target values by field): the held ones when
// hold is true, else the ones it waits on. Distinct, in order.
func LockKeys(locks []Lock, targets map[string][]string, hold bool) []string {
	var out []string
	for _, l := range locks {
		if l.Hold != hold {
			continue
		}
		for _, v := range targets[l.Field] {
			if k := LockKey(l.Name, v); v != "" && !slices.Contains(out, k) {
				out = append(out, k)
			}
		}
	}
	return out
}

// opLocks lints one op's Locks: at most MaxLocks, a dotted lower-case name, the field one of the op's Bind, held
// only by a write, never waited on by the op that holds it, and every lock an op waits on held by some op of the
// manifest.
func (l *linter) opLocks(p string, op Op) {
	if len(op.Locks) > MaxLocks {
		l.add(p+".locks", "op_locks_count", "at most %d locks", MaxLocks)
	}
	for i, lk := range op.Locks {
		lp := fmt.Sprintf("%s.locks[%d]", p, i)
		if !lockName.MatchString(lk.Name) {
			l.add(lp+".name", "op_lock_name", "a lock name is dotted lower-case words, like google.mail.draft")
		}
		if !slices.Contains(op.Bind, lk.Field) {
			l.add(lp+".field", "op_lock_field", "the lock's field %q is not one of the op's bind fields", lk.Field)
		}
		if lk.Hold && op.Kind != KindWrite {
			l.add(lp+".hold", "op_lock_hold_read", "only a write holds a lock")
		}
		if !lk.Hold && slices.ContainsFunc(op.Locks, func(x Lock) bool { return x.Hold && x.Name == lk.Name }) {
			// The op's own approved call, executing, would hold the lock it then waits on: it would refuse itself.
			l.add(lp+".name", "op_lock_self", "the op holds lock %q, so it can't also wait on it", lk.Name)
		}
		if !lk.Hold && !slices.ContainsFunc(l.m.Ops, func(o Op) bool {
			return slices.ContainsFunc(o.Locks, func(x Lock) bool { return x.Hold && x.Name == lk.Name })
		}) {
			l.add(lp+".name", "op_lock_unheld", "no op of this connector holds lock %q", lk.Name)
		}
	}
}
