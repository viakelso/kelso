package manifest

import (
	"errors"
	"fmt"
	"slices"
)

// Declared reads. An op lists in Reads the read ops of its own manifest whose requests its code may
// send as declared reads (kit.Read in connectors/kit): a canonicaliser resolving an alias to a stable id, a preview
// showing the current state, a check before a write. The gateway runs each as a separate, audited read of the
// named op, under the caller's connection and chain, outside the call's execution plan; the broker checks it as
// that read op (route, class, ceiling), so a declared read can reach only routes of a read op the manifest declares
// for this op, and never a write route. The gateway also decides each declared read by policy as a call of the read
// op. Only ops that are not reads declare reads: a read op reaching another read op's content would be screened as
// its own output, and its targets are canonicalised offline.

// MaxReads bounds the read ops one op may declare.
const MaxReads = 8

// Errors of DeclaredRead. Neither names the op asked for: the name comes from connector code.
var (
	// ErrReadUndeclared: the calling op doesn't list the op in Reads, or the manifest has no such op.
	ErrReadUndeclared = errors.New("manifest: the op declares no such read")
	// ErrReadsOnRead: the calling op is itself a read op; read ops declare no reads.
	ErrReadsOnRead = errors.New("manifest: a read op declares no reads")
	// ErrReadNotRead: the declared op is not one ReadOnly accepts.
	ErrReadNotRead = errors.New("manifest: a declared read must be a read op with risk 1, no effects and read routes (a tool: hints readOnlyHint: true)")
)

// DeclaredRead returns the read op that op caller may send a declared read through: caller is not a read op (a
// download op, transfer: download, is the one exception: its reads are its metadata step),
// readOp is listed in caller.Reads and names another op of m (the newest version of that id when there are several),
// and that op is a read op with risk 1, no effects and only read routes (ReadOnly). The gateway calls it on every
// declared read, so a manifest that skipped Lint still can't turn a declared read into a write.
func (m *Manifest) DeclaredRead(caller Op, readOp string) (Op, error) {
	if caller.Kind == KindRead && !IsDownload(caller) { // a download op's reads are its metadata step
		return Op{}, ErrReadsOnRead
	}
	if readOp == "" || readOp == caller.ID || !slices.Contains(caller.Reads, readOp) {
		return Op{}, ErrReadUndeclared
	}
	op, ok := m.newest(readOp)
	if !ok {
		return Op{}, ErrReadUndeclared
	}
	if !ReadOnly(op) {
		return Op{}, ErrReadNotRead
	}
	return op, nil
}

// ReadOnly reports whether op may serve as a declared read: kind read, risk 1, no effects, at least one route and
// every route a GET, HEAD or POST marked read_post, or a tool that has to be marked readOnlyHint: true. The broker checks
// that mark before each call, so a tool that is no longer a read is not called.
func ReadOnly(op Op) bool {
	if op.Kind != KindRead || op.Risk != 1 || len(op.Effects) > 0 || len(op.Routes) == 0 {
		return false
	}
	return !slices.ContainsFunc(op.Routes, func(rt Route) bool {
		if rt.Tool != nil {
			return !rt.Tool.Hints["readOnlyHint"]
		}
		return !readRoute(rt)
	})
}

// newest returns the op with id at its highest version.
func (m *Manifest) newest(id string) (Op, bool) {
	var best Op
	found := false
	for _, op := range m.Ops {
		if op.ID == id && (!found || op.Version > best.Version) {
			best, found = op, true
		}
	}
	return best, found
}

// opReads lints one op's Reads: none on a read op; at most MaxReads distinct, non-empty ids, each another op of
// this manifest that ReadOnly accepts.
func (l *linter) opReads(p string, op Op) {
	if len(op.Reads) == 0 {
		return
	}
	if op.Kind == KindRead && !IsDownload(op) { // a download op's reads are its metadata step
		l.add(p+".reads", "op_reads_on_read", "a read op declares no reads")
	}
	if len(op.Reads) > MaxReads {
		l.add(p+".reads", "op_reads_count", "at most %d declared reads", MaxReads)
	}
	if !uniqueNonEmpty(op.Reads) {
		l.add(p+".reads", "op_reads_unique", "declared reads are distinct op ids")
	}
	for i, id := range op.Reads {
		rp := fmt.Sprintf("%s.reads[%d]", p, i)
		target, ok := l.m.newest(id)
		switch {
		case id == op.ID || !ok:
			l.add(rp, "op_reads_unknown", "reads %q names no other op of this connector", id)
		case !ReadOnly(target):
			l.add(rp, "op_reads_not_read", "reads %q: a declared read is a read op with risk 1, no effects and read routes (a tool: hints readOnlyHint: true)", id)
		}
	}
}
