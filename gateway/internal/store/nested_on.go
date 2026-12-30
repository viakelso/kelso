//go:build race || kelso_e2e

package store

import (
	"bytes"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
)

// Builds with the race detector or the kelso_e2e tag are test builds: there, a goroutine that opens a transaction
// while it holds one panics (see Join). The goroutine's id is read from its stack header, which Go doesn't promise to
// keep, so nothing outside tests relies on it: production has the bounded wait (DefaultAcquireTimeout) instead. A
// transaction opened by another goroutine that the holder waits for isn't seen here either.

var openByGoroutine sync.Map // goroutine id → where it opened its transaction

// known are the functions that still open a transaction inside another. They are rare next to reading events or
// checking a key, and each is to be changed and removed from here; nothing is added.
var known = []string{
	"apps.(*Registry).applied",
	"approvals.(*Service).DecideUpstream",
	"confirm.(*Service).Spend",
	"confirm.settingsOp.Execute",
	"notify.(*Service).seal",
	"notify.(*Service).unseal",
	"rewrap.(*Runner).batch",
	"rewrap.(*Runner).localsCurrent",
	"tokens.(*ChildSessions).Mint",
	"tokens.(*Service).clientAuth",
	"twoperson.activateOp.Execute",
	"twoperson.memberOp.Execute",
	"upstream.(*Service).refuseStranding",
	"upstream.(*Service).setEventsSecret",
	"upstream.idpOp.Execute",
}

func isKnown(stack string) bool {
	for f := range strings.SplitSeq(stack, " < ") {
		for _, k := range known {
			if rest, ok := strings.CutPrefix(f, k); ok && (rest[0] == ':' || rest[0] == '.') {
				return true
			}
		}
	}
	return false
}

func opening(at func(n int) string) (ended func()) {
	id := goroutineID()
	here := at(32) // as deep as a known function may be
	if outer, nested := openByGoroutine.Load(id); nested {
		if isKnown(here) {
			return func() {} // the outer one stays recorded
		}
		msg := fmt.Sprintf("store: a transaction is opened while this goroutine holds one; pass store.Join(ctx, q)\n"+
			"  opened: %s\n  held:   %s", here, outer)
		// Also on stderr: a recover on the way up would hide the panic's text.
		fmt.Fprintln(os.Stderr, msg)
		panic(msg) //nolint:forbidigo // test builds only: a nested transaction must not go unnoticed
	}
	openByGoroutine.Store(id, here)
	return func() { openByGoroutine.Delete(id) }
}

func goroutineID() string {
	buf := make([]byte, 64)
	buf = bytes.TrimPrefix(buf[:runtime.Stack(buf, false)], []byte("goroutine "))
	id, _, _ := bytes.Cut(buf, []byte(" "))
	return string(id)
}
