//go:build race || kelso_e2e

package store

import (
	"bytes"
	"fmt"
	"os"
	"runtime"
	"sync"
)

// Builds with the race detector or the kelso_e2e tag are test builds: there, a goroutine that opens a transaction
// while it holds one panics (see Join). The goroutine's id is read from its stack header, which Go doesn't promise to
// keep, so nothing outside tests relies on it: production has the bounded wait (DefaultAcquireTimeout) instead. A
// transaction opened by another goroutine that the holder waits for isn't seen here either.

var openByGoroutine sync.Map // goroutine id → where it opened its transaction

func opening(at func(n int) string) (ended func()) {
	id := goroutineID()
	here := at(16)
	if outer, nested := openByGoroutine.Load(id); nested {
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
