package host

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"viakelso.com/kelso/api/gen/kelso/browserhost/v1/browserhostv1connect"
	"viakelso.com/kelso/browser/internal/memory"
)

// After a write that failed, only a new process can go on. Whoever runs the host hears that from both of its loops.
func TestStuckMemory(t *testing.T) {
	w := newWire(t, nil)
	serve, connect := make(chan error, 1), make(chan error, 1)
	go func() { serve <- w.h.Serve(t.Context()) }()
	nobody := browserhostv1connect.NewLinkClient(http.DefaultClient, "http://127.0.0.1:1")
	go func() { connect <- w.h.connect(t.Context(), nobody, time.Millisecond, time.Millisecond) }()
	readOnly(t, filepath.Join(w.dir, "memory", "memory.db"))
	w.h.turn.Lock()
	err := w.h.want(want("p", 1, "").GetWant())
	w.h.turn.Unlock()
	if !errors.Is(err, memory.ErrStuck) {
		t.Fatalf("the write: %v", err)
	}
	for name, c := range map[string]chan error{"Serve": serve, "Connect": connect} {
		select {
		case err := <-c:
			if !errors.Is(err, memory.ErrStuck) {
				t.Errorf("%s: %v", name, err)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("%s goes on", name)
		}
	}
}

// readOnly makes every later write to a file that this process has open fail.
func readOnly(t *testing.T, path string) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	const open = "/proc/self/fd"
	all, err := os.ReadDir(open)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, e := range all {
		var fd int
		if to, err := os.Readlink(filepath.Join(open, e.Name())); err != nil || to != path {
			continue
		}
		if fd, err = strconv.Atoi(e.Name()); err != nil || fd == int(f.Fd()) {
			continue
		}
		if err := syscall.Dup3(int(f.Fd()), fd, syscall.O_CLOEXEC); err != nil {
			t.Fatal(err)
		}
		found++
	}
	if found != 1 {
		t.Fatalf("%d open files", found)
	}
}
