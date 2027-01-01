package main

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// The stores of a pool open their sockets beside each other in one process. That changes nothing for the files and folders that the
// process makes meanwhile and afterwards.
func TestControlSocketsLeaveOtherModesAlone(t *testing.T) {
	dir := t.TempDir()
	makes := func(name string) {
		t.Helper()
		d := filepath.Join(dir, name)
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(d); err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("a folder of mode %v, %v; want 700", fi.Mode().Perm(), err)
		}
	}
	var stores []string
	for _, n := range []string{"a", "b", "c", "d"} {
		makes(n)
		stores = append(stores, filepath.Join(dir, n))
	}
	var opening sync.WaitGroup
	for _, d := range stores {
		opening.Go(func() {
			for range 200 {
				ln, err := listenControl(t.Context(), d)
				if err != nil {
					t.Error(err)
					return
				}
				_ = ln.Close()
			}
		})
	}
	opening.Wait()
	makes("afterwards")
}
