package stack

import (
	"context"
	"fmt"
	"os"
)

// RunTests builds binaries in a private directory for this test process and removes them afterwards. It allocates
// BuildOptions.Dir and supplies the binaries to ready before running tests. TestMain handles -short before calling it.
func RunTests(run func() int, o BuildOptions, ready func(string, Bins) error) int {
	dir, err := os.MkdirTemp("", "kelso-e2e-bin-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer func() { _ = os.RemoveAll(dir) }()
	o.Dir = dir
	if o.Log == nil {
		o.Log = os.Stderr
	}
	b, err := Build(context.Background(), o)
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2e: %v\n", err)
		return 1
	}
	if err := ready(dir, b); err != nil {
		fmt.Fprintf(os.Stderr, "e2e: %v\n", err)
		return 1
	}
	return run()
}
