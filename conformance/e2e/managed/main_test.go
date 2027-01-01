package managed_test

import (
	"flag"
	"os"
	"path/filepath"
	"testing"

	"viakelso.com/kelso/conformance/testkit/stack"
)

var repoRoot = filepath.Join("..", "..", "..")
var bins stack.Bins

func TestMain(m *testing.M) {
	flag.Parse()
	if testing.Short() {
		os.Exit(m.Run())
	}
	os.Exit(stack.RunTests(m.Run, stack.BuildOptions{Root: repoRoot, Race: stack.RaceEnabled, Version: "v0.0.0-e2e", ServicesOnly: true}, func(_ string, b stack.Bins) error {
		bins = b
		return nil
	}))
}
