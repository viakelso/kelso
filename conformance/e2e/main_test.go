package e2e

import (
	"flag"
	"os"
	"path/filepath"
	"testing"

	"viakelso.com/kelso/conformance/testkit/stack"
)

// bins holds the paths of the binaries TestMain built.
var bins struct {
	gateway, broker string // kelso-gateway and kelso-broker with their e2e hooks (stack.Bins)
	cli             string // kelso, as released
	// kelso-gateway and kelso-broker without the e2e hooks, as released
	gatewayDefault, brokerDefault string
	verifier                      string // kelso-verify, which the installer under test pins
}

// repoRoot is the repository root, relative to this package.
var repoRoot = filepath.Join("..", "..")

// TestMain builds the binaries once for every test. With -race, they are built with the race detector too, so a
// data race in a process under test fails the run (the process exits 66 and the test sees it).
func TestMain(m *testing.M) {
	flag.Parse()
	if testing.Short() {
		os.Exit(m.Run())
	}
	os.Exit(stack.RunTests(m.Run, stack.BuildOptions{Root: repoRoot, Race: raceEnabled, Version: e2eVersion, Defaults: true}, func(dir string, b stack.Bins) error {
		bins.gateway, bins.broker, bins.cli = b.Gateway, b.Broker, b.CLI
		bins.gatewayDefault, bins.brokerDefault = b.GatewayDefault, b.BrokerDefault
		bins.verifier = b.Verifier
		return setupTrust(dir, b.Verifier)
	}))
}

const raceEnabled = stack.RaceEnabled

// goTool returns the go command: the first on PATH, which `make` sets to the toolchain the build selected.
func goTool() string { return "go" }
