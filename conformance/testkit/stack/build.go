package stack

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"sync"
)

// Bins are the binaries a stack runs.
//
// The gateway and the broker are built with the kelso_e2e tag, which compiles in each one's end-to-end hook; with
// its variables unset a hook does nothing, so the binaries then behave as released. The gateway's hook
// (gateway/cmd/kelso-gateway/e2e_hook.go) takes KELSO_E2E_AUDIT_CHECKPOINT_INTERVAL, which
// shortens the audit log's checkpoint interval (CheckpointInterval), so a reconciliation doesn't wait a minute for
// the checkpoint that covers what it compares. The broker's points its connections at the fakes
// (KELSO_E2E_SERVICES) and its watch scheduler at the stack's clock (KELSO_E2E_WATCH_CLOCK). Both date the services' own
// rules by KELSO_E2E_PROVIDER_RULES_FROM (ProviderRules).
type Bins struct {
	Gateway string // kelso-gateway with the kelso_e2e tag
	Broker  string // kelso-broker with the kelso_e2e tag
	// GatewayDefault and BrokerDefault are kelso-gateway and kelso-broker without the e2e hooks, as released (set
	// only when Build was asked for them).
	GatewayDefault, BrokerDefault string
	CLI                           string // kelso, as released
	Verifier                      string // kelso-verify, as released (the installer pins it by digest)
}

// BuildOptions say how to build.
type BuildOptions struct {
	Root         string // the repository root
	Dir          string // where the binaries go
	Race         bool   // build with -race (the default builds never are: they are the release builds)
	Version      string // the release the gateway and the broker say they are, as a release build does (main.version); empty: none
	Defaults     bool   // also build the gateway and the broker without the e2e hooks
	ServicesOnly bool   // build only the gateway and broker; omit the CLI and verifier
	Log          io.Writer
}

// Build builds the binaries with the go command first on PATH (`make` puts the selected toolchain there), all at
// once: each is a link of its own (the compiled packages come from the build cache), and a stack waits for all of
// them. Each build's output goes to Log in the order of Bins, not interleaved.
func Build(ctx context.Context, o BuildOptions) (Bins, error) {
	b := Bins{Gateway: filepath.Join(o.Dir, "kelso-gateway-e2e"), Broker: filepath.Join(o.Dir, "kelso-broker-e2e")}
	type build struct {
		out, module, pkg, tags string
		race                   bool
		log                    bytes.Buffer
		err                    error
	}
	builds := []*build{
		{out: b.Gateway, module: "gateway", pkg: "./cmd/kelso-gateway", tags: "kelso_e2e", race: o.Race},
		{out: b.Broker, module: "broker", pkg: "./cmd/kelso-broker", tags: "kelso_e2e", race: o.Race},
	}
	if !o.ServicesOnly {
		b.CLI, b.Verifier = filepath.Join(o.Dir, "kelso"), filepath.Join(o.Dir, "kelso-verify")
		builds = append(builds, &build{out: b.CLI, module: "cli", pkg: "./cmd/kelso", race: o.Race}, &build{out: b.Verifier, module: "cli", pkg: "./cmd/kelso-verify"})
	}
	if o.Defaults {
		b.GatewayDefault, b.BrokerDefault = filepath.Join(o.Dir, "kelso-gateway"), filepath.Join(o.Dir, "kelso-broker")
		builds = append(builds, &build{out: b.GatewayDefault, module: "gateway", pkg: "./cmd/kelso-gateway"},
			&build{out: b.BrokerDefault, module: "broker", pkg: "./cmd/kelso-broker"})
	}
	var wg sync.WaitGroup
	for _, x := range builds {
		wg.Go(func() {
			args := []string{"build", "-trimpath", "-o", x.out}
			if x.race {
				args = append(args, "-race")
			}
			if o.Version != "" && x.module != "cli" {
				args = append(args, "-ldflags", "-X main.version="+o.Version)
			}
			if x.tags != "" {
				args = append(args, "-tags", x.tags)
			}
			cmd := exec.CommandContext(ctx, "go", append(args, x.pkg)...) //nolint:gosec // G204: the go tool on fixed packages
			cmd.Dir = filepath.Join(o.Root, x.module)
			cmd.Stdout, cmd.Stderr = &x.log, &x.log
			if err := cmd.Run(); err != nil {
				x.err = fmt.Errorf("build %s: %w", x.pkg, err)
			}
		})
	}
	wg.Wait()
	var errs []error
	for _, x := range builds {
		if o.Log != nil {
			_, _ = o.Log.Write(x.log.Bytes())
		}
		errs = append(errs, x.err)
	}
	if err := errors.Join(errs...); err != nil {
		return Bins{}, err
	}
	return b, nil
}
