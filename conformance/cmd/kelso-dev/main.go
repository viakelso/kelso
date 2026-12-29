//go:build kelso_e2e

// Command kelso-dev runs a kelso dev stack for apps not written in Go (test only; never part of a release): the
// gateway, a broker and every service fake on fixed loopback ports, the first-party manifests pointed at the fakes, a
// seeded owner signed in with a virtual passkey, one connection per connector (two for slack: a bot token and a
// user token), the admin policy rules of a rules file (--policy-rules), the apps of an apps file registered with the
// admin API's app settings, and an HTTP control for the consent page, approvals, the fakes' change scripts and their
// clock (conformance/testkit/stack). It is built only with the kelso_e2e build tag:
//
//	go run -tags kelso_e2e ./conformance/cmd/kelso-dev --apps apps.json --info-file dev.json
//
// It needs a Postgres it may create a schema in (--database-url, default $KELSO_TEST_PG; `make pg-up` starts one).
// Every run starts from nothing and removes its state on exit (SIGINT or SIGTERM). Clients trust the CA in the info
// file's ca_file (Node: NODE_EXTRA_CA_CERTS).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/stack"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "kelso-dev:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("kelso-dev", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dsn := fs.String("database-url", os.Getenv(testkit.EnvPG), "admin DSN of a Postgres to create the stack's schema in")
	gwPort := fs.Int("gateway-port", stack.DefaultGatewayPort, "the gateway's port on 127.0.0.1 (https://localhost:PORT)")
	frontPort := fs.Int("fakes-port", stack.DefaultFrontPort, "the service fakes' port on 127.0.0.1")
	ctlPort := fs.Int("control-port", stack.DefaultControlPort, "the HTTP control's port on 127.0.0.1")
	appsFile := fs.String("apps", "", "a JSON array of apps to register, with the admin API's app settings (README): name, "+
		"redirect_uris, jwks_file, jwks or jwks_url, scopes, grants, level, automation, mint_taint_floor, "+
		"signed_approval_decisions, approval_max_age")
	preset := fs.String("preset", "trusted-writes", "the policy preset of every connection")
	policyRules := fs.String("policy-rules", "", "a YAML or JSON list of admin policy rules to add to the workspace's policy (explicit ops no preset allows)")
	connectors := fs.String("connectors", "", "comma-separated connectors to connect (default every connector with a fake)")
	infoFile := fs.String("info-file", "", "write the stack's info (JSON) here once it is ready")
	root := fs.String("root", "", "the kelso repository root (default: found from the working directory)")
	race := fs.Bool("race", false, "build the binaries with the race detector")
	verbose := fs.Bool("verbose", false, "print every process's output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dsn == "" {
		return errors.New("--database-url (or $" + testkit.EnvPG + ") is required: `make pg-up` prints one")
	}
	if *root == "" {
		var err error
		if *root, err = findRoot(); err != nil {
			return err
		}
	}
	dir, err := os.MkdirTemp("", "kelso-dev-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	_, _ = fmt.Fprintln(stderr, "kelso-dev: building the binaries")
	bins, err := stack.Build(ctx, stack.BuildOptions{Root: *root, Dir: filepath.Join(dir, "bin"), Race: *race, Log: stderr})
	if err != nil {
		return err
	}
	cfg := stack.Config{Root: *root, Dir: filepath.Join(dir, "state"), Bins: bins, DatabaseURL: *dsn,
		GatewayAddr: fmt.Sprintf("127.0.0.1:%d", *gwPort), FrontAddr: fmt.Sprintf("127.0.0.1:%d", *frontPort),
		ControlAddr: fmt.Sprintf("127.0.0.1:%d", *ctlPort), Preset: *preset, Log: stderr, Echo: *verbose, DevClock: true}
	if *connectors != "" {
		cfg.Connectors = strings.Split(*connectors, ",")
	}
	if *policyRules != "" {
		if cfg.PolicyRules, err = stack.ReadPolicyRules(*policyRules); err != nil {
			return err
		}
	}
	if *appsFile != "" {
		if cfg.Apps, err = stack.ReadAppSpecs(*appsFile); err != nil {
			return err
		}
	}
	s, err := stack.Start(ctx, cfg)
	if err != nil {
		return err
	}
	defer s.Close()
	if *infoFile != "" {
		if err := s.WriteInfo(*infoFile); err != nil {
			return err
		}
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(s.Info()); err != nil {
		return err
	}
	<-ctx.Done()
	_, _ = fmt.Fprintln(stderr, "kelso-dev: stopping")
	if p := s.Problems(); len(p) > 0 {
		return errors.New(strings.Join(p, "; "))
	}
	return nil
}

// findRoot walks up from the working directory to the directory holding go.work.
func findRoot() (string, error) {
	d, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(d, "go.work")); err == nil {
			return d, nil
		}
		p := filepath.Dir(d)
		if p == d {
			return "", errors.New("no go.work above the working directory: pass --root")
		}
		d = p
	}
}
