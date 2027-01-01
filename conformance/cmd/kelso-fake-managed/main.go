// Command kelso-fake-managed is the fake gateway for a product built on managed workspaces, and the suite that checks
// the product (conformance/managed/README.md):
//
//	kelso-fake-managed serve -dir DIR -return-url https://localhost:3000/connected
//	kelso-fake-managed check -dir DIR -product http://127.0.0.1:3001
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"viakelso.com/kelso/conformance/managed"
	"viakelso.com/kelso/conformance/managed/fake"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "kelso-fake-managed:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: kelso-fake-managed serve|check [flags]")
	}
	if args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(os.Stderr, "usage: kelso-fake-managed serve|check [flags]\n\nserve  Start the fake gateway\ncheck  Check a product against the fake\n\nUse serve --help or check --help for their flags.")
		return nil
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	dir := f.String("dir", "", "the directory of info.json and ca.pem (it must exist)")
	switch args[0] {
	case "serve":
		listen := f.String("listen", "127.0.0.1:4930", "the gateway's address, loopback only")
		control := f.String("control", "127.0.0.1:4931", "the control address, loopback only, without authentication")
		back := f.String("return-url", "", "the product's return address")
		if err := f.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		if *dir == "" || *back == "" {
			return errors.New("serve needs -dir and -return-url")
		}
		s, err := fake.StartSession(*listen, *control, *back, *dir)
		if err != nil {
			return err
		}
		defer s.Close()
		fmt.Printf("gateway %s\ncontrol %s\ninfo    %s\n", s.Info.Gateway, s.Info.Control, filepath.Join(*dir, "info.json"))
		<-ctx.Done()
		return nil
	case "check":
		product := f.String("product", "", "the address of the product's test routes")
		changes := f.String("ceiling", "", `what the app's ceiling has instead of the default, such as {"permissions": {"outward": "allow"}}`)
		if err := f.Parse(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil
			}
			return err
		}
		limits, err := managed.ProductCeiling(*changes)
		if err != nil {
			return err
		}
		return check(ctx, *dir, *product, limits)
	}
	return fmt.Errorf("no command %q", args[0])
}

func check(ctx context.Context, dir, product string, limits *managed.Ceiling) error {
	raw, err := os.ReadFile(filepath.Join(dir, "info.json")) // #nosec G304 G703 -- the caller's own directory
	if err != nil {
		return err
	}
	var info fake.Info
	if err := json.Unmarshal(raw, &info); err != nil {
		return err
	}
	pem, err := os.ReadFile(info.CAFile)
	if err != nil {
		return err
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	roots.AppendCertsFromPEM(pem)
	hc := &http.Client{Timeout: time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}}}
	found, err := managed.Product(ctx, managed.ProductTarget{Driver: product, GatewayURL: info.Gateway, HTTP: hc, Ceiling: limits,
		Operator: func(o managed.Order) (managed.Reply, error) { return order(ctx, info.Control, o) }})
	if err != nil {
		return err
	}
	used, err := json.Marshal(limits)
	if err != nil {
		return err
	}
	fmt.Printf("ceiling %s\n", used)
	for _, f := range found {
		fmt.Println("FAIL", f)
	}
	if len(found) > 0 {
		return fmt.Errorf("%d of %d cases failed", len(found), len(managed.ProductCases))
	}
	fmt.Println("ok", len(managed.ProductCases), "cases")
	return nil
}

func order(ctx context.Context, control string, o managed.Order) (r managed.Reply, err error) {
	body, err := json.Marshal(o)
	if err != nil {
		return r, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, control, bytes.NewReader(body))
	if err != nil {
		return r, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return r, err
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 16<<20))
	if err != nil {
		return r, err
	}
	if res.StatusCode != http.StatusOK {
		return r, errors.New(strings.TrimSpace(string(raw)))
	}
	return r, json.Unmarshal(raw, &r)
}
