//go:build kelso_e2e

package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/managed/fake"
)

// The TypeScript sample (web/packages/sdk-ts/examples/managed-product.ts) passes the product suite, over the network and
// through the command, as a product of somebody else would. It shares no code with the fake, so a form both Go sides
// got wrong in the same way shows here.
func TestSampleProduct(t *testing.T) {
	if _, err := exec.LookPath("pnpm"); err != nil {
		t.Fatal("pnpm is required (make web-install)")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	product := "http://" + l.Addr().String()
	_ = l.Close()
	dir := t.TempDir()
	s, err := fake.StartSession("", "", product+"/connected", dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	pkg, err := filepath.Abs("../../../web/packages/sdk-ts")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "pnpm", "exec", "vitest", "run", "--testTimeout=120000", "test/examples/product-server.test.ts")
	cmd.Dir = pkg
	cmd.Env = append(os.Environ(), "KELSO_FAKE_INFO="+filepath.Join(dir, "info.json"), "NODE_EXTRA_CA_CERTS="+s.Info.CAFile, "NO_COLOR=1")
	done := make(chan error, 1)
	var out []byte
	go func() {
		var err error
		out, err = cmd.CombinedOutput()
		done <- err
	}()
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			_ = request(ctx, http.MethodPost, product+"/stop")
			if err := <-done; err != nil {
				t.Errorf("vitest: %v\n%s", err, out)
			}
		}
	}
	defer stop()
	for request(ctx, http.MethodGet, product+"/ready") != nil {
		select {
		case err := <-done:
			stopped = true
			t.Fatalf("the sample's server ended: %v\n%s", err, out)
		case <-time.After(100 * time.Millisecond):
		}
	}
	for range 2 { // a developer runs it again without starting everything anew
		if err := run(ctx, []string{"check", "-dir", dir, "-product", product}); err != nil {
			stop()
			t.Fatalf("%v\n%s", err, out)
		}
	}
}

func request(ctx context.Context, method, url string) error {
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	_ = res.Body.Close()
	if res.StatusCode >= 300 {
		return fmt.Errorf("%s: %d", url, res.StatusCode)
	}
	return nil
}
