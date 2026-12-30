// Command kelso-browser-egress is the only way out of one browser container (38 The way out). kelso-browserd starts it
// in a container of its own and talks to it over standard input alone, so nothing the browser can reach controls it:
// first a line with the configuration, then the answers to the lease renewals.
//
// It opens its port after the first answer, and ends with the lease: when the deadline passes or its input ends.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"viakelso.com/kelso/browser/internal/deadline"
	"viakelso.com/kelso/browser/internal/egress"
	"viakelso.com/kelso/pkg/netguard"
)

// config is the first line of the input.
type config struct {
	Listen string   `json:"listen"` // address and port on the network it shares with the browser
	Hosts  []string `json:"hosts"`  // what the profile allows
	// Private hosts may have a private address. From the browser host's own configuration, never from the gateway.
	Private []string `json:"private"`
	// Forbidden addresses are refused whatever else is allowed: the browser host's own.
	Forbidden []netip.Prefix `json:"forbidden"`
}

func main() {
	if err := run(os.Stdin, os.Stdout, nil); err != nil {
		fmt.Fprintln(os.Stderr, "kelso-browser-egress:", err)
		os.Exit(1)
	}
}

// run serves until the lease ends. It writes the address it listens on to out. dial replaces the last step of
// connecting in tests.
func run(in io.Reader, out io.Writer, dial netguard.DialFunc) error {
	r := bufio.NewReaderSize(in, 1<<20)
	cfg, err := readConfig(r)
	if err != nil {
		return err
	}
	rules, err := egress.ParseRules(cfg.Hosts)
	if err != nil {
		return err
	}
	own, err := ownNetworks()
	if err != nil {
		return err
	}
	lease, err := deadline.Follow(r)
	if err != nil {
		return err
	}
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", cfg.Listen)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(out, ln.Addr()); err != nil {
		return err
	}
	p := &egress.Proxy{Rules: rules, Lease: lease, Dialer: &netguard.Dialer{
		AllowPrivate:   cfg.Private,
		ExtraForbidden: append(own, cfg.Forbidden...),
		Dial:           dial,
	}}
	if os.Getenv("KELSO_TRACE") != "" { // for tests: a line per broken connection is too much for every day
		p.Trace = func(from net.Addr, host, side string, err error) {
			fmt.Fprintf(os.Stderr, "kelso-browser-egress: %s %s to %s, %s: %v\n", time.Now().UTC().Format("15:04:05.000"), from, host, side, err)
		}
	}
	served := make(chan error, 1)
	go func() { served <- p.Serve(ln) }()
	select {
	case err := <-served:
		return err
	case <-lease.Done():
	}
	// Leaving the process closes what is left, so nothing that hangs can hold the way open.
	select {
	case err := <-served:
		return err
	case <-time.After(time.Second):
		return errors.New("connections didn't close in time")
	}
}

func readConfig(r *bufio.Reader) (config, error) {
	line, err := r.ReadSlice('\n')
	if err != nil {
		return config{}, fmt.Errorf("no configuration: %w", err)
	}
	var cfg config
	d := json.NewDecoder(strings.NewReader(string(line)))
	d.DisallowUnknownFields()
	if err := d.Decode(&cfg); err != nil {
		return config{}, fmt.Errorf("configuration: %w", err)
	}
	return cfg, nil
}

// ownNetworks are the networks this process is in: its own addresses, the machine's side of the container networks and
// the other containers.
func ownNetworks() ([]netip.Prefix, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil {
			return nil, err
		}
		out = append(out, p.Masked())
	}
	return out, nil
}
