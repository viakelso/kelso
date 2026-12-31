// Command kelso-browserd is kelso's own browser worker (38 The browser host). It dials the gateway, and runs the browsers
// that the gateway wants in containers next to its own (38 Where the worker runs).
//
//	kelso-browserd -new -state DIR                 makes the memory of a worker that has just been enrolled
//	kelso-browserd -gateway URL -name NAME ...     serves until SIGTERM
//
// The state folder holds what has to outlive the process: ca.pem, cert.pem and key.pem from the enrolment, the memory and
// the journal. On SIGTERM it ends its browsers, each after a moment to write its profile, and then itself.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/gen/kelso/browserhost/v1/browserhostv1connect"
	"viakelso.com/kelso/browser/internal/backend"
	"viakelso.com/kelso/browser/internal/containers"
	"viakelso.com/kelso/browser/internal/deadline"
	"viakelso.com/kelso/browser/internal/host"
	"viakelso.com/kelso/browser/internal/journal"
	"viakelso.com/kelso/browser/internal/memory"
	"viakelso.com/kelso/pkg/clock"
)

const (
	// The defaults of the limits of 38 Streams.
	streams, window = host.DefaultStreams, host.DefaultWindow

	// The gateway answers a ping within this time, or the connection is dead. Without pings a connection that died
	// without a word would be noticed only when a renewal gets no answer, and never while nothing runs.
	pingAfter = 15 * time.Second

	// view is where Neko listens for WebRTC inside a browser's container. Nothing outside reaches it: the picture goes
	// through the gateway.
	view = "127.0.0.1:8002"
)

type options struct {
	create                    bool
	gateway, state, sockets   string
	socketVolume, name, image string
	memory                    int64
	slots, viewers, rate      int
	private, forbid           string
	writeTime, stopTime       time.Duration
	requireSandbox            bool
	limits                    limits
	// open opens the backend; nil: containers.Open.
	open func(context.Context, containers.Config) (backend.Backend, error)
}

// limits are the worker's own limits for streams.
type limits struct{ streams, window, control int }

func (l limits) check() error {
	if l.streams < host.MinStreams || l.streams > host.MaxStreams || l.window < host.MinWindow || l.window > host.MaxWindow ||
		l.control < host.MinWindow || l.control > host.MaxWindow {
		return fmt.Errorf("-streams must be %d to %d, -stream-window and -control-reserve %d to %d", host.MinStreams,
			host.MaxStreams, host.MinWindow, host.MaxWindow)
	}
	if int64(l.streams)*int64(l.window)+int64(l.control) > host.MaxConnection {
		return errors.New("-streams times -stream-window plus -control-reserve is more than one HTTP/2 window can hold")
	}
	return nil
}

func (l limits) proto() *v1.Limits {
	return &v1.Limits{Streams: uint32(l.streams), StreamWindow: uint32(l.window), Control: uint32(l.control)} //nolint:gosec // within the bounds of check
}

func main() {
	var o options
	flag.BoolVar(&o.create, "new", false, "make the memory of a worker that has just been enrolled, in -state, and end")
	flag.StringVar(&o.gateway, "gateway", "", "the gateway's address for workers (https://...)")
	flag.StringVar(&o.state, "state", "/var/lib/kelso-browserd", "the folder that outlives the process")
	flag.StringVar(&o.sockets, "sockets", "/run/kelso-browser", "the folder of the browsers' sockets; short, a socket's path has at most 107 bytes")
	flag.StringVar(&o.socketVolume, "socket-volume", "", "the Docker volume mounted at -sockets, when this runs in a container")
	flag.StringVar(&o.name, "name", "", "tells this worker's containers from those of another on the same Docker. Each worker on one Docker needs its own: a worker that starts ends every browser of its name")
	flag.StringVar(&o.image, "image", "kelso-browser", "the image of a browser session")
	flag.Int64Var(&o.memory, "memory", 2<<30, "the memory of one browser, in bytes")
	flag.IntVar(&o.slots, "slots", 2, "how many browsers may run at once")
	flag.IntVar(&o.viewers, "viewers", host.DefaultViewers, "how many people may watch one browser at once")
	flag.IntVar(&o.rate, "rate", host.DefaultRate, fmt.Sprintf("the most pictures a second for one viewer, 1 to %d", host.MaxRate))
	flag.StringVar(&o.private, "private", "", "hosts, separated by commas, that may have a private address")
	flag.StringVar(&o.forbid, "forbid", "", "address prefixes of this machine, separated by commas, that it doesn't see itself; with \"*\" (all public sites) also the network's own IPv6 prefix, its NAT64 prefix and its public address")
	flag.DurationVar(&o.writeTime, "write-time", 5*time.Second, "how long a browser that ends gets to write its profile")
	flag.DurationVar(&o.stopTime, "stop-time", 30*time.Second, "how long the end of all browsers may take on SIGTERM; Docker's --stop-timeout has to be longer")
	flag.BoolVar(&o.requireSandbox, "require-sandbox", false, "refuse to run where Chromium's own sandbox doesn't work")
	flag.IntVar(&o.limits.streams, "streams", streams, "streams at once on the connection to the gateway")
	flag.IntVar(&o.limits.window, "stream-window", window, "bytes that one stream may have unread")
	flag.IntVar(&o.limits.control, "control-reserve", window, "bytes kept for control above all streams")
	flag.Parse()
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(o, log); err != nil {
		log.Error("kelso-browserd ends", "error", err)
		os.Exit(1)
	}
}

func run(o options, log *slog.Logger) error {
	lock, err := own(o.state)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	if o.create {
		return memory.Create(filepath.Join(o.state, "memory"))
	}
	if err := o.limits.check(); err != nil {
		return err
	}
	if o.viewers < 1 || o.rate < 1 || o.rate > host.MaxRate {
		return fmt.Errorf("-viewers must be at least 1, -rate 1 to %d", host.MaxRate)
	}
	u, err := url.Parse(o.gateway)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("-gateway needs an https address")
	}
	forbid, err := prefixes(o.forbid)
	if err != nil {
		return err
	}
	client, err := linkClient(o.state, o.limits)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	// The backend ends the browsers of an earlier process, so it comes after everything that can still refuse.
	mem, err := memory.Open(filepath.Join(o.state, "memory"))
	if err != nil {
		return fmt.Errorf("the memory (only an enrolment makes a new one): %w", err)
	}
	defer func() { _ = mem.Close() }()
	j, err := journal.Open(filepath.Join(o.state, "journal"), clock.Real{})
	if err != nil {
		return err
	}
	defer func() { _ = j.Close() }()
	open := o.open
	if open == nil {
		open = func(ctx context.Context, cfg containers.Config) (backend.Backend, error) {
			return containers.Open(ctx, cfg)
		}
	}
	b, err := open(ctx, containers.Config{
		Name: o.name, Image: o.image, Dir: o.sockets, SocketVolume: o.socketVolume, Memory: o.memory, WriteTime: o.writeTime,
		View: netip.MustParseAddrPort(view), RequireSandbox: o.requireSandbox, Private: list(o.private), Forbidden: forbid,
	})
	if err != nil {
		return err
	}
	h := host.New(host.Config{Version: version(), Backend: b, Memory: mem, Journal: j, Slots: o.slots, Now: deadline.Now,
		Clock: clock.Real{}, Log: log, Limits: o.limits.proto(), Viewers: o.viewers, Rate: uint32(o.rate)})

	work, stopWork := context.WithCancel(context.Background())
	ended := make(chan error, 2)
	go func() { ended <- h.Serve(work) }()
	go func() {
		ended <- h.Connect(work, browserhostv1connect.NewLinkClient(client, strings.TrimSuffix(o.gateway, "/")))
	}()
	log.Info("kelso-browserd runs", "name", o.name, "sandbox", b.Sandbox())
	var failed error
	select {
	case <-ctx.Done():
	case failed = <-ended:
	}
	// The connection stays while the browsers end, so that the gateway hears it.
	stopping, done := context.WithTimeout(context.Background(), o.stopTime)
	defer done()
	stopped := h.Stop(stopping)
	stopWork()
	return errors.Join(failed, stopped, h.Close(stopping))
}

// linkClient is the HTTP client for the gateway: HTTP/2 only, with the certificate of the enrolment.
func linkClient(state string, l limits) (*http.Client, error) {
	ca, err := os.ReadFile(filepath.Join(state, "ca.pem")) //nolint:gosec // the worker's own folder
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("ca.pem holds no certificate")
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(state, "cert.pem"), filepath.Join(state, "key.pem"))
	if err != nil {
		return nil, err
	}
	return &http.Client{Transport: transport(roots, []tls.Certificate{cert}, l)}, nil
}

func transport(roots *x509.CertPool, certs []tls.Certificate, l limits) *http.Transport {
	t := &http.Transport{
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: certs},
		ForceAttemptHTTP2: true,
		Protocols:         new(http.Protocols),
		HTTP2:             receiving(l),
	}
	t.Protocols.SetHTTP2(true)
	return t
}

// receiving is the HTTP/2 configuration of a receiver that keeps to the limits. The gateway's server needs the same
// windows (38 Streams): with Go's defaults, pictures that nobody reads hold up the whole link.
func receiving(l limits) *http.HTTP2Config {
	return &http.HTTP2Config{
		SendPingTimeout: pingAfter, PingTimeout: pingAfter,
		MaxReceiveBufferPerStream: l.window, MaxReceiveBufferPerConnection: l.streams*l.window + l.control,
	}
}

func version() string {
	if i, ok := debug.ReadBuildInfo(); ok && i.Main.Version != "" {
		return i.Main.Version
	}
	return "unknown"
}

func list(s string) []string {
	var out []string
	for f := range strings.SplitSeq(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func prefixes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range list(s) {
		p, err := netip.ParsePrefix(f)
		if err != nil {
			return nil, fmt.Errorf("-forbid: %w", err)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}
