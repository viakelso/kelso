package containers

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"viakelso.com/kelso/browser/internal/backend"
	"viakelso.com/kelso/browser/internal/deadline"
	"viakelso.com/kelso/browser/internal/transfer"
)

const (
	keeper = "keeper"
	// removeTime bounds one attempt to remove a session. The attempts go on until one succeeds.
	removeTime = 20 * time.Second
)

// session implements backend.Browser.
type session struct {
	b        *Backend
	name     string
	dir      string // its sockets
	password string
	lease    *deadline.Deadline
	until    time.Duration // the lease's first end
	proxy    *process
	browser  *process

	stopOnce sync.Once
	stop     chan struct{} // closed when the session shall end
	done     chan struct{} // closed when it is gone
	saved    atomic.Bool
}

// process is one `docker run -i`.
type process struct {
	in    io.WriteCloser
	gone  chan struct{}
	fault *tail // the end of what it wrote, for the error when a start fails
	exit  error // written before gone closes
}

// Start implements backend.Backend.
func (b *Backend) Start(ctx context.Context, spec backend.Spec) (backend.Browser, error) {
	if err := b.take(spec.Profile); err != nil {
		return nil, err
	}
	lease, err := deadline.Start(spec.Until)
	if err != nil {
		b.free(spec.Profile)
		return nil, ended(err)
	}
	id := strings.ToLower(rand.Text()[:12])
	s := &session{b: b, name: "kelso-browser-" + b.cfg.Name + "-" + id, dir: filepath.Join(b.sockets(), id), password: rand.Text(),
		lease: lease, until: spec.Until, stop: make(chan struct{}), done: make(chan struct{})}
	err = s.start(ctx, spec)
	go s.keep(spec.Profile, err == nil)
	if err == nil {
		return s, nil
	}
	s.end()
	select {
	case <-s.done:
	case <-ctx.Done():
	}
	return nil, err
}

func (s *session) start(ctx context.Context, spec backend.Spec) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { // no lease, no start
		select {
		case <-s.lease.Done():
			cancel()
		case <-ctx.Done():
		}
	}()

	// The group is this process's own. The container's first process is in it, the browser's user isn't.
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(s.dir, 0o770|os.ModeSetgid); err != nil {
		return err
	}
	inside := s.name + "-in"
	label := []string{"--label", hostLabel + "=" + s.b.cfg.Name, "--label", sessionLabel + "=" + s.name}
	// "internal" alone would leave the machine itself an address in the network.
	if _, err := docker(ctx, append(append([]string{"network", "create"}, label...),
		"--internal", "-o", "com.docker.network.bridge.gateway_mode_ipv4=isolated", inside)...); err != nil {
		return err
	}
	if _, err := docker(ctx, "volume", "create", "--label", hostLabel+"="+s.b.cfg.Name, s.b.volume(spec.Profile)); err != nil {
		return err
	}
	proxy, err := s.startProxy(ctx, spec, inside, label)
	if err != nil {
		return err
	}
	return s.startBrowser(ctx, spec, inside, proxy, label)
}

func (s *session) startProxy(ctx context.Context, spec backend.Spec, inside string, label []string) (string, error) {
	forbidden, err := s.b.forbidden(ctx)
	if err != nil {
		return "", err
	}
	args := append(s.b.limits(proxyMemory, proxyProcesses), label...)
	args = append(args, "--name", s.name+"-egress", "--user", proxyUser, "-e", "GOMEMLIMIT=128MiB",
		"--sysctl", fmt.Sprintf("net.ipv4.tcp_rmem=4096 65536 %d", proxySocketMax),
		"--sysctl", fmt.Sprintf("net.ipv4.tcp_wmem=4096 65536 %d", proxySocketMax),
		"--network", s.b.outside(), "--network", inside)
	args = append(args, s.b.cfg.proxyArgs...)
	out, w := io.Pipe()
	line := make(chan string, 1)
	go func() {
		r := bufio.NewReader(out)
		l, _ := r.ReadString('\n')
		line <- l
		_, _ = io.Copy(io.Discard, r)
	}()
	if s.proxy, err = s.run(append(args, s.b.cfg.Image, "kelso-browser-egress"), w); err != nil {
		_ = w.Close()
		return "", err
	}
	// Docker chooses the networks, so that they never collide with one the machine has. The proxy waits for its first
	// line, so there is time to look its address up.
	var addr string
	if err := s.wait(ctx, s.proxy, func() bool {
		addr, err = docker(ctx, "inspect", "-f", `{{if .State.Running}}{{with index .NetworkSettings.Networks "`+inside+`"}}{{.IPAddress}}{{end}}{{end}}`, s.name+"-egress")
		return err == nil && addr != ""
	}); err != nil {
		return "", err
	}
	addr = net.JoinHostPort(addr, proxyPort)
	first, err := json.Marshal(map[string]any{"listen": addr, "hosts": spec.Hosts, "private": s.b.cfg.Private, "forbidden": forbidden})
	if err != nil {
		return "", err
	}
	if err := s.begin(s.proxy, first); err != nil {
		return "", err
	}
	select {
	case l := <-line:
		if strings.TrimSpace(l) != addr {
			return "", s.proxy.failed("the egress proxy didn't start")
		}
		return addr, nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (s *session) startBrowser(ctx context.Context, spec backend.Spec, inside, proxy string, label []string) error {
	view := s.b.cfg.View
	sandbox := "no"
	if s.b.sandbox {
		sandbox = "yes"
	}
	args := append(s.b.browserLimits(s.b.sandbox), label...)
	args = append(args, "--name", s.name+"-browser", "--network", inside,
		"--cap-add", "SETUID", "--cap-add", "SETGID", // for the first process, which gives them up for the browser
		"--group-add", fmt.Sprint(os.Getegid()),
		"--mount", "type=volume,src="+s.b.volume(spec.Profile)+",dst=/profile",
		"--mount", s.sockets(),
		"-e", "PROXY="+proxy, "-e", "SANDBOX="+sandbox, "-e", "VIEW_ADDRESS="+view.Addr().String(), "-e", fmt.Sprintf("VIEW_PORT=%d", view.Port()),
		s.b.cfg.Image, "kelso-browser-init", "-user", browserUser, "-secret", "NEKO_MEMBER_OBJECT_USERS",
		"-relay", "/run/kelso/"+string(backend.CDP)+"=9222", "-relay", "/run/kelso/"+string(backend.View)+"=8080",
		"-relay", "/run/kelso/"+string(backend.Files)+"="+transfer.Port,
		"-relay", fmt.Sprintf("/run/kelso/%s=own:%d", backend.Picture, view.Port()), "--", "start-browser")
	var err error
	if s.browser, err = s.run(args, nil); err != nil {
		return err
	}
	// It can only give control if it may have it itself.
	users, err := json.Marshal([]any{map[string]any{"username": keeper, "password": s.password,
		"profile": map[string]bool{"is_admin": true, "can_login": true, "can_connect": true, "can_host": true}}})
	if err != nil {
		return err
	}
	if err := s.begin(s.browser, users); err != nil {
		return err
	}
	return s.wait(ctx, s.browser, func() bool {
		if _, err := s.debugger(ctx); err != nil {
			return false
		}
		return s.get(ctx, backend.View, "/health", nil) == nil
	})
}

// run starts a container that has an input. out gets what it prints and is closed at its end; nil puts it with the rest.
func (s *session) run(args []string, out io.WriteCloser) (*process, error) {
	cmd := exec.Command("docker", append([]string{"run", "-i", "--rm"}, args...)...) //nolint:gosec,noctx // ends with its input
	p := &process{gone: make(chan struct{}), fault: &tail{to: s.b.cfg.Log}}
	var err error
	if p.in, err = cmd.StdinPipe(); err != nil {
		return nil, err
	}
	cmd.Stdout, cmd.Stderr = p.fault, p.fault
	if out != nil {
		cmd.Stdout = out
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	go func() {
		p.exit = cmd.Wait()
		if out != nil {
			_ = out.Close()
		}
		close(p.gone)
	}()
	return p, nil
}

// begin sends the first line of a container, and the lease.
func (s *session) begin(p *process, first []byte) error {
	if _, err := p.in.Write(append(first, '\n')); err != nil {
		return p.failed("it took no input")
	}
	return deadline.Send(p.in, s.until)
}

// wait asks until something is so, or the container is gone.
func (s *session) wait(ctx context.Context, p *process, ok func() bool) error {
	for !ok() {
		select {
		case <-p.gone:
			return p.failed("the container ended")
		case <-ctx.Done():
			return p.failed(ctx.Err().Error())
		case <-time.After(100 * time.Millisecond):
		}
	}
	return nil
}

// keep waits for the end of a session, whatever ends it, and doesn't give up before it is gone.
func (s *session) keep(profile string, started bool) {
	select {
	case <-s.stop:
		if started {
			_ = s.proxy.in.Close() // the way out goes first
			s.saved.Store(s.write())
		}
	case <-s.lease.Done():
	case <-s.proxy.over():
	case <-s.browser.over():
	}
	s.end()
	s.lease.End()
	for _, p := range []*process{s.proxy, s.browser} {
		if p != nil {
			_ = p.in.Close()
		}
	}
	for !s.removed() {
		time.Sleep(time.Second)
	}
	s.b.free(profile)
	close(s.done)
}

// removed reports whether nothing is left of the session, and removes what is.
func (s *session) removed() bool {
	ctx, cancel := context.WithTimeout(context.Background(), removeTime)
	defer cancel()
	// Without their input they end by themselves, unless they are stuck. A docker command that still runs may be about to
	// make its container, so the list below counts only when both are gone.
	gone := true
	soon := time.After(3 * time.Second)
	for _, p := range []*process{s.proxy, s.browser} {
		if p != nil {
			select {
			case <-p.gone:
			case <-soon:
				gone = false
				soon = time.After(0)
			}
		}
	}
	return s.b.remove(ctx, sessionLabel+"="+s.name) == nil && gone && os.RemoveAll(s.dir) == nil
}

// write lets Chromium close by itself, which writes the profile.
func (s *session) write() bool {
	ctx, cancel := context.WithTimeout(context.Background(), s.b.writeTime())
	defer cancel()
	url, err := s.debugger(ctx)
	if err != nil {
		return false
	}
	c, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPClient: s.client(backend.CDP)}) //nolint:bodyclose // the library closes it
	if err != nil {
		return false
	}
	defer func() { _ = c.CloseNow() }()
	if wsjson.Write(ctx, c, map[string]any{"id": 1, "method": "Browser.close"}) != nil {
		return false
	}
	c.SetReadLimit(1 << 20)
	for {
		var answer struct {
			ID    int             `json:"id"`
			Error json.RawMessage `json:"error"`
		}
		if wsjson.Read(ctx, c, &answer) != nil {
			return false
		}
		if answer.ID == 1 {
			if len(answer.Error) != 0 {
				return false
			}
			break
		}
	}
	select {
	case <-s.browser.gone:
		return s.browser.exit == nil
	case <-ctx.Done():
		return false
	}
}

// sockets is the mount of the session's folder of sockets.
func (s *session) sockets() string {
	if v := s.b.cfg.SocketVolume; v != "" {
		// Docker 26 or later; Open needs a later one anyway. The sub-path has to exist, and does. Without volume-nocopy
		// Docker gives the empty folder the owner and mode of /run/kelso in the image, and kelso-browserd can't reach the
		// sockets.
		return "type=volume,src=" + v + ",dst=/run/kelso,volume-subpath=" + filepath.Join(s.b.cfg.Name, filepath.Base(s.dir)) + ",volume-nocopy"
	}
	return "type=bind,src=" + s.dir + ",dst=/run/kelso"
}

func (s *session) end() { s.stopOnce.Do(func() { close(s.stop) }) }

// Move implements backend.Browser.
func (s *session) Move(until time.Duration) error {
	if s.ending() {
		return backend.ErrEnded
	}
	if err := s.lease.Move(until); err != nil {
		return ended(err)
	}
	if err := errors.Join(deadline.Send(s.proxy.in, until), deadline.Send(s.browser.in, until)); err != nil {
		return backend.ErrEnded // an input that takes nothing has no container any more
	}
	return nil
}

func (s *session) ending() bool {
	select {
	case <-s.stop:
		return true
	default:
		return !s.lease.Held()
	}
}

// Dial implements backend.Browser.
func (s *session) Dial(ctx context.Context, door backend.Door) (net.Conn, error) {
	if s.ending() {
		return nil, backend.ErrEnded
	}
	return s.dial(ctx, door)
}

func (s *session) dial(ctx context.Context, door backend.Door) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(s.dir, string(door)))
}

// Keeper implements backend.Browser.
func (s *session) Keeper() (string, string) { return keeper, s.password }

// Done implements backend.Browser.
func (s *session) Done() <-chan struct{} { return s.done }

// Saved implements backend.Browser.
func (s *session) Saved() bool {
	select {
	case <-s.done:
		return s.saved.Load()
	default:
		return false
	}
}

// Stop implements backend.Browser.
func (s *session) Stop(ctx context.Context) error {
	s.end()
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("containers: the browser may still be there: %w", ctx.Err())
	}
}

func (s *session) client(door backend.Door) *http.Client {
	return &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return s.dial(ctx, door)
	}}}
}

// debugger is the address of the browser as a whole at its CDP door.
func (s *session) debugger(ctx context.Context) (string, error) {
	var v struct {
		URL string `json:"webSocketDebuggerUrl"`
	}
	err := s.get(ctx, backend.CDP, "/json/version", &v)
	if err == nil && v.URL == "" {
		err = errors.New("containers: the browser names no address")
	}
	return v.URL, err
}

// get asks a door for a page, and decodes it as JSON unless into is nil.
func (s *session) get(ctx context.Context, door backend.Door, path string, into any) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	// Chromium answers only to an address or localhost as the host.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1"+path, nil)
	if err != nil {
		return err
	}
	resp, err := s.client(door).Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("containers: %s answers %s", door, resp.Status)
	}
	if into == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(into)
}

func ended(err error) error {
	if errors.Is(err, deadline.ErrEnded) {
		return backend.ErrEnded
	}
	return err
}

func (p *process) over() <-chan struct{} {
	if p == nil {
		return nil
	}
	return p.gone
}

func (p *process) failed(what string) error {
	return fmt.Errorf("containers: %s: %s", what, p.fault)
}

// tail keeps the end of what is written to it and passes everything on.
type tail struct {
	to io.Writer

	mu sync.Mutex
	b  []byte
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	t.b = append([]byte(nil), t.b[max(0, len(t.b)-500):]...)
	if t.to != nil {
		_, _ = t.to.Write(p)
	}
	return len(p), nil
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return last(t.b)
}
