package testkit

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/jpeg"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"viakelso.com/kelso/browser/internal/backend"
	"viakelso.com/kelso/browser/internal/deadline"
	"viakelso.com/kelso/browser/internal/screen/screentest"
	"viakelso.com/kelso/pkg/clock"
)

// FakeBrowser runs the real worker, replacing only the browser's CDP and Neko endpoints.
// Its isolated fake sign-in page accepts Enter and writes that sign-in only when the browser stops cleanly.
func FakeBrowser(t *testing.T, c clock.Clock, url string, client *http.Client, options ...Option) *Fake {
	t.Helper()
	b := &fakeBackend{t: t, saved: map[string]bool{}, anyCharacter: true}
	for _, o := range options {
		o(b)
	}
	connect(t, c, url, client, b)
	return &Fake{b: b}
}

// Option changes what FakeBrowser's worker is like.
type Option func(*fakeBackend)

// AnyCharacter sets whether the worker says that it takes keys for any character, as one of today does.
func AnyCharacter(says bool) Option { return func(b *fakeBackend) { b.anyCharacter = says } }

// Fake observes only the fake page's form submission, never a real site's contents.
type Fake struct{ b *fakeBackend }

// LeaveOut says that a key of the viewer in control of a profile's browser wasn't pressed, if there is such a viewer.
func (f *Fake) LeaveOut(profile string, keysym uint32) (said bool) {
	f.b.mu.Lock()
	runs := append([]*fakeBrowser(nil), f.b.runs...)
	f.b.mu.Unlock()
	for _, run := range runs {
		if run.profile == profile {
			said = run.n.LeaveOut(run.n.Host(), keysym) == nil || said
		}
	}
	return said
}

// Submitted reports whether Enter reached this profile's fake sign-in form.
func (f *Fake) Submitted(profile string) bool {
	f.b.mu.Lock()
	runs := append([]*fakeBrowser(nil), f.b.runs...)
	f.b.mu.Unlock()
	for _, run := range runs {
		if run.profile != profile {
			continue
		}
		for _, e := range run.n.Typed() {
			var payload struct{ Keysym uint32 }
			if e.Event == "control/keydown" && json.Unmarshal(e.Payload, &payload) == nil && payload.Keysym == 65293 {
				return true
			}
		}
	}
	return false
}

type fakeBackend struct {
	t     *testing.T
	mu    sync.Mutex
	saved map[string]bool
	runs  []*fakeBrowser

	anyCharacter bool
}

func (b *fakeBackend) Start(_ context.Context, spec backend.Spec) (backend.Browser, error) {
	b.t.Helper()
	n := screentest.New(b.t)
	var picture bytes.Buffer
	if err := jpeg.Encode(&picture, image.NewGray(image.Rect(0, 0, 1280, 720)), nil); err != nil {
		return nil, err
	}
	n.SetPicture(picture.Bytes())
	lease, err := deadline.Start(spec.Until)
	if err != nil {
		return nil, err
	}
	f := &fakeBrowser{b: b, profile: spec.Profile, n: n, lease: lease, done: make(chan struct{})}
	b.mu.Lock()
	b.runs = append(b.runs, f)
	b.mu.Unlock()
	go func() {
		select {
		case <-lease.Done():
			f.end(false)
		case <-f.done:
		}
	}()
	return f, nil
}
func (b *fakeBackend) Sandbox() bool      { return true }
func (b *fakeBackend) AnyCharacter() bool { return b.anyCharacter }
func (b *fakeBackend) DeleteProfile(_ context.Context, profile string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.saved, profile)
	return nil
}
func (b *fakeBackend) DeleteAll(context.Context) ([]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	ids := make([]string, 0, len(b.saved))
	for id := range b.saved {
		ids = append(ids, id)
	}
	clear(b.saved)
	return ids, nil
}

type fakeBrowser struct {
	b       *fakeBackend
	profile string
	n       *screentest.Neko
	lease   *deadline.Deadline
	done    chan struct{}
	once    sync.Once
	saved   bool // published when done closes
}

func (f *fakeBrowser) Done() <-chan struct{} { return f.done }
func (f *fakeBrowser) Keeper() (string, string) {
	return screentest.KeeperName, screentest.KeeperPassword
}
func (f *fakeBrowser) Move(until time.Duration) error { return f.lease.Move(until) }
func (f *fakeBrowser) Saved() bool {
	select {
	case <-f.done:
		return f.saved
	default:
		return false
	}
}
func (f *fakeBrowser) end(save bool) {
	f.once.Do(func() {
		if save {
			for _, event := range f.n.Typed() {
				var payload struct{ Keysym uint32 }
				if event.Event == "control/keydown" && json.Unmarshal(event.Payload, &payload) == nil && payload.Keysym == 65293 {
					f.b.mu.Lock()
					f.b.saved[f.profile] = true
					f.b.mu.Unlock()
				}
			}
		}
		f.saved = save
		close(f.done)
	})
}
func (f *fakeBrowser) Stop(context.Context) error { f.end(true); return nil }
func (f *fakeBrowser) Dial(ctx context.Context, door backend.Door) (net.Conn, error) {
	select {
	case <-f.done:
		return nil, backend.ErrEnded
	default:
	}
	if door == backend.View {
		return f.n.Dial(ctx)
	}
	if door != backend.CDP {
		return nil, backend.ErrEnded
	}
	ln := &pipeListener{conns: make(chan net.Conn, 1), closed: make(chan struct{})}
	a, b := net.Pipe()
	ln.conns <- b
	mux := http.NewServeMux()
	mux.HandleFunc("/json/version", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"webSocketDebuggerUrl":"ws://127.0.0.1/browser"}`))
	})
	mux.HandleFunc("/browser", func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = c.CloseNow() }()
		c.SetReadLimit(1 << 20)
		for {
			_, msg, err := c.Read(r.Context())
			if err != nil {
				return
			}
			var cmd struct {
				ID     int
				Method string
			}
			if json.Unmarshal(msg, &cmd) != nil {
				return
			}
			f.b.mu.Lock()
			signedIn := f.b.saved[f.profile]
			f.b.mu.Unlock()
			var result any = map[string]any{}
			if cmd.Method == "Runtime.evaluate" {
				result = map[string]any{"result": map[string]any{"type": "boolean", "value": signedIn}}
			}
			answer, _ := json.Marshal(map[string]any{"id": cmd.ID, "result": result})
			if c.Write(r.Context(), websocket.MessageText, answer) != nil {
				return
			}
		}
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	go func() { _ = server.Serve(ln) }()
	go func() { <-f.done; _ = server.Close() }()
	return a, nil
}

type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func (p *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-p.conns:
		return c, nil
	case <-p.closed:
		return nil, net.ErrClosed
	}
}
func (p *pipeListener) Close() error   { p.once.Do(func() { close(p.closed) }); return nil }
func (p *pipeListener) Addr() net.Addr { return &net.UnixAddr{Name: "test-browser", Net: "unix"} }

// InputCounts reports only event counts from the isolated fake, for transport load tests.
func (f *Fake) InputCounts(profile string) (moves, keys int) {
	f.b.mu.Lock()
	runs := append([]*fakeBrowser(nil), f.b.runs...)
	f.b.mu.Unlock()
	for _, run := range runs {
		if run.profile != profile {
			continue
		}
		for _, e := range run.n.Typed() {
			switch e.Event {
			case "control/move":
				moves++
			case "control/keydown":
				keys++
			}
		}
	}
	return moves, keys
}
