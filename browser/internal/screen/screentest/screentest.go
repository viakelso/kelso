// Package screentest is a fake of Neko's View door, for the tests of package screen and of what uses it. It keeps to
// Neko's rules for control: only the session that was given control types.
package screentest

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// Keeper is the fake's keeper account.
const (
	KeeperName     = "keeper"
	KeeperPassword = "keeper-test-password"
)

// Event is one input event that reached the fake.
type Event struct {
	Viewer  string
	Event   string
	Payload json.RawMessage
}

// Neko is the fake.
type Neko struct {
	conns  chan net.Conn
	closed chan struct{}

	mu       sync.Mutex
	accounts map[string]string // name → password
	tokens   map[string]string // token → name
	sockets  map[string]*websocket.Conn
	host     string
	picture  []byte
	typed    []Event // by the session in control
	dropped  []Event // by any other
	asked    int     // pictures
}

// New starts a fake that ends with the test.
func New(t *testing.T) *Neko {
	n := &Neko{conns: make(chan net.Conn), closed: make(chan struct{}), accounts: map[string]string{KeeperName: KeeperPassword},
		tokens: map[string]string{}, sockets: map[string]*websocket.Conn{}, picture: []byte("picture 0")}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/login", n.login)
	mux.HandleFunc("POST /api/members", n.keeper(n.create))
	mux.HandleFunc("DELETE /api/members/{name}", n.keeper(n.remove))
	mux.HandleFunc("POST /api/room/control/give/{name}", n.keeper(n.give))
	mux.HandleFunc("POST /api/room/control/reset", n.keeper(func(http.ResponseWriter, *http.Request) { n.host = "" }))
	mux.HandleFunc("GET /api/room/screen/cast.jpg", n.cast)
	mux.HandleFunc("GET /api/ws", n.ws)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(n) }()
	t.Cleanup(func() {
		_ = srv.Close()
		n.mu.Lock()
		defer n.mu.Unlock()
		for _, ws := range n.sockets {
			_ = ws.CloseNow()
		}
	})
	return n
}

// Dial connects to the fake.
func (n *Neko) Dial(ctx context.Context) (net.Conn, error) {
	a, b := net.Pipe()
	select {
	case n.conns <- b:
		return a, nil
	case <-n.closed:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// SetPicture sets what the screencast shows.
func (n *Neko) SetPicture(p []byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.picture = p
}

// Asked is how many pictures were taken.
func (n *Neko) Asked() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.asked
}

// Viewers are the accounts there are, besides the keeper's.
func (n *Neko) Viewers() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	var names []string
	for name := range n.accounts {
		if name != KeeperName {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// Host is the viewer that has control, "" for none.
func (n *Neko) Host() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.host
}

// Typed is the input of the viewer in control, Dropped that of the others, both in their order.
func (n *Neko) Typed() []Event {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.typed)
}

// Dropped is input that Neko ignored, because its viewer didn't have control.
func (n *Neko) Dropped() []Event {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.dropped)
}

func (n *Neko) login(w http.ResponseWriter, r *http.Request) {
	var in struct{ Username, Password string }
	_ = json.NewDecoder(r.Body).Decode(&in)
	n.mu.Lock()
	defer n.mu.Unlock()
	if pw, ok := n.accounts[in.Username]; !ok || pw != in.Password {
		http.Error(w, "wrong password", http.StatusUnauthorized)
		return
	}
	token := rand.Text()
	n.tokens[token] = in.Username
	_ = json.NewEncoder(w).Encode(map[string]string{"id": in.Username, "token": token})
}

// who is the account of a request, "" for none. The caller holds n.mu.
func (n *Neko) who(r *http.Request) string {
	return n.tokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
}

func (n *Neko) keeper(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		defer n.mu.Unlock()
		if n.who(r) != KeeperName {
			http.Error(w, "admins only", http.StatusForbidden)
			return
		}
		h(w, r)
	}
}

func (n *Neko) create(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username, Password string
		Profile            map[string]any
	}
	if json.NewDecoder(r.Body).Decode(&in) != nil || in.Username == "" || n.accounts[in.Username] != "" {
		http.Error(w, "no", http.StatusBadRequest)
		return
	}
	if in.Profile["is_admin"] != false || in.Profile["can_host"] != true {
		http.Error(w, "a viewer that may do more or less than this fake expects", http.StatusBadRequest)
		return
	}
	n.accounts[in.Username] = in.Password
	w.WriteHeader(http.StatusNoContent)
}

func (n *Neko) remove(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, ok := n.accounts[name]; !ok || name == KeeperName {
		http.Error(w, "no such member", http.StatusNotFound)
		return
	}
	delete(n.accounts, name)
	for t, who := range n.tokens {
		if who == name {
			delete(n.tokens, t)
		}
	}
	if ws := n.sockets[name]; ws != nil {
		_ = ws.CloseNow()
		delete(n.sockets, name)
	}
	if n.host == name {
		n.host = ""
	}
	w.WriteHeader(http.StatusNoContent)
}

func (n *Neko) give(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, ok := n.accounts[name]; !ok {
		http.Error(w, "target session was not found", http.StatusNotFound)
		return
	}
	n.host = name
	w.WriteHeader(http.StatusNoContent)
}

func (n *Neko) cast(w http.ResponseWriter, r *http.Request) {
	n.mu.Lock()
	who, p := n.who(r), n.picture
	if who != "" {
		n.asked++
	}
	n.mu.Unlock()
	if who == "" {
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "image/jpeg")
	_, _ = w.Write(p)
}

func (n *Neko) ws(w http.ResponseWriter, r *http.Request) {
	n.mu.Lock()
	who := n.who(r)
	n.mu.Unlock()
	if who == "" {
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	n.mu.Lock()
	n.sockets[who] = c
	n.mu.Unlock()
	_ = c.Write(r.Context(), websocket.MessageText, []byte(`{"event":"system/init","payload":{}}`))
	for {
		_, msg, err := c.Read(r.Context())
		if err != nil {
			return
		}
		var e struct {
			Event   string          `json:"event"`
			Payload json.RawMessage `json:"payload"`
		}
		_ = json.Unmarshal(msg, &e)
		n.mu.Lock()
		ev := Event{Viewer: who, Event: e.Event, Payload: e.Payload}
		if who == n.host {
			n.typed = append(n.typed, ev)
		} else {
			n.dropped = append(n.dropped, ev)
		}
		n.mu.Unlock()
	}
}

// Accept implements net.Listener.
func (n *Neko) Accept() (net.Conn, error) {
	select {
	case c := <-n.conns:
		return c, nil
	case <-n.closed:
		return nil, net.ErrClosed
	}
}

// Close implements net.Listener.
func (n *Neko) Close() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	select {
	case <-n.closed:
	default:
		close(n.closed)
	}
	return nil
}

// Addr implements net.Listener.
func (n *Neko) Addr() net.Addr { return &net.UnixAddr{Name: "view", Net: "unix"} }
