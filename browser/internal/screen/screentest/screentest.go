// Package screentest is a fake of Neko's View door, for the tests of package screen and of what uses it. It keeps to
// Neko's rules for control: only the session that was given control types.
package screentest

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

// Keeper is the fake's keeper account.
const (
	KeeperName     = "keeper"
	KeeperPassword = "keeper-test-password"
)

// Trouble is what goes wrong with a request to the fake, until it is set again.
type Trouble int

const (
	// Fine does what is asked.
	Fine Trouble = iota
	// Refuse does nothing and answers with an error.
	Refuse
	// Lose does what is asked, and then ends the connection without an answer.
	Lose
)

// The requests that can be in trouble.
const (
	Create = "create" // POST /api/members
	Remove = "remove" // DELETE /api/members/{name}
	Reset  = "reset"  // POST /api/room/control/reset
	Give   = "give"   // POST /api/room/control/give/{name}
	Login  = "login"  // POST /api/login
)

// Gone is how long Neko counts a viewer as there after its WebSocket ended, and keeps control for it.
const Gone = 5 * time.Second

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
	held     map[uint32]bool
	trouble  map[string]Trouble
	hold     map[string]chan struct{}
	waiting  map[string]int
	signIns  map[string]int
	gone     time.Duration
}

// New starts a fake that ends with the test.
func New(t *testing.T) *Neko {
	n := &Neko{conns: make(chan net.Conn), closed: make(chan struct{}), accounts: map[string]string{KeeperName: KeeperPassword},
		tokens: map[string]string{}, sockets: map[string]*websocket.Conn{}, picture: []byte("picture 0"), held: map[uint32]bool{},
		trouble: map[string]Trouble{}, hold: map[string]chan struct{}{}, waiting: map[string]int{}, signIns: map[string]int{}, gone: Gone}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/login", n.troubled(Login, n.login))
	mux.HandleFunc("POST /api/members", n.troubled(Create, n.keeper(n.create)))
	mux.HandleFunc("DELETE /api/members/{name}", n.troubled(Remove, n.keeper(n.remove)))
	mux.HandleFunc("POST /api/room/control/give/{name}", n.troubled(Give, n.keeper(n.give)))
	mux.HandleFunc("POST /api/room/control/reset", n.troubled(Reset, n.keeper(func(http.ResponseWriter, *http.Request) {
		n.host, n.held = "", map[uint32]bool{}
	})))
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

// Trouble sets what goes wrong with one of the requests, from now on.
func (n *Neko) Trouble(request string, t Trouble) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.trouble[request] = t
}

// Hold makes one of the requests wait until release, which a test calls once.
func (n *Neko) Hold(request string) (release func()) {
	n.mu.Lock()
	defer n.mu.Unlock()
	c := make(chan struct{})
	n.hold[request] = c
	return func() {
		n.mu.Lock()
		defer n.mu.Unlock()
		delete(n.hold, request)
		close(c)
	}
}

// SetGone sets how long a viewer is counted as there after its WebSocket ended (Gone).
func (n *Neko) SetGone(d time.Duration) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.gone = d
}

// SignInAgain signs an account in once more, as Neko does for a sign-in that it finishes after a later one: the
// sign-in before it ends.
func (n *Neko) SignInAgain(name string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.signIn(name)
}

// Waiting reports whether a request waits in Hold.
func (n *Neko) Waiting(request string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.waiting[request] > 0
}

func (n *Neko) troubled(request string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		t, hold := n.trouble[request], n.hold[request]
		if hold != nil {
			n.waiting[request]++
		}
		n.mu.Unlock()
		if hold != nil {
			select {
			case <-hold:
			case <-r.Context().Done():
			}
			n.mu.Lock()
			n.waiting[request]--
			n.mu.Unlock()
			if r.Context().Err() != nil {
				return
			}
		}
		switch t {
		case Refuse:
			http.Error(w, "trouble", http.StatusInternalServerError)
		case Lose:
			h(httptest.NewRecorder(), r)
			if c, _, err := http.NewResponseController(w).Hijack(); err == nil {
				_ = c.Close()
			}
		default:
			h(w, r)
		}
	}
}

// Held are the keys that are down, until a key goes up or control is reset.
func (n *Neko) Held() []uint32 {
	n.mu.Lock()
	defer n.mu.Unlock()
	var keys []uint32
	for k := range n.held {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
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

// Connected reports whether Neko has a WebSocket of the account: it takes one in only after its handshake, which the
// client sees as done already.
func (n *Neko) Connected(name string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.sockets[name] != nil
}

// LeaveOut tells a viewer that a key of it wasn't pressed, as Neko with browser/image/neko-keys.patch does.
func (n *Neko) LeaveOut(name string, keysym uint32) error {
	n.mu.Lock()
	ws := n.sockets[name]
	n.mu.Unlock()
	if ws == nil {
		return net.ErrClosed
	}
	return wsjson.Write(context.Background(), ws, map[string]any{"event": "kelso/left_out", "payload": map[string]uint32{"keysym": keysym}})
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
	if n.sockets[in.Username] != nil {
		http.Error(w, "session is already connected", http.StatusConflict)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]string{"id": in.Username, "token": n.signIn(in.Username)})
}

// SignIns is how many times an account signed in.
func (n *Neko) SignIns(name string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.signIns[name]
}

// signIn makes a new session of an account, in place of the one it had. The caller holds n.mu.
func (n *Neko) signIn(name string) string {
	n.signIns[name]++
	for t, who := range n.tokens {
		if who == name {
			delete(n.tokens, t)
		}
	}
	token := rand.Text()
	n.tokens[token] = name
	return token
}

// who is the account of a request, "" for none. The caller holds n.mu.
func (n *Neko) who(r *http.Request) string {
	return n.tokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
}

func (n *Neko) keeper(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		defer n.mu.Unlock()
		switch n.who(r) {
		case "":
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		case KeeperName:
		default:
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
	if n.host == name { // Neko resets control when the session in control disconnects, and lets go of its keys
		n.host, n.held = "", map[uint32]bool{}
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
	if old := n.sockets[who]; old != nil { // Neko ends the one before
		_ = old.CloseNow()
	}
	n.sockets[who] = c
	n.mu.Unlock()
	defer n.disconnected(who, c)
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
			var k struct{ Keysym uint32 }
			_ = json.Unmarshal(e.Payload, &k)
			switch e.Event {
			case "control/keydown":
				n.held[k.Keysym] = true
			case "control/keyup":
				delete(n.held, k.Keysym)
			}
		} else {
			n.dropped = append(n.dropped, ev)
		}
		n.mu.Unlock()
	}
}

// disconnected is the end of a viewer's WebSocket. Neko counts the viewer as there for a while, and keeps control for
// it; if no other WebSocket of the viewer came meanwhile, it then takes control away and lets go of the keys.
func (n *Neko) disconnected(who string, c *websocket.Conn) {
	n.mu.Lock()
	gone := n.gone
	n.mu.Unlock()
	time.AfterFunc(gone, func() {
		n.mu.Lock()
		defer n.mu.Unlock()
		if n.sockets[who] != c {
			return
		}
		delete(n.sockets, who)
		if n.host == who {
			n.host, n.held = "", map[uint32]bool{}
		}
	})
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
