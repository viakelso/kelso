// Package screen is what kelso-browserd does at a browser's View door, Neko's HTTP server (38 The live view): it makes
// an account for each viewer, takes that viewer's pictures from the screencast, passes its input, and gives Neko's
// control to the viewer that has it at the gateway. Neko's lock for control is the second wall: input of a viewer that
// Neko hasn't given control to does nothing.
package screen

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
)

const (
	// MaxPicture is the largest picture that is passed on (38 Streams). A larger one is dropped.
	MaxPicture = 1 << 20
	// MaxSide is the widest and the highest picture that is passed on, and MaxPixels the most pixels of one.
	MaxSide   = 4096
	MaxPixels = 4096 * 2160
	// asking is how long one request to Neko may take.
	asking = 5 * time.Second
	// maxWheel is the most wheel steps of one Input. Neko turns each into a click of its own.
	maxWheel = 10
)

// Fits reports whether a picture of this size is passed on. Its content isn't checked: the viewer's page treats it as
// untrusted.
func Fits(width, height int) bool {
	return width > 0 && height > 0 && width <= MaxSide && height <= MaxSide && width*height <= MaxPixels
}

// ErrNeko is an answer of Neko that isn't what was asked for.
var ErrNeko = errors.New("screen: Neko refused")

var errMissing = errors.New("not found")

// Door connects to the browser's View door.
type Door func(context.Context) (net.Conn, error)

// Keeper is Neko's account that makes viewers and gives them control. One for each browser.
type Keeper struct {
	c     *http.Client
	token string
}

// Login signs the keeper in at the browser's View door.
func Login(ctx context.Context, door Door, name, password string) (*Keeper, error) {
	c := client(door)
	token, err := login(ctx, c, name, password)
	if err != nil {
		return nil, err
	}
	return &Keeper{c: c, token: token}, nil
}

func client(door Door) *http.Client {
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return door(ctx)
	}}}
}

// Account names a viewer's Neko account before it is made, so that one whose making is uncertain can be removed. It
// may watch and be given control, and nothing else.
func (k *Keeper) Account() *Viewer {
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	return &Viewer{name: "viewer-" + hex.EncodeToString(id), password: rand.Text(), c: k.c}
}

// Make makes a viewer's account and signs it in. After an error the account may be there or not: Remove it.
func (k *Keeper) Make(ctx context.Context, v *Viewer) error {
	profile := map[string]any{"name": v.name, "can_login": true, "can_connect": true, "can_watch": true, "can_host": true,
		"is_admin": false, "can_share_media": false, "can_access_clipboard": false, "sends_inactive_cursor": false,
		"can_see_inactive_cursors": false}
	body, _ := json.Marshal(map[string]any{"username": v.name, "password": v.password, "profile": profile}) //nolint:errchkjson // plain values
	if err := call(ctx, k.c, k.token, http.MethodPost, "/api/members", body, nil); err != nil {
		return err
	}
	token, err := login(ctx, k.c, v.name, v.password)
	if err != nil {
		return err
	}
	v.token = token
	return nil
}

// Give gives Neko's control to a viewer: only its input does something from now on.
func (k *Keeper) Give(ctx context.Context, v *Viewer) error {
	return call(ctx, k.c, k.token, http.MethodPost, "/api/room/control/give/"+v.name, nil, nil)
}

// Reset takes Neko's control from whoever has it, and lets go of the keys that are held down.
func (k *Keeper) Reset(ctx context.Context) error {
	return call(ctx, k.c, k.token, http.MethodPost, "/api/room/control/reset", nil, nil)
}

// Remove deletes a viewer's account, and ends its sign-in and its WebSocket with it. An account that isn't there is
// removed.
func (k *Keeper) Remove(ctx context.Context, v *Viewer) error {
	err := call(ctx, k.c, k.token, http.MethodDelete, "/api/members/"+v.name, nil, nil)
	if errors.Is(err, errMissing) {
		return nil
	}
	return err
}

// Viewer is one viewer's account at Neko.
type Viewer struct {
	name, password, token string
	c                     *http.Client

	mu sync.Mutex // one message at a time on ws
	ws *websocket.Conn
}

// Name is the viewer's account at Neko.
func (v *Viewer) Name() string { return v.name }

// Picture returns the latest picture of the screencast.
func (v *Viewer) Picture(ctx context.Context) ([]byte, error) {
	var buf bytes.Buffer
	if err := call(ctx, v.c, v.token, http.MethodGet, "/api/room/screen/cast.jpg", nil, &buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Input passes one event to Neko as this viewer. One that can't be an event is dropped. ctx bounds only the
// connection, which stays open for the next one until Close.
func (v *Viewer) Input(ctx context.Context, in *v1.Input) error {
	event, payload := neko(in)
	if event == "" {
		return nil
	}
	msg, _ := json.Marshal(map[string]any{"event": event, "payload": payload}) //nolint:errchkjson // plain values
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.ws == nil {
		ws, err := v.connect(ctx)
		if err != nil {
			return err
		}
		v.ws = ws
	}
	asked, cancel := context.WithTimeout(ctx, asking)
	defer cancel()
	if err := v.ws.Write(asked, websocket.MessageText, msg); err != nil {
		_ = v.ws.CloseNow()
		v.ws = nil
		return err
	}
	return nil
}

func (v *Viewer) connect(ctx context.Context) (*websocket.Conn, error) {
	asked, cancel := context.WithTimeout(ctx, asking)
	defer cancel()
	ws, _, err := websocket.Dial(asked, "ws://127.0.0.1/api/ws", &websocket.DialOptions{HTTPClient: v.c, //nolint:bodyclose // the library closes it
		HTTPHeader: http.Header{"Authorization": {"Bearer " + v.token}}})
	if err != nil {
		return nil, err
	}
	ws.SetReadLimit(1 << 20)
	go func() { //nolint:gosec // the connection outlives the input that opened it, until Close. It reads Neko's own messages and pings, which only reading answers
		for {
			if _, _, err := ws.Read(context.Background()); err != nil {
				return
			}
		}
	}()
	return ws, nil
}

// Close ends the viewer's WebSocket. Its account stays until the keeper removes it.
func (v *Viewer) Close() {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.ws != nil {
		_ = v.ws.CloseNow()
		v.ws = nil
	}
}

// neko is an Input as Neko's event; "" for one that can't be.
func neko(in *v1.Input) (string, any) {
	switch e := in.GetEvent().(type) {
	case *v1.Input_Key_:
		if e.Key.GetDown() {
			return "control/keydown", map[string]uint32{"keysym": e.Key.GetKeysym()}
		}
		return "control/keyup", map[string]uint32{"keysym": e.Key.GetKeysym()}
	case *v1.Input_Pointer_:
		p := e.Pointer
		at := map[string]uint32{"x": p.GetX(), "y": p.GetY()}
		switch b := p.GetButton(); {
		case b == 0:
			return "control/move", at
		case b > 3: // Neko takes 4 to 7 for the wheel
			return "", nil
		case p.GetDown():
			at["code"] = b
			return "control/buttondown", at
		default:
			at["code"] = b
			return "control/buttonup", at
		}
	case *v1.Input_Wheel_:
		dx, dy := clamp(e.Wheel.GetDx()), clamp(e.Wheel.GetDy())
		if dx == 0 && dy == 0 { // Neko would take the pointer's place for the steps
			return "", nil
		}
		return "control/scroll", map[string]int32{"delta_x": dx, "delta_y": dy}
	}
	return "", nil
}

func clamp(n int32) int32 { return max(-maxWheel, min(maxWheel, n)) }

func login(ctx context.Context, c *http.Client, name, password string) (string, error) {
	body, _ := json.Marshal(map[string]string{"username": name, "password": password}) //nolint:errchkjson // strings
	var buf bytes.Buffer
	if err := call(ctx, c, "", http.MethodPost, "/api/login", body, &buf); err != nil {
		return "", err
	}
	var s struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(buf.Bytes(), &s); err != nil || s.Token == "" {
		return "", fmt.Errorf("%w: a sign-in without a token", ErrNeko)
	}
	return s.Token, nil
}

// call asks Neko once. The answer goes to out, if it is wanted; none may be larger than MaxPicture.
func call(ctx context.Context, c *http.Client, token, method, path string, body []byte, out *bytes.Buffer) error {
	asked, cancel := context.WithTimeout(ctx, asking)
	defer cancel()
	req, err := http.NewRequestWithContext(asked, method, "http://127.0.0.1"+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return fmt.Errorf("%w: %s %s: %w", ErrNeko, method, path, errMissing)
	}
	if resp.StatusCode/100 != 2 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return fmt.Errorf("%w: %s %s: %s", ErrNeko, method, path, resp.Status) // the path names no secret
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return nil
	}
	n, err := io.Copy(out, io.LimitReader(resp.Body, MaxPicture+1))
	if err != nil {
		return err
	}
	if n > MaxPicture {
		return fmt.Errorf("%w: %s: the answer is too large", ErrNeko, path)
	}
	return nil
}
