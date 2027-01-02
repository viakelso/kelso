package browsers

import (
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	browsertest "viakelso.com/kelso/browser/testkit"
	"viakelso.com/kelso/gateway/internal/store"
)

func eventuallyPerson(w *world, what string, yes func() bool) {
	w.Helper()
	for end := time.Now().Add(time.Minute); !yes(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			w.Fatal("never:", what)
		}
	}
}

func personWeb(w *world) string {
	w.Helper()
	mux := http.NewServeMux()
	mux.Handle(ViewerPagePath, w.s().ViewerPageHandler())
	mux.Handle(ViewerSocketPath, w.s().ViewerHandler())
	mux.Handle("GET "+AgentPath, w.s().AgentHandler())
	server := httptest.NewServer(w.s().ProtectViewer(mux))
	w.Cleanup(server.Close)
	return server.URL
}

func openPersonViewer(w *world, base string, grant ViewerGrant) *websocket.Conn {
	w.Helper()
	_, secret, _ := strings.Cut(grant.Address, "#")
	path := strings.Replace(ViewerSocketPath, "{viewer}", grant.Viewer, 1)
	c, _, err := websocket.Dial(w.ctx, base+path, &websocket.DialOptions{HTTPHeader: http.Header{"Origin": {"null"}}}) //nolint:bodyclose // websocket closes the response
	if err != nil {
		w.Fatal(err)
	}
	c.SetReadLimit((1 << 20) + 16)
	w.Cleanup(func() { _ = c.CloseNow() })
	if err := wsjson.Write(w.ctx, c, map[string]string{"secret": secret}); err != nil {
		w.Fatal(err)
	}
	var status struct{ Control bool }
	if err := wsjson.Read(w.ctx, c, &status); err != nil || !status.Control {
		w.Fatalf("viewer admission: %+v, %v", status, err)
	}
	typ, picture, err := c.Read(w.ctx)
	if err != nil || typ != websocket.MessageBinary || len(picture) < 17 || binary.BigEndian.Uint32(picture[:4]) != 1280 {
		w.Fatalf("picture: %d bytes, %v", len(picture), err)
	}
	counter := binary.BigEndian.Uint64(picture[8:16])
	if err := wsjson.Write(w.ctx, c, map[string]string{"ack": strconv.FormatUint(counter, 10)}); err != nil {
		w.Fatal(err)
	}
	return c
}

// A real worker carries the exclusive person's pictures and input, survives a lost viewer, saves before confirming,
// and then gives an agent the saved profile. Only Chromium and Neko are replaced by the existing fake endpoints.
func TestPersonSignInThroughWorkerSavesBeforeAgentUsesProfile(t *testing.T) {
	w, _, con := personWorld(t)
	beginPerson(w, con)
	url, client := w.serve()
	fake := browsertest.FakeBrowser(t, w.clock, url, client)
	eventuallyPerson(w, "the worker's human browser", func() bool { return w.row(deref(w.wanted(con).SessionID)).State == statePerson })
	base := personWeb(w)
	grant, _ := viewerSecret(w, con)
	view := openPersonViewer(w, base, grant)
	_ = view.CloseNow()
	grant, _ = viewerSecret(w, con)
	view = openPersonViewer(w, base, grant)
	if err := wsjson.Write(w.ctx, view, map[string]any{"input": map[string]any{"key": map[string]any{"keysym": 65293, "down": true}}}); err != nil {
		t.Fatal(err)
	}
	eventuallyPerson(w, "the fake sign-in form submission", func() bool { return fake.Submitted(con) })
	ended, err := w.s().EndSignIn(w.ctx, w.owner, con)
	if err != nil || ended.Saved {
		t.Fatalf("early save: %+v, %v", ended, err)
	}
	eventuallyPerson(w, "the confirmed profile write", func() bool {
		status, err := w.s().SignInSession(w.ctx, w.owner, con)
		return err == nil && status.State == stateEnded && status.Saved
	})
	for _, e := range w.audit.Entries() {
		if e.Event == "browser.person_signed_in" && len(e.Fields) != 3 {
			t.Fatalf("sign-in audit contains content: %+v", e.Fields)
		}
	}
	agent := w.agent(w.owner.ID)
	session := w.approved(agent, con)
	eventuallyPerson(w, "the agent's browser", func() bool { return w.row(session).State == stateReady })
	token, err := w.s().Token(w.ctx, agent, session)
	if err != nil {
		t.Fatal(err)
	}
	path := strings.Replace(AgentPath, "{session}", session, 1)
	c, _, err := websocket.Dial(w.ctx, base+path, &websocket.DialOptions{HTTPHeader: bearer(token)}) //nolint:bodyclose // websocket closes the response
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.CloseNow() }()
	if err := wsjson.Write(w.ctx, c, map[string]any{"id": 1, "method": "Runtime.evaluate", "params": map[string]any{"expression": "document.cookie.includes('in=yes')"}}); err != nil {
		t.Fatal(err)
	}
	var answer struct {
		Result struct{ Result struct{ Value bool } }
	}
	if err := wsjson.Read(w.ctx, c, &answer); err != nil || !answer.Result.Result.Value {
		t.Fatalf("agent lost saved sign-in: %+v, %v", answer, err)
	}
	if err := w.s().Close(w.ctx, agent, session); err != nil {
		t.Fatal(err)
	}
}

// A watch-only grant cannot inject keys even if the viewer bypasses its own controls.
func TestPersonViewerCannotSteerWithoutGatewayControl(t *testing.T) {
	w, _, con := personWorld(t)
	beginPerson(w, con)
	url, client := w.serve()
	browsertest.FakeBrowser(t, w.clock, url, client)
	eventuallyPerson(w, "the human browser", func() bool { return w.row(deref(w.wanted(con).SessionID)).State == statePerson })
	grant, _ := viewerSecret(w, con)
	view := openPersonViewer(w, personWeb(w), grant)
	w.exec(`UPDATE browser_viewers SET control = false WHERE id = '%s'`, grant.Viewer)
	if err := wsjson.Write(w.ctx, view, map[string]any{"input": map[string]any{"key": map[string]any{"keysym": 65293, "down": true}}}); err != nil {
		t.Fatal(err)
	}
	for {
		if _, _, err := view.Read(w.ctx); err != nil {
			break
		}
	}
	eventuallyPerson(w, "the refused viewer's stored ending", func() bool {
		ended := false
		w.tx(func(q *store.Queries) error {
			rows, err := q.BrowserViewerGet(w.ctx, string(w.wsp), grant.Viewer)
			ended = len(rows) == 1 && rows[0].EndedAt != nil
			return err
		})
		return ended
	})
}

// The page sends letters beyond the US keyboard only to a worker that says it takes them. Without the word of an older one,
// it would send them and they would be lost.
func TestViewerHearsWhetherTheWorkerTakesAnyCharacter(t *testing.T) {
	for _, says := range []bool{true, false} {
		t.Run(strconv.FormatBool(says), func(t *testing.T) {
			w, _, con := personWorld(t)
			beginPerson(w, con)
			url, client := w.serve()
			fake := browsertest.FakeBrowser(t, w.clock, url, client, browsertest.AnyCharacter(says))
			eventuallyPerson(w, "the worker's human browser", func() bool { return w.row(deref(w.wanted(con).SessionID)).State == statePerson })
			grant, secret := viewerSecret(w, con)
			c, _, err := websocket.Dial(w.ctx, personWeb(w)+strings.Replace(ViewerSocketPath, "{viewer}", grant.Viewer, 1), nil) //nolint:bodyclose // websocket closes the response
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.CloseNow() }()
			if err := wsjson.Write(w.ctx, c, map[string]string{"secret": secret}); err != nil {
				t.Fatal(err)
			}
			var status map[string]any
			if err := wsjson.Read(w.ctx, c, &status); err != nil || status["any_character"] != says {
				t.Errorf("the worker says %v, the page hears %v, %v", says, status["any_character"], err)
			}
			if !says {
				return
			}
			// A key that the screen didn't press reaches the page by its character.
			for _, k := range []struct {
				keysym uint32
				want   string
			}{{0xfc, "ü"}, {0x0101f600, "😀"}} {
				eventuallyPerson(w, "the viewer's control at Neko", func() bool { return fake.LeaveOut(con, k.keysym) })
				for {
					typ, msg, err := c.Read(w.ctx)
					if err != nil {
						t.Fatal(err)
					}
					if typ != websocket.MessageText {
						continue
					}
					var said map[string]string
					if json.Unmarshal(msg, &said) != nil || said["left_out"] != k.want {
						t.Errorf("the page hears %q, not %q", msg, k.want)
					}
					break
				}
			}
		})
	}
}
