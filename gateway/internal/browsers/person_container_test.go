//go:build kelso_container

package browsers

import (
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"viakelso.com/kelso/conformance/testkit/canary"

	browsertest "viakelso.com/kelso/browser/testkit"
	"viakelso.com/kelso/gateway/internal/core"
)

// The opt-in counterpart of TestPersonSignInThroughWorkerSavesBeforeAgentUsesProfile uses the shipped Chromium and Neko
// against a page served only inside the isolated container test network: make browser-sign-in.
func TestPersonSignInWithChromiumAndNeko(t *testing.T) {
	w, _, con := personWorld(t)
	hosts := []string{"site.test:8000"}
	if err := w.s().UpdateProfile(core.WithStepUp(w.ctx), w.owner, con, ProfileSettings{Hosts: &hosts}); err != nil {
		t.Fatal(err)
	}
	var signed atomic.Bool
	cookieValue := canary.New("local-browser-sign-in")
	site := http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		out.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.Method == http.MethodPost && r.URL.Path == "/sign-in" {
			http.SetCookie(out, &http.Cookie{Name: "test_sign_in", Value: cookieValue, Path: "/", MaxAge: 3600, HttpOnly: true, SameSite: http.SameSiteLaxMode}) //nolint:gosec // this isolated test page uses HTTP inside its private container network
			http.Redirect(out, r, "/", http.StatusSeeOther)
			return
		}
		cookie, err := r.Cookie("test_sign_in")
		if err == nil && cookie.Value == cookieValue {
			signed.Store(true)
			_, _ = io.WriteString(out, "<!doctype html><title>Local test</title><p>You are signed in</p>")
			return
		}
		_, _ = io.WriteString(out, `<!doctype html><title>Local test</title><form method="post" action="/sign-in"><button autofocus style="position:fixed;inset:0;width:100%;height:100%">Sign in to this local test</button></form>`)
	})
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	beginPerson(w, con)
	url, client := w.serve()
	real := browsertest.RealBrowser(t, w.clock, url, client, root, site)
	eventuallyPerson(w, "the real human browser", func() bool { return w.row(deref(w.wanted(con).SessionID)).State == statePerson })
	real.Go(con)
	grant, _ := viewerSecret(w, con)
	base := personWeb(w)
	view := openPersonViewer(w, base, grant)
	for _, pointer := range []map[string]any{{"x": 640, "y": 350}, {"x": 640, "y": 350, "button": 1, "down": true}, {"x": 640, "y": 350, "button": 1}} {
		if err := wsjson.Write(w.ctx, view, map[string]any{"input": map[string]any{"pointer": pointer}}); err != nil {
			t.Fatal(err)
		}
	}
	eventuallyPerson(w, "the Chromium window's focus", func() bool { return real.Focused(con) })
	for _, down := range []bool{true, false} {
		if err := wsjson.Write(w.ctx, view, map[string]any{"input": map[string]any{"key": map[string]any{"keysym": 65293, "down": down}}}); err != nil {
			t.Fatal(err)
		}
	}
	eventuallyPerson(w, "the isolated site's sign-in", signed.Load)
	if _, err := w.s().EndSignIn(w.ctx, w.owner, con); err != nil {
		t.Fatal(err)
	}
	eventuallyPerson(w, "Chromium's confirmed profile write", func() bool {
		state, err := w.s().SignInSession(w.ctx, w.owner, con)
		return err == nil && state.State == stateEnded && state.Saved
	})
	agent := w.agent(w.owner.ID)
	session := w.approved(agent, con)
	eventuallyPerson(w, "the real agent browser", func() bool { return w.row(session).State == stateReady })
	token, err := w.s().Token(w.ctx, agent, session)
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := websocket.Dial(w.ctx, base+strings.Replace(AgentPath, "{session}", session, 1), &websocket.DialOptions{HTTPHeader: bearer(token)}) //nolint:bodyclose // websocket owns the response
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.CloseNow() }()
	var targets struct {
		TargetInfos []struct{ Type, TargetID string }
	}
	personCDP(w, c, 1, "", "Target.getTargets", nil, &targets)
	var target string
	for _, v := range targets.TargetInfos {
		if v.Type == "page" {
			target = v.TargetID
			break
		}
	}
	if target == "" {
		t.Fatal("no page in the agent browser")
	}
	var attached struct{ SessionID string }
	personCDP(w, c, 2, "", "Target.attachToTarget", map[string]any{"targetId": target, "flatten": true}, &attached)
	personCDP(w, c, 3, attached.SessionID, "Page.navigate", map[string]any{"url": "http://site.test:8000/"}, nil)
	id := 4
	eventuallyPerson(w, "the agent seeing the saved HttpOnly sign-in", func() bool {
		var result struct{ Result struct{ Value bool } }
		personCDP(w, c, id, attached.SessionID, "Runtime.evaluate", map[string]any{"expression": "document.body !== null && document.body.textContent.includes('You are signed in')"}, &result)
		id++
		return result.Result.Value
	})
	if err := w.s().Close(w.ctx, agent, session); err != nil {
		t.Fatal(err)
	}
}

func personCDP(w *world, c *websocket.Conn, id int, session, method string, params map[string]any, out any) {
	w.Helper()
	cmd := map[string]any{"id": id, "method": method}
	if session != "" {
		cmd["sessionId"] = session
	}
	if params != nil {
		cmd["params"] = params
	}
	if err := wsjson.Write(w.ctx, c, cmd); err != nil {
		w.Fatal(err)
	}
	for {
		var answer struct {
			ID     int
			Result json.RawMessage
			Error  json.RawMessage
		}
		if err := wsjson.Read(w.ctx, c, &answer); err != nil {
			w.Fatal(err)
		}
		if answer.ID != id {
			continue
		}
		if len(answer.Error) != 0 {
			w.Fatalf("%s was refused", method)
		}
		if out != nil {
			if err := json.Unmarshal(answer.Result, out); err != nil {
				w.Fatal(err)
			}
		}
		return
	}
}
