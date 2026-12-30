package backendtest

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

// Page is a page of a browser, driven over CDP.
type Page struct {
	*testing.T
	c  *websocket.Conn
	id int
}

// Open waits for the browser behind dial and takes its first page.
func Open(t *testing.T, dial func(context.Context) (net.Conn, error)) *Page {
	t.Helper()
	hc := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dial(ctx)
	}}}
	for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		url := first(t.Context(), hc)
		if url == "" {
			continue
		}
		c, _, err := websocket.Dial(t.Context(), url, &websocket.DialOptions{HTTPClient: hc}) //nolint:bodyclose // the library closes it
		if err != nil {
			t.Fatal(err)
		}
		c.SetReadLimit(-1)
		t.Cleanup(func() { _ = c.CloseNow() })
		return &Page{T: t, c: c}
	}
	t.Fatal("the browser shows no page")
	return nil
}

func first(ctx context.Context, hc *http.Client) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:9222/json/list", nil)
	if err != nil {
		return ""
	}
	resp, err := hc.Do(req)
	if err != nil {
		return ""
	}
	defer func() { _ = resp.Body.Close() }()
	var tabs []struct {
		Type string
		URL  string `json:"webSocketDebuggerUrl"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&tabs)
	for _, tab := range tabs {
		if tab.Type == "page" {
			return tab.URL
		}
	}
	return ""
}

// Call sends a command and returns its result.
func (p *Page) Call(method string, params map[string]any) json.RawMessage {
	p.Helper()
	raw, err := p.call(method, params)
	if err != nil {
		p.Fatalf("%s: %v", method, err)
	}
	return raw
}

func (p *Page) call(method string, params map[string]any) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(p.Context(), 30*time.Second)
	defer cancel()
	p.id++
	if err := wsjson.Write(ctx, p.c, map[string]any{"id": p.id, "method": method, "params": params}); err != nil {
		return nil, err
	}
	for {
		var m struct {
			ID     int
			Result json.RawMessage
			Error  any
		}
		if err := wsjson.Read(ctx, p.c, &m); err != nil {
			return nil, err
		}
		if m.ID == p.id {
			if m.Error != nil {
				return nil, fmt.Errorf("%v", m.Error)
			}
			return m.Result, nil
		}
	}
}

// Go opens an address and reports whether something answered there.
func (p *Page) Go(url string) bool {
	p.Helper()
	var out struct{ ErrorText string }
	if err := json.Unmarshal(p.Call("Page.navigate", map[string]any{"url": url}), &out); err != nil {
		p.Fatal(err)
	}
	return out.ErrorText == ""
}

// JS runs a script and decodes what it returns.
func (p *Page) JS(into any, script string, args ...any) {
	p.Helper()
	var out struct {
		Result           struct{ Value json.RawMessage }
		ExceptionDetails json.RawMessage
	}
	raw := p.Call("Runtime.evaluate", map[string]any{"expression": fmt.Sprintf(script, args...), "awaitPromise": true, "returnByValue": true})
	if err := json.Unmarshal(raw, &out); err != nil || out.ExceptionDetails != nil {
		p.Fatalf("%s: %v %s", fmt.Sprintf(script, args...), err, out.ExceptionDetails)
	}
	if into != nil {
		if err := json.Unmarshal(out.Result.Value, into); err != nil {
			p.Fatalf("%s: %v in %s", script, err, raw)
		}
	}
}
