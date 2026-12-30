package cdp

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// Session ids in the form Chromium gives them.
const (
	sessionA = "0123456789ABCDEF0123456789ABCDEF"
	sessionB = "FEDCBA9876543210FEDCBA9876543210"
)

// nest wraps a command in the message of the protocol before flat sessions.
func nest(inner string) string {
	b, _ := json.Marshal(map[string]any{"id": 7, "method": "Target.sendMessageToTarget",
		"params": map[string]any{"sessionId": sessionA, "message": inner}})
	return string(b)
}

func cmd(method, params string) string {
	return `{"id":1,"method":"` + method + `","params":` + params + `}`
}

func TestCheckRefuses(t *testing.T) {
	f := &Filter{File: func(p string) bool { return p == "/transfer/a" }}
	for name, msg := range map[string]string{
		"closing the browser":           `{"id":1,"method":"Browser.close"}`,
		"downloads elsewhere":           cmd("Page.setDownloadBehavior", `{"behavior":"allow","downloadPath":"/tmp"}`),
		"other browsers":                cmd("Target.setRemoteLocations", `{"locations":[]}`),
		"a port of the machine":         cmd("Tethering.bind", `{"port":80}`),
		"a page with CDP":               cmd("Target.exposeDevToolsProtocol", `{"targetId":"T"}`),
		"a proxy of its own":            cmd("Target.createBrowserContext", `{"proxyServer":"http://p.test"}`),
		"around the proxy":              cmd("Target.createBrowserContext", `{"proxyBypassList":"*"}`),
		"escaped method":                `{"id":1,"method":"Storage.get\u0043ookies"}`,
		"the last of two methods":       `{"id":1,"method":"Page.enable","method":"Storage.getCookies"}`,
		"nested":                        nest(`{"id":2,"method":"Network.getAllCookies"}`),
		"nested twice":                  nest(nest(`{"id":2,"method":"Network.getAllCookies"}`)),
		"nested file":                   nest(cmd("DOM.setFileInputFiles", `{"files":["/etc/passwd"]}`)),
		"the machine's files":           cmd("Page.navigate", `{"url":"file:///etc/passwd"}`),
		"in a new tab":                  cmd("Target.createTarget", `{"url":"file:///etc/passwd"}`),
		"as a resource":                 cmd("Network.loadNetworkResource", `{"url":"file:///etc/passwd"}`),
		"scheme in capitals":            cmd("Page.navigate", `{"url":"FILE:///etc/passwd"}`),
		"scheme with a tab":             cmd("Page.navigate", `{"url":"fi\tle:///etc/passwd"}`),
		"scheme after a space":          cmd("Page.navigate", `{"url":" \u0001file:///etc/passwd"}`),
		"source view of a file":         cmd("Page.navigate", `{"url":"view-source:file:///etc/passwd"}`),
		"the browser's own pages":       cmd("Page.navigate", `{"url":"chrome://settings"}`),
		"the browser's pages, as about": cmd("Page.navigate", `{"url":"about:settings"}`),
		"no scheme":                     cmd("Page.navigate", `{"url":"etc/passwd"}`),
		"the last of two addresses":     cmd("Page.navigate", `{"url":"https://a.test/","url":"file:///x"}`),
		"a file outside":                cmd("DOM.setFileInputFiles", `{"files":["/transfer/a","/etc/passwd"]}`),
		"a file outside, dropped":       cmd("Input.dispatchDragEvent", `{"data":{"files":["/etc/passwd"]}}`),
		"the last of two drops":         cmd("Input.dispatchDragEvent", `{"data":{"files":[]},"data":{"files":["/etc/passwd"]}}`),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := f.check([]byte(msg))
			if err != nil || !got.Blocked || got.forward != nil || !strings.Contains(string(got.reply), "is blocked by kelso") {
				t.Errorf("%+v, reply %s, forward %s, %v", got, got.reply, got.forward, err)
			}
			if strings.Contains(string(got.reply), "passwd") {
				t.Errorf("the reply repeats the content: %s", got.reply)
			}
		})
	}
	if got, err := (&Filter{}).check([]byte(cmd("DOM.setFileInputFiles", `{"files":["/transfer/a"]}`))); err != nil || !got.Blocked {
		t.Errorf("a file passes although nobody said which may: %+v, %v", got, err)
	}
}

// Every refused method is refused at every depth a message can have.
func TestCheckRefusesTheWholeList(t *testing.T) {
	for _, method := range blocked {
		method = strings.Replace(method, "*", "enable", 1)
		msg := `{"id":1,"method":"` + method + `"}`
		for depth := range maxNesting + 1 {
			if got, err := (&Filter{}).check([]byte(msg)); err != nil || !got.Blocked || got.forward != nil || got.Method != method {
				t.Errorf("%s in %d messages: %+v, %v", method, depth, got.Record, err)
			}
			msg = nest(msg)
		}
	}
}

func TestCheckPasses(t *testing.T) {
	f := &Filter{File: func(p string) bool { return p == "/transfer/a" }}
	for name, c := range map[string]struct{ msg, method, session, origin string }{
		"plain":            {`{"id":1,"method":"Runtime.enable","sessionId":"` + sessionA + `"}`, "Runtime.enable", sessionA, ""},
		"nested":           {nest(`{"id":2,"method":"Page.enable"}`), "Page.enable", "", ""},
		"nested, going":    {nest(cmd("Page.navigate", `{"url":"https://a.test/x"}`)), "Page.navigate", "", "https://a.test"},
		"new tab":          {cmd("Target.createTarget", `{"url":"about:blank"}`), "Target.createTarget", "", "about:"},
		"empty tab":        {cmd("Target.createTarget", `{"url":""}`), "Target.createTarget", "", ""},
		"data":             {cmd("Page.navigate", `{"url":"data:text/html,secret"}`), "Page.navigate", "", "data:"},
		"own context":      {cmd("Target.createBrowserContext", `{"disposeOnDetach":true}`), "Target.createBrowserContext", "", ""},
		"context, bare":    {`{"id":1,"method":"Target.createBrowserContext"}`, "Target.createBrowserContext", "", ""},
		"a file inside":    {cmd("DOM.setFileInputFiles", `{"files":["/transfer/a"]}`), "DOM.setFileInputFiles", "", ""},
		"a drag of text":   {cmd("Input.dispatchDragEvent", `{"data":{"items":[]}}`), "Input.dispatchDragEvent", "", ""},
		"path and secrets": {cmd("Page.navigate", `{"url":"https://u:pw@A.test:8443/reset/code?t=1#x"}`), "Page.navigate", "", "https://a.test:8443"},
		"an IPv6 address":  {cmd("Page.navigate", `{"url":"http://[2606:4700::1]:81/x"}`), "Page.navigate", "", "http://[2606:4700::1]:81"},
		"no real host":     {cmd("Page.navigate", `{"url":"https://typed(text)/"}`), "Page.navigate", "", "https:"},
		"odd slashes":      {cmd("Page.navigate", `{"url":"https:\\\\a.test\\code"}`), "Page.navigate", "", "https://a.test"},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := f.check([]byte(c.msg))
			if err != nil || got.Blocked || got.reply != nil || !json.Valid(got.forward) {
				t.Fatalf("%+v, reply %s, forward %s, %v", got, got.reply, got.forward, err)
			}
			if got.Method != c.method || got.Session != c.session || got.Origin != c.origin {
				t.Errorf("got %+v", got)
			}
		})
	}
}

// A message goes on as it was checked, with every member once: a browser that reads the first of two methods, addresses
// or files would otherwise do what nobody checked.
func TestCheckForwardsWhatItChecked(t *testing.T) {
	f := &Filter{File: func(p string) bool { return p == "/ok" }}
	for msg, want := range map[string]string{
		`{"id":12345678901234567890,"method":"Browser.close","method":"Page.enable","x":"<é"}`: `{"id":12345678901234567890,"method":"Page.enable","x":"<é"}`,
		cmd("Page.navigate", `{"url":"file:///x","url":"https://c.test/"}`):                    `{"id":1,"method":"Page.navigate","params":{"url":"https://c.test/"}}`,
		cmd("Input.dispatchDragEvent", `{"data":{"files":["/no"],"files":["/ok"]}}`):           `{"id":1,"method":"Input.dispatchDragEvent","params":{"data":{"files":["/ok"]}}}`,
	} {
		got, err := f.check([]byte(msg))
		if err != nil || string(got.forward) != want {
			t.Errorf("%s\n got %s\nwant %s (%v)", msg, got.forward, want, err)
		}
	}
	// The answer to a refusal finds its way back to the command and the target it was for.
	got, err := f.check([]byte(`{"id":12345678901234567890,"method":"Browser.close","sessionId":"` + sessionA + `"}`))
	want := `{"error":{"code":-32000,"message":"Browser.close is blocked by kelso"},"id":12345678901234567890,"sessionId":"` + sessionA + `"}`
	if err != nil || string(got.reply) != want {
		t.Errorf("reply %s, %v", got.reply, err)
	}
}

// Downloads go to the transfer folder whatever the agent asks for, and nowhere without one. The command isn't refused:
// Playwright doesn't attach then.
func TestCheckSetsTheDownloadFolder(t *testing.T) {
	for _, c := range []struct{ folder, params, want string }{
		{"/transfer", `{"behavior":"allowAndName","downloadPath":"/etc","eventsEnabled":true}`, `{"behavior":"allowAndName","downloadPath":"/transfer","eventsEnabled":true}`},
		{"/transfer", `{"behavior":"allow","downloadPath":"/transfer","downloadPath":"/etc"}`, `{"behavior":"allow","downloadPath":"/transfer"}`},
		{"/transfer", `{"behavior":"default"}`, `{"behavior":"allow","downloadPath":"/transfer"}`},
		{"/transfer", `{"behavior":"deny"}`, `{"behavior":"deny"}`},
		{"", `{"behavior":"allow","downloadPath":"/etc"}`, `{"behavior":"deny"}`},
	} {
		got, err := (&Filter{Downloads: c.folder}).check([]byte(cmd("Browser.setDownloadBehavior", c.params)))
		if want := cmd("Browser.setDownloadBehavior", c.want); err != nil || string(got.forward) != want {
			t.Errorf("folder %q, %s\n got %s\nwant %s (%v)", c.folder, c.params, got.forward, want, err)
		}
	}
}

func TestCheckRefusesOtherMessages(t *testing.T) {
	deep := `{"method":"Page.enable"}`
	for range maxNesting + 1 {
		deep = nest(deep)
	}
	for _, msg := range []string{``, `null`, `[]`, `"x"`, `{}`, `{"method":1}`, `{"method":null}`, `{"METHOD":"Page.enable"}`,
		`{"method":"Page.enable"}{}`, `{"method":"Page.enable","sessionId":1}`,
		`{"method":"Page.enable\ntyped text"}`, `{"method":"typed text"}`, `{"method":"Page.` + strings.Repeat("a", maxMethod) + `"}`,
		`{"method":"Page.enable","sessionId":"typed text"}`, `{"method":"Page.enable","sessionId":"` + sessionA + `\n"}`,
		nest(`{"method":"typed text"}`), nest(`{"method":"Page.enable","sessionId":"typed text"}`),
		"{\"method\":\"Page.enable\",\"x\":\"\xff\"}",
		`{"method":"Target.sendMessageToTarget"}`, nest("no"), deep,
		cmd("Page.navigate", `[]`), cmd("Browser.setDownloadBehavior", `{"downloadPath":"/etc"}`), cmd("Page.navigate", `{"url":["file:///x"]}`),
		cmd("DOM.setFileInputFiles", `{"files":"/etc/passwd"}`), cmd("Input.dispatchDragEvent", `{"data":[]}`)} {
		if c, err := (&Filter{}).check([]byte(msg)); !errors.Is(err, ErrMessage) {
			t.Errorf("%.80s: %+v, %v", msg, c, err)
		}
	}
}

// Whatever comes in, what goes on is a command that passes again and does the same.
func FuzzCheck(f *testing.F) {
	for _, s := range []string{`{"id":1,"method":"Page.enable"}`, nest(`{"method":"Browser.close"}`),
		cmd("Page.navigate", `{"url":" fi\tle:///x"}`), cmd("Input.dispatchDragEvent", `{"data":{"files":["/x"]}}`)} {
		f.Add([]byte(s))
	}
	filter := &Filter{}
	f.Fuzz(func(t *testing.T, msg []byte) {
		c, err := filter.check(msg)
		if err != nil {
			return
		}
		if c.Blocked != (c.forward == nil) || c.Blocked == (c.reply == nil) {
			t.Fatalf("both or neither of an answer and a message: %+v", c)
		}
		if c.Blocked {
			return
		}
		again, err := filter.check(c.forward)
		if err != nil || again.Blocked || again.Method != c.Method || again.Origin != c.Origin || !slices.Equal(again.forward, c.forward) {
			t.Fatalf("%s\nbecame %s\nthen %+v %s, %v", msg, c.forward, again, again.forward, err)
		}
	})
}
