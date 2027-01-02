//go:build kelso_container

package containers

import (
	"context"
	"io"
	"net"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/browser/internal/backend"
	"viakelso.com/kelso/browser/internal/backend/backendtest"
	"viakelso.com/kelso/browser/internal/deadline"
	"viakelso.com/kelso/browser/internal/screen"
)

// A character without a key gets a spare one for a while (browser/image/neko-keys.patch). No other page may learn from the
// keyboard what was typed, and while the browser hangs nothing may come out as another character.
func TestSpareKeysTellOtherPagesNothing(t *testing.T) {
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	trial := NewSignInTrial(t, root, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<!doctype html><input type="password" autofocus style="position:fixed;left:0;top:0;width:100%;height:100%">
<script>const got=[],codes=[];addEventListener("keydown",e=>{got.push(e.key);codes.push(e.code+" "+e.keyCode)})</script>`)
	}))
	b, err := trial.Start(t.Context(), backend.Spec{Profile: "keys", Hosts: []string{"site.test:8000", "site.test:8443"}, Until: deadline.Now() + 10*time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Stop(context.Background()) })
	name, password := b.Keeper()
	keeper, err := screen.Login(t.Context(), func(ctx context.Context) (net.Conn, error) { return b.Dial(ctx, backend.View) }, name, password)
	if err != nil {
		t.Fatal(err)
	}
	viewer := keeper.Account()
	if err := keeper.Make(t.Context(), viewer); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var left []rune
	viewer.OnLeftOut(func(keysym uint32) {
		mu.Lock()
		defer mu.Unlock()
		left = append(left, rune(keysym-0x01000000))
	})
	closeView, err := viewer.Connect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer closeView()
	if err := keeper.Give(t.Context(), viewer); err != nil {
		t.Fatal(err)
	}
	press := func(text string) {
		for _, c := range text {
			n := uint32(c)
			if n > 255 {
				n += 0x01000000
			}
			for _, down := range []bool{true, false} {
				if err := viewer.Input(t.Context(), &v1.Input{Event: &v1.Input_Key_{Key: &v1.Input_Key{Keysym: n, Down: down}}}); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	page := backendtest.Open(t, func(ctx context.Context) (net.Conn, error) { return b.Dial(ctx, backend.CDP) })
	page.Call("Security.setIgnoreCertificateErrors", map[string]any{"ignore": true})
	open := func(url string) {
		t.Helper()
		if !page.Go(url) {
			t.Fatalf("%s doesn't open", url)
		}
		for range 2 { // the window manager may take the first click
			for _, p := range []*v1.Input_Pointer{{X: 600, Y: 400}, {X: 600, Y: 400, Button: 1, Down: true}, {X: 600, Y: 400, Button: 1}} {
				if err := viewer.Input(t.Context(), &v1.Input{Event: &v1.Input_Pointer_{Pointer: p}}); err != nil {
					t.Fatal(err)
				}
			}
			time.Sleep(300 * time.Millisecond)
		}
		page.JS(nil, `got.length=codes.length=0`)
	}
	value := func() (v string) { page.JS(&v, `document.querySelector("input").value`); return v }
	arrives := func(want string) bool {
		for range 200 {
			if value() == want {
				return true
			}
			time.Sleep(50 * time.Millisecond)
		}
		return false
	}
	layout := func() (keys string) {
		page.JS(&keys, `navigator.keyboard.getLayoutMap().then(m=>JSON.stringify([...m].sort()))`)
		return keys
	}
	letters := func(from rune, n int) string {
		var s strings.Builder
		for i := range n {
			s.WriteRune(from + rune(i))
		}
		return s.String()
	}

	open("https://site.test:8443/")
	before := layout()
	if !strings.Contains(before, `"KeyA"`) {
		t.Fatal("the page doesn't see the keyboard at all")
	}
	first, typed := letters(0x410, 64), ""
	for _, c := range first {
		press(string(c))
		if typed += string(c); !arrives(typed) {
			t.Fatal("a letter didn't arrive")
		}
		if now := layout(); now != before {
			t.Fatalf("with %d letters typed a page sees another keyboard", len([]rune(typed)))
		}
	}
	time.Sleep(time.Second)
	if layout() != before {
		t.Error("after typing a page sees another keyboard")
	}

	open("http://site.test:8000/") // another site
	second := letters(0x3b1, 25) + letters(0x4e00, 40)
	press("a" + second)
	if !arrives("a" + second) {
		t.Error("the letters for the second site didn't arrive")
	}
	var got []string
	page.JS(&got, `got`)
	if len(got) != 1+len([]rune(second)) || got[0] != "a" {
		t.Fatalf("the second site heard of %d keys", len(got))
	}
	for i, k := range got[1:] {
		if k != "\x00" { // what docs/setup/browser.md says
			t.Errorf("key %d of the second site has a name of %d characters, of the first site: %v", i+1, len([]rune(k)), strings.Contains(first, k))
		}
	}

	// Which keys it hears of doesn't depend on what the first site got either.
	var codes [2]string
	for i, earlier := range []string{letters(0x3b1, 6), letters(0x4f00, 9)} {
		open("https://site.test:8443/")
		if press(earlier); !arrives(earlier) {
			t.Error("the letters for the first site didn't arrive")
		}
		open("http://site.test:8000/")
		press(letters(0x3b1, 12))
		if !arrives(letters(0x3b1, 12)) {
			t.Error("the letters for the second site didn't arrive")
		}
		page.JS(&codes[i], `codes.join()`)
	}
	if codes[0] != codes[1] {
		t.Errorf("the second site sees what was typed on the first: %s, %s", codes[0], codes[1])
	}

	container := b.(*session).name + "-browser"
	signal := func(s string) {
		t.Helper()
		if out, err := exec.CommandContext(t.Context(), "docker", "exec", "-u", browserUser, container, "bash", "-c", //nolint:gosec // this test's own container
			`kill -`+s+` $(pgrep -o -f '^/usr/lib/chromium/chromium ')`).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	open("http://site.test:8000/")
	page.JS(nil, `document.querySelector("input").value=""`)
	signal("STOP")
	hung := letters(0x410, 64) + letters(0x4f00, 40)
	press("a" + hung + "b")
	time.Sleep(6 * time.Second)
	signal("CONT")
	mu.Lock()
	out := string(left)
	mu.Unlock()
	if out == "" {
		t.Error("nothing was left out while the browser hung")
	}
	rest := strings.Map(func(c rune) rune {
		if strings.ContainsRune(out, c) {
			return -1
		}
		return c
	}, hung)
	if !arrives("a" + rest + "b") {
		t.Errorf("after the browser hung, %d letters were reported, and the %d others didn't arrive as typed", len(left), len([]rune(rest)))
	}
	time.Sleep(2 * time.Second) // Neko asks a browser that was silent only once a second
	if press("яü日"); !arrives("a" + rest + "b" + "яü日") {
		t.Error("typing doesn't go on after the browser hung")
	}
}
