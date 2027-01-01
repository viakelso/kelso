//go:build kelso_container

package containers

import (
	"io"
	"net/http"
	"testing"
	"time"

	"viakelso.com/kelso/browser/internal/backend"
	"viakelso.com/kelso/conformance/testkit/canary"
)

// A rejected sign-in must not enable saving prompts; the browser's enforced policies leave site data usable.
func TestBrowserSavingPrompts(t *testing.T) {
	r := start(t)
	r.site.mux.HandleFunc("/refused-sign-in", func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if q.Method == http.MethodPost {
			_, _ = io.Copy(io.Discard, q.Body)
			_, _ = io.WriteString(w, "<!doctype html><title>Local test</title><p>Sign-in refused by the local test page</p>")
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "test_storage_cookie", Value: "kept", Path: "/", MaxAge: 3600, SameSite: http.SameSiteLaxMode}) //nolint:gosec // isolated HTTP page, no real account
		_, _ = io.WriteString(w, `<!doctype html><title>Local test</title><form method="post"><label>User <input name="username" autocomplete="username"></label><label>Password <input name="password" type="password" autocomplete="current-password"></label><button>Sign in</button></form>`)
	})
	p := r.page(r.socket(backend.CDP))
	if !p.Go("http://site.test:" + sitePort + "/refused-sign-in") {
		t.Fatal("the local sign-in page did not open")
	}
	r.until(10*time.Second, "the local sign-in form", func() bool {
		var ready bool
		p.JS(&ready, `document.querySelector('[name=password]') !== null`)
		return ready
	})
	p.JS(nil, `localStorage.setItem('test_storage', 'kept'); document.querySelector('[name=username]').value='local-test-user'; document.querySelector('[name=password]').focus()`)
	p.Call("Input.insertText", map[string]any{"text": canary.New("image-password-policy")})
	for _, op := range []string{"keyDown", "keyUp"} {
		p.Call("Input.dispatchKeyEvent", map[string]any{"type": op, "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13, "text": "\r"})
	}
	r.until(10*time.Second, "the local sign-in refusal", func() bool {
		var refused bool
		p.JS(&refused, `document.body.textContent.includes('Sign-in refused by the local test page')`)
		return refused
	})
	var kept bool
	p.JS(&kept, `localStorage.getItem('test_storage') === 'kept' && document.cookie.includes('test_storage_cookie=kept')`)
	if !kept {
		t.Fatal("the image stopped website cookies or storage")
	}
	if !p.Go("chrome://settings") {
		t.Fatal("Chromium's settings did not open")
	}
	var flags struct{ Known, Managed, Disabled bool }
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("managed preference flags: %+v", flags)
		}
	})
	// Read only effective saving settings, never the form's content or a profile's other settings.
	r.until(15*time.Second, "Chromium enforces the saving policies", func() bool {
		p.JS(&flags, `(async () => {
			if (!globalThis.chrome?.settingsPrivate?.getPref) return {known:false, managed:false, disabled:false};
			const names=['credentials_enable_service','autofill.profile_enabled','autofill.credit_card_enabled'];
			const prefs=await Promise.all(names.map(name => new Promise(resolve =>
				chrome.settingsPrivate.getPref(name, p => resolve(chrome.runtime.lastError ? null : p)))));
			return {known:prefs.every(p => p !== null), managed:prefs.every(p => p?.enforcement === 'ENFORCED'),
				disabled:prefs.every(p => p?.value === false)};
		})()`)
		return flags.Known && flags.Managed && flags.Disabled
	})
}
