package managed_test

import (
	"bytes"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/managed"
)

// Only the host's exact registered HTTPS return address works; neither a product nor an unknown pool snapshot can widen it.
func TestConnectSettingsAndOfferAreClosedByDefault(t *testing.T) {
	w := newConnectWorld(t)
	for _, u := range []string{"http://product.test/connected", "https://product.test/connected/", "https://product.test/connected?extra=1", "https://product.test/connected#fragment", "https://person@product.test/connected"} {
		_, err := w.engine.Create(t.Context(), w.by, w.workspace.ID, managed.ConnectCreate{User: "u1", Connector: "github", ReturnURL: u, State: strings.Repeat("a", 24)})
		want(t, err, problem.InvalidInput)
	}
	settings := managed.ConnectSettings{Name: "Board", ReturnURLs: []string{"https://product.test/connected"}, Connectors: []string{"github"}}
	for _, edit := range []func(*managed.ConnectSettings){
		func(s *managed.ConnectSettings) { s.Accent = "url(https://other.test)" },
		func(s *managed.ConnectSettings) { s.Privacy = "javascript:alert(1)" },
		func(s *managed.ConnectSettings) { s.Logo = []byte(`<svg onload="alert(1)"/>`) },
		func(s *managed.ConnectSettings) { s.Connectors = []string{"unknown"} },
	} {
		bad := settings
		edit(&bad)
		want(t, w.reg.SetConnectSettings(t.Context(), w.by.App, bad), problem.InvalidInput)
	}
	create := func() error {
		_, err := w.engine.Create(t.Context(), w.by, w.workspace.ID, managed.ConnectCreate{User: "u1", Connector: "github", ReturnURL: settings.ReturnURLs[0], State: strings.Repeat("a", 24)})
		return err
	}
	// Without a report the product gets a link, and the link gets nobody to a sign-in.
	w.pool.known = false
	waiting := w.create()
	link := waiting.URL[strings.LastIndex(waiting.URL, "/")+1:]
	want(t, w.engine.Start(t.Context(), w.workspace.ID, waiting.ID, link, browserCookie()), problem.CheckUnavailable)
	if got := w.get(waiting.ID); got.State != "created" {
		t.Errorf("an unknown offering changed the session: %s", got.State)
	}
	w.pool.known = true
	w.pool.offers[0].App = ""
	w.pool.offers[0].Reason = "no_oauth_app"
	want(t, create(), problem.CeilingDenied)
	w.pool.offers[0].App = "shared"
	w.pool.offers[0].Reason = ""
	settings.Connectors = nil
	if err := w.reg.SetConnectSettings(t.Context(), w.by.App, settings); err != nil {
		t.Fatal(err)
	}
	want(t, create(), problem.CeilingDenied)
	_, other := w.keyed(managed.SetManage, "other-manage")
	_, err := w.engine.Create(t.Context(), core.ManagingCaller{App: other.ID, Kid: "other-manage"}, w.workspace.ID, managed.ConnectCreate{})
	want(t, err, problem.WorkspaceUnknown)
}

// A supplied logo is decoded and re-encoded as a local PNG, without trailing metadata or executable image formats.
func TestConnectBrandingReencodesLogo(t *testing.T) {
	w := newWorld(t)
	app := w.add(nil)
	im := image.NewRGBA(image.Rect(0, 0, 2, 2))
	im.Set(0, 0, color.RGBA{R: 255, A: 255})
	var in bytes.Buffer
	if err := jpeg.Encode(&in, im, nil); err != nil {
		t.Fatal(err)
	}
	in.WriteString("untrusted trailing metadata")
	settings := managed.ConnectSettings{Name: "Board", Accent: "#0055aa", Logo: in.Bytes()}
	if err := w.reg.SetConnectSettings(t.Context(), app.ID, settings); err != nil {
		t.Fatal(err)
	}
	got, err := w.reg.ConnectSettings(t.Context(), app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = png.Decode(bytes.NewReader(got.Logo)); err != nil || bytes.Contains(got.Logo, []byte("trailing metadata")) {
		t.Fatal("logo was not re-encoded")
	}
	if len(got.ReturnURLs) != 0 || len(got.Connectors) != 0 {
		t.Fatal("brand defaults offered a connection")
	}
}

// Importing another image decoder must not expand the formats accepted for operator-supplied logos.
func TestConnectBrandingRejectsRegisteredGIF(t *testing.T) {
	w := newWorld(t)
	app := w.add(nil)
	var b bytes.Buffer
	im := image.NewPaletted(image.Rect(0, 0, 1, 1), color.Palette{color.Black, color.White})
	if err := gif.Encode(&b, im, nil); err != nil {
		t.Fatal(err)
	}
	want(t, w.reg.SetConnectSettings(t.Context(), app.ID, managed.ConnectSettings{Name: "Board", Logo: b.Bytes()}), problem.InvalidInput)
}
