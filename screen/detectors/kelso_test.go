package detectors

import (
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/screen"
)

// Kelso's own tokens are found whole wherever they stand, and nothing that only looks similar is.
func TestKelsoTokens(t *testing.T) {
	id, secret := strings.Repeat("a7", 13), strings.Repeat("Zz9", 14)+"A"
	for _, tok := range []string{"kelso_rt_rt_" + id + "_" + secret, "kelso_pat_pat_" + id + "_" + secret,
		"kelso_inv_inv_" + id + "_" + secret, "kelso_join_" + id + "_" + secret, "kelso_join_join_" + id + "_" + secret} {
		for _, text := range []string{tok, "use " + tok + ".", `<a href="https://x.example/?t=` + tok + `">`, "x" + tok} {
			got := Detect(text, []string{screen.KindKelsoToken})
			if len(got) != 1 || text[got[0].Start:got[0].End] != tok {
				t.Errorf("%q: %+v", text, got)
			}
		}
	}
	for _, text := range []string{"kelso_rt_<id>_<secret>", "kelso_session_info", "kelso_pat_", "kelso_rt_rt_" + id, "kelso_app_" + id + "_" + secret,
		"kelso_pat_pat_" + id + "_" + secret[:20], "KELSO_PAT_PAT_" + id + "_" + secret, id + "_" + secret} {
		if got := Detect(text, []string{screen.KindKelsoToken}); len(got) != 0 {
			t.Errorf("%q: %+v", text, got)
		}
	}
}

// An access token is kelso's by its issuer, whatever stands around it, and another issuer's JWT isn't. Where the issuer
// isn't known every access token is taken for kelso's.
func TestKelsoAccessTokens(t *testing.T) {
	const gw = "https://gw.example"
	own, theirs := canary.JWT("own", "at+jwt", gw), canary.JWT("theirs", "at+jwt", "https://idp.example")
	app := canary.JWT("own", "kelso-app+jwt", gw)             // a managing app's
	other := canary.JWT("own", "JWT", gw)                     // no access token, but this gateway's
	kid := canary.JWT("at+jwt", "JWT", "https://idp.example") // the words, and no access token
	idToken := canary.JWT("theirs", "JWT", "https://idp.example")
	for _, c := range []struct {
		tok, issuer string
		want        bool
	}{
		{own, gw, true}, {own, gw + "/", true}, {other, gw, true}, {theirs, gw, false}, {idToken, gw, false},
		{own, "https://gw.example.evil.example", false},
		{app, gw, true}, {app, "", true}, {own, "", true}, {theirs, "", true}, {idToken, "", false}, {kid, "", false},
	} {
		for _, around := range [][2]string{{"", ""}, {"Bearer ", ", then"}, {`<a href="https://x.example/?t=`, `">`}, {"x", ""}, {"xy_", ""},
			{"xyz", ""}, {"eyJaaaaaaaa.", ""}, {"eyJaaaaaaaa.eyJaaaaaaaa.", ""}, {theirs[:len(theirs)-70] + ".", ".more"}} {
			text := around[0] + c.tok + around[1]
			var left strings.Builder
			at := 0
			for _, s := range kelsoSpans(t, text, c.issuer) {
				if s.Start >= at {
					left.WriteString(text[at:s.Start])
				}
				at = max(at, s.End)
			}
			left.WriteString(text[at:])
			if got := !strings.Contains(left.String(), c.tok[strings.LastIndex(c.tok, "."):]); got != c.want {
				t.Errorf("issuer %q, %q: taken out %v, want %v", c.issuer, text, got, c.want)
			}
		}
	}
	unread := "eyJ" + strings.Repeat("_", 9) + theirs[strings.Index(theirs, "."):]
	if len(kelsoSpans(t, unread, "")) != 1 || len(kelsoSpans(t, unread, gw)) != 0 {
		t.Error("a JWT whose header can't be read is kelso's exactly where the issuer isn't known")
	}
	for _, text := range []string{own[:strings.LastIndex(own, ".")], "typ at+jwt, iss " + gw, ".eyJ", "a.eyJ.", "eyJ.eyJ.eyJ"} {
		for _, issuer := range []string{gw, ""} {
			if got := kelsoSpans(t, text, issuer); len(got) != 0 {
				t.Errorf("issuer %q, %q: %+v", issuer, text, got)
			}
		}
	}
}

func kelsoSpans(t *testing.T, text, issuer string) []Span {
	t.Helper()
	got, err := DetectContext(t.Context(), text, []string{screen.KindKelsoToken}, issuer)
	if err != nil {
		t.Fatal(err)
	}
	return got
}
