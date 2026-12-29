package outbound_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/grant"
)

func (w *world) streamCall(con, method, url string) verify.Call {
	w.t.Helper()
	rec, ok, err := w.state.Record(con)
	if err != nil || !ok {
		w.t.Fatal(ok, err)
	}
	m, _ := w.state.Manifests().Get(rec.Connector, rec.Major)
	return verify.Call{Record: rec, Manifest: m, Slot: "default", Method: method, URL: url, Header: http.Header{},
		MaxResponseBytes: 1 << 20}
}

func outboundCode(err error) (string, bool) {
	var oe *verify.OutboundError
	if !errors.As(err, &oe) {
		return "", false
	}
	return oe.Code, oe.Sent
}

// TestUpgradeChecks: an upgrade is a GET inside the slot's fence; a service that answers without switching
// protocols is an UpgradeError with its status; no error names the URL or its query.
func TestUpgradeChecks(t *testing.T) {
	w := newWorld(t)
	con := w.connection("slack", true)
	if _, err := w.token(con, fakes.SlackBotToken); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, method, url, code string
		sent                    bool
	}{
		{"not a GET", http.MethodPost, "https://slack.com/api/rtm.connect", grant.RefusalUpstreamError, false},
		{"outside the fence", http.MethodGet, "https://evil.example/socket?ticket=secret-ticket", grant.RefusalFenceViolation, false},
		{"no websocket there", http.MethodGet, "https://slack.com/api/auth.test?ticket=secret-ticket", grant.RefusalUpstreamError, true},
	} {
		up, err := w.out.Upgrade(w.ctx, w.streamCall(con, tc.method, tc.url), true)
		c, sent := outboundCode(err)
		if up != nil || c != tc.code || sent != tc.sent {
			t.Errorf("%s: %v (%s, %v)", tc.name, err, c, sent)
			continue
		}
		if strings.Contains(err.Error(), "secret-ticket") || strings.Contains(err.Error(), "slack.com") {
			t.Errorf("%s: error names the URL: %v", tc.name, err)
		}
		if tc.sent && outbound.UpgradeStatus(err) == 0 {
			t.Errorf("%s: no status in %v", tc.name, err)
		}
	}
}

// TestHold: a held request is Do with a longer wait, bounded by MaxHold, and reports the injected credential for
// the leak scan.
func TestHold(t *testing.T) {
	w := newWorld(t)
	con := w.connection("slack", true)
	if _, err := w.token(con, fakes.SlackBotToken); err != nil {
		t.Fatal(err)
	}
	call := w.streamCall(con, http.MethodGet, "https://slack.com/api/auth.test")
	for _, d := range []time.Duration{0, -time.Second, outbound.MaxHold + time.Second} {
		if _, err := w.out.Hold(w.ctx, call, d); err == nil {
			t.Errorf("hold of %v accepted", d)
		}
	}
	resp, err := w.out.Hold(w.ctx, call, 10*time.Second)
	if err != nil || resp.Status != http.StatusOK || len(resp.Injected) == 0 {
		t.Fatalf("hold: %v %+v", err, resp)
	}
}
