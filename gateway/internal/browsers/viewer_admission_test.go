package browsers

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/store"
)

// Neither an unrelated Origin nor a silent or wrong-secret socket consumes the person's grant or opens another session.
func TestPersonViewerAdmissionNeedsItsFirstMessageSecret(t *testing.T) {
	w, _, con := personWorld(t)
	beginPerson(w, con)
	grant, secret := viewerSecret(w, con)
	endpoint := personWeb(w) + strings.Replace(ViewerSocketPath, "{viewer}", grant.Viewer, 1)
	bad, response, err := websocket.Dial(w.ctx, endpoint, &websocket.DialOptions{HTTPHeader: http.Header{"Origin": {"https://other.example"}}}) //nolint:bodyclose // websocket owns its response
	if bad != nil || err == nil || response == nil || response.StatusCode != http.StatusForbidden {
		t.Fatal("another Origin was admitted")
	}
	for _, silent := range []bool{false, true} {
		c, _, err := websocket.Dial(w.ctx, endpoint, &websocket.DialOptions{HTTPHeader: http.Header{"Origin": {"null"}}}) //nolint:bodyclose // websocket owns its response
		if err != nil {
			t.Fatal(err)
		}
		if !silent {
			if err := wsjson.Write(w.ctx, c, map[string]string{"secret": canary.New("wrong-viewer")}); err != nil {
				t.Fatal(err)
			}
		}
		ctx, cancel := context.WithTimeout(w.ctx, 8*time.Second)
		_, _, err = c.Read(ctx)
		cancel()
		_ = c.CloseNow()
		if err == nil || errors.Is(err, context.DeadlineExceeded) || !silent && websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
			t.Fatalf("unadmitted socket did not end: %v", err)
		}
	}
	w.tx(func(q *store.Queries) error {
		rows, err := q.BrowserViewerGet(w.ctx, string(w.wsp), grant.Viewer)
		if err == nil && (len(rows) != 1 || rows[0].UsedAt != nil || rows[0].EndedAt != nil) {
			t.Fatal("unadmitted sockets changed the person's grant")
		}
		return err
	})
	if _, err := w.s().byViewer(w.ctx, grant.Viewer, secret, true, nil); err != nil {
		t.Fatal(err)
	}
	if w.count("browser_sessions") != 1 {
		t.Fatal("admission created a session")
	}
}
