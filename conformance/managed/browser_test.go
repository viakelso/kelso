package managed

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A page that reloads by itself is waited for; any other without the button is a finding at once.
func TestBrowserWaitsWhereThePageDoes(t *testing.T) {
	for _, tc := range []struct {
		waits   int
		refresh bool
		found   int
	}{{0, true, 0}, {3, true, 0}, {3, false, 1}} {
		opened, pressed := 0, 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				pressed++
				return
			}
			if opened++; opened > tc.waits {
				_, _ = fmt.Fprint(w, `<button name="do" value="start">`)
				return
			}
			if tc.refresh {
				w.Header().Set("Refresh", "2")
			}
		}))
		got := runCases(context.Background(), []Case{{"start", func(r *run) {
			b := r.browser()
			b.open(srv.URL)
			b.start()
		}}}, func(r *run) { r.Target = Target{URL: srv.URL, HTTP: srv.Client()} })
		srv.Close()
		if len(got) != tc.found || pressed != 1-tc.found || tc.found > 0 && !strings.Contains(got[0].Text, "no button") {
			t.Errorf("%+v: pressed %d, %v", tc, pressed, got)
		}
	}
}
