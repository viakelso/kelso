package httpapi_test

import (
	"net/http"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

// watched reports each write of a response's body.
type watched struct {
	http.ResponseWriter
	wrote func()
}

func (w watched) Write(b []byte) (int, error) { w.wrote(); return w.ResponseWriter.Write(b) }

// A broker's answer is counted while the response made of it is written, and not after.
func TestAnswerIsHeldUntilTheResponseIsWritten(t *testing.T) {
	w := newWorld(t)
	h, most := w.h, 0
	w.h = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(watched{rw, func() { most = max(most, w.router.Held()) }}, r)
	})
	r := w.send(w.principal(), http.MethodPost, "/v1/connections/work-github/ops/github.repo.get",
		map[string]any{"owner": "acme", "name": "api"})
	if len(w.router.Requests) == 0 {
		t.Fatalf("no call: %d %s", r.code, r.body)
	}
	if most != core.APICopies || w.router.Held() != 0 {
		t.Fatalf("%d answers held while the response was written, %d after it", most, w.router.Held())
	}
}
