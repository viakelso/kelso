package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
)

// An error that names no call, after the pipeline had it, must not pass for a refusal before it: the write may be done.
func TestFailureAfterTheHandoverIsUnknown(t *testing.T) {
	s := &Server{cfg: Config{Log: slog.New(slog.DiscardHandler)}}
	for _, key := range []string{"", "k"} {
		r := httptest.NewRequest(http.MethodPost, "/v1/connections/c/ops/github.issue.comment.create", nil)
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, &reqInfo{r: r, handed: true}))
		rec := httptest.NewRecorder()
		s.writeError(rec, r, errors.New("the answer can't be rendered"))
		var p map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
			t.Fatal(err)
		}
		if p["reached_service"] != "unknown" {
			t.Errorf("key %q: %v", key, p)
		}
	}
}
