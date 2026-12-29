package watch_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// logBuffer is a concurrency-safe JSON log sink at debug level.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) records(t *testing.T, msg string) []map[string]any {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(l.b.String()), "\n") {
		var r map[string]any
		if line == "" {
			continue
		}
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if r["msg"] == msg {
			out = append(out, r)
		}
	}
	return out
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// TestPollLogLines (a watch that delivered nothing left no trace in the broker's log): every poll logs one
// "watch: poll" line with the source, connection, kind, outcome, requests, items, the next poll's time and the
// source's state; at info when it emitted a batch or failed, at debug when it found nothing. No credential and no
// payload text reaches the log.
func TestPollLogLines(t *testing.T) {
	var buf logBuffer
	h := newHarness(t, func(h *harness) {
		h.log = slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	const secretText = "quarterly-numbers-do-not-log"
	h.svc.putIssue("p1", 1, secretText)
	rec := h.issueSource(h.conA, usrA, "p1", 60)
	expectApplied(t, h.source(rec))
	h.advance(2*time.Minute, 5*time.Second) // empty polls
	h.svc.fail(fault{status: http.StatusBadGateway})
	h.advance(2*time.Minute, 5*time.Second)

	polls := buf.records(t, "watch: poll")
	byOutcome := map[string][]map[string]any{}
	for _, r := range polls {
		if r["source"] != rec.ID || r["connection"] != h.conA || r["kind"] != "sample.issue.changed" {
			t.Fatalf("poll line without its source: %v", r)
		}
		for _, k := range []string{"outcome", "requests", "items", "next_due", "interval_s", "state", "duration_ms"} {
			if _, ok := r[k]; !ok {
				t.Fatalf("poll line without %s: %v", k, r)
			}
		}
		o, _ := r["outcome"].(string)
		byOutcome[o] = append(byOutcome[o], r)
	}
	if b := byOutcome["batch"]; len(b) != 1 || b[0]["level"] != "INFO" || b[0]["items"] != float64(1) || b[0]["requests"] != float64(1) {
		t.Fatalf("batch lines %v", b)
	}
	if e := byOutcome["empty"]; len(e) == 0 || e[0]["level"] != "DEBUG" {
		t.Fatalf("empty poll lines %v", e)
	}
	if f := byOutcome["failed"]; len(f) == 0 || f[0]["level"] != "INFO" || f[0]["status"] != float64(http.StatusBadGateway) ||
		f[0]["failures"] != float64(1) {
		t.Fatalf("failed poll lines %v", f)
	}
	views := h.sch.SourceViews()
	if len(views) != 1 || views[0].ID != rec.ID || views[0].Connection != h.conA || views[0].LastPoll == nil ||
		views[0].LastPoll.Requests == 0 || views[0].NextDue.IsZero() {
		t.Fatalf("source views %+v", views)
	}
	if s := buf.String(); strings.Contains(s, h.tokA) || strings.Contains(s, secretText) || strings.Contains(s, "p1") {
		t.Fatal("the log carries a credential, payload text or the source's arguments")
	}
}
