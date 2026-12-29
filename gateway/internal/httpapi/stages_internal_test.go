package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// TestStageBodyDeadline: a staged body is cut at its overall deadline however steadily it trickles.
func TestStageBodyDeadline(t *testing.T) {
	rc := http.NewResponseController(httptest.NewRecorder())
	live := &idleReader{r: strings.NewReader("abc"), rc: rc, end: time.Now().Add(time.Minute)}
	if n, err := live.Read(make([]byte, 8)); n != 3 || err != nil {
		t.Fatalf("live read: %d, %v", n, err)
	}
	over := &idleReader{r: strings.NewReader("abc"), rc: rc, end: time.Now().Add(-time.Second)}
	if _, err := over.Read(make([]byte, 8)); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("past its deadline: %v", err)
	}
}
