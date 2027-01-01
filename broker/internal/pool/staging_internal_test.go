package pool

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit/canary"
)

func TestExpiryFailureLogsOnceUntilRecovery(t *testing.T) {
	var log bytes.Buffer
	p := &Pool{c: Config{Log: slog.New(slog.NewTextHandler(&log, nil))}}
	failed := false
	problem := errors.New(canary.New("private_expiry_detail"))
	for _, err := range []error{problem, problem, nil, problem, problem} {
		failed = p.noteStageExpiry("wsp_test", err, failed)
	}
	if got := strings.Count(log.String(), "staged credential cleanup failed"); got != 2 {
		t.Fatalf("got %d failure notices, want 2", got)
	}
	canary.AssertAbsent(t, "expiry log", log.Bytes())
}
