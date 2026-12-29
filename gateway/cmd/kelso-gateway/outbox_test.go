package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/authn"
)

// admin audit-outbox lists pending entries, marks the stuck ones with their last error, escaped, and names the remedy.
func TestPrintOutbox(t *testing.T) {
	var out bytes.Buffer
	if err := printOutbox(&out, nil, 0); err != nil || !strings.Contains(out.String(), "Every entry is in its workspace's log") {
		t.Fatalf("empty: %v %q", err, out.String())
	}
	out.Reset()
	at := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	err := printOutbox(&out, []authn.OutboxEntry{
		{ID: 7, Workspace: "wsp_a", Event: "account.recovered", Attempts: 12, CreatedAt: at, LastError: "refused\x1b[2J", Stuck: true},
		{ID: 9, Workspace: "wsp_a", Event: "account.passkey_added", Attempts: 1, CreatedAt: at},
	}, 12)
	s := out.String()
	if err != nil || !strings.Contains(s, "7  STUCK  wsp_a  account.recovered  attempts 12") ||
		!strings.Contains(s, "9  pending  wsp_a") || !strings.Contains(s, "last error: refused") ||
		strings.Contains(s, "\x1b[2J") || !strings.Contains(s, "--drop ID") || !strings.Contains(s, "… and 10 more") {
		t.Fatalf("listing: %v\n%s", err, s)
	}
}
