package fakes_test

import (
	"context"
	"testing"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
)

// The fake audit log refuses the fields the real one reserves, and its list is the real one's, so a test against
// the fake catches an entry the real log would refuse.
func TestAuditLogRefusesReservedFields(t *testing.T) {
	for _, k := range fakes.ReservedAuditFields {
		if !audit.Reserved(k) {
			t.Errorf("%q is not reserved by the audit log", k)
		}
	}
	n := 0
	for _, k := range []string{"v", "kind", "event", "time", "tenant", "seq", "source", "watch_kind", "batch_seq"} {
		if audit.Reserved(k) {
			n++
		}
	}
	if n != len(fakes.ReservedAuditFields) {
		t.Errorf("the audit log reserves %d of the probed names, the fake %d", n, len(fakes.ReservedAuditFields))
	}
	var l fakes.AuditLog
	for _, k := range fakes.ReservedAuditFields {
		if err := l.Append(context.Background(), nil, core.AuditEntry{Event: "x", Fields: map[string]any{k: 1}}); err == nil {
			t.Errorf("field %q accepted", k)
		}
	}
	if err := l.Append(context.Background(), nil, core.AuditEntry{Event: "x", Fields: map[string]any{"watch_kind": "k"}}); err != nil {
		t.Fatal(err)
	}
}
