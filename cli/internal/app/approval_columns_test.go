package app

import (
	"strings"
	"testing"
)

// A blank optional column takes no space in a table, but keeps its place for plain-output scripts.
func TestApprovalTableOmitsEmptyColumns(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.tty = true
	a := approval("apr_aaaaaaaaaaaaaaaaaaaaaaaaaa", "Comment on an issue")
	a.ConnectionLabel = nil
	h.g.Approvals[a.Id] = a
	r := h.run("approvals", "list")
	if r.code != 0 || strings.Contains(r.out, "CONNECTION") || strings.Contains(r.out, "THROUGH") || strings.Contains(r.out, "APP ID") || !strings.Contains(r.out, a.Summary) {
		t.Fatalf("empty table column: %d %s", r.code, r.out)
	}
	r = h.run("approvals", "list", "--plain")
	cells := strings.Split(strings.TrimSuffix(r.out, "\n"), "\t")
	if r.code != 0 || len(cells) != len(approvalColumns) || cells[2] != "" {
		t.Fatalf("plain columns changed: %d %q", r.code, cells)
	}
	label := "work"
	b := approval("apr_bbbbbbbbbbbbbbbbbbbbbbbbbb", "Another request")
	b.ConnectionLabel = &label
	appID, appName := "app_bbbbbbbbbbbbbbbbbbbbbbbbbb", "Console"
	b.Requester.App, b.Requester.AppName = &appID, &appName
	h.g.Approvals[b.Id] = b
	r = h.run("approvals", "list")
	if r.code != 0 || !strings.Contains(r.out, "CONNECTION") || !strings.Contains(r.out, label) || !strings.Contains(r.out, "THROUGH") || !strings.Contains(r.out, "APP ID") || !strings.Contains(r.out, appID) {
		t.Fatalf("a populated column was lost: %d %s", r.code, r.out)
	}
	h.g.Approvals = nil
	r = h.run("approvals", "list")
	if r.code != 0 || !strings.Contains(r.out, "CONNECTION") {
		t.Fatalf("empty list lost its headings: %d %s", r.code, r.out)
	}
}
