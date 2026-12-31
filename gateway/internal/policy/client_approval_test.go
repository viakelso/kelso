package policy

import (
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

// Client approvals (docs/design/35-client-approvals.md Policy): kelso_page_only and client_step_up in a rule's
// approvers.

func TestClientApprovalApprovers(t *testing.T) {
	p := mustPolicy(t, `{version: 1, rules: [{id: w, match: {op: {kind: write}}, outcome: ask,
	  approvers: {roles: [admin], client_step_up: [totp, passkey, passkey]}}]}`)
	got := decide(p, desc(op("github.issue.comment.create", "write", 3)))
	if got.Outcome != core.OutcomeAsk || got.Approvers.KelsoPageOnly ||
		!slices.Equal(got.Approvers.ClientStepUp, []string{"passkey", "totp"}) {
		t.Fatalf("client_step_up: %+v", got.Approvers)
	}
	p = mustPolicy(t, `{version: 1, rules: [{id: w, match: {op: {kind: write}}, outcome: ask, approvers: {kelso_page_only: true}}]}`)
	if got := decide(p, desc(op("github.issue.comment.create", "write", 3))); !got.Approvers.KelsoPageOnly {
		t.Fatalf("kelso_page_only: %+v", got.Approvers)
	}
	for _, bad := range []string{`[none]`, `[sms]`, `[]`} {
		src := `{version: 1, rules: [{id: w, match: {op: {kind: write}}, outcome: ask, approvers: {client_step_up: ` + bad + `}}]}`
		if _, _, err := parseNamed([]byte(src)); err == nil {
			t.Errorf("client_step_up %s accepted", bad)
		}
	}
}

// Several asking specs join: kelso_page_only if any sets it, client_step_up the intersection of the lists set, and
// an empty intersection leaves only kelso's page.
func TestJoinClientApproval(t *testing.T) {
	for _, tc := range []struct {
		a, b    core.ApproverSpec
		page    bool
		methods []string
	}{
		{core.ApproverSpec{}, core.ApproverSpec{}, false, nil},
		{core.ApproverSpec{KelsoPageOnly: true}, core.ApproverSpec{}, true, nil},
		{core.ApproverSpec{ClientStepUp: []string{"passkey"}}, core.ApproverSpec{}, false, []string{"passkey"}},
		{core.ApproverSpec{}, core.ApproverSpec{ClientStepUp: []string{"totp", "passkey"}}, false, []string{"passkey", "totp"}},
		{core.ApproverSpec{ClientStepUp: []string{"passkey", "totp"}}, core.ApproverSpec{ClientStepUp: []string{"totp", "password"}}, false, []string{"totp"}},
		{core.ApproverSpec{ClientStepUp: []string{"passkey"}}, core.ApproverSpec{ClientStepUp: []string{"password"}}, true, nil},
	} {
		page, methods := joinClientApproval(tc.a, tc.b)
		if page != tc.page || !slices.Equal(methods, tc.methods) {
			t.Errorf("join(%+v, %+v) = %v %v, want %v %v", tc.a, tc.b, page, methods, tc.page, tc.methods)
		}
	}
}

// Dropping kelso_page_only, dropping client_step_up or adding a method to it widens; setting either, or taking a
// method away, narrows.
func TestClientApprovalWidening(t *testing.T) {
	base := `
version: 1
rules:
  - { id: w, match: { op: { kind: write } }, outcome: ask, approvers: { roles: [admin], APPROVERS } }
`
	doc := func(approvers string) *Document {
		t.Helper()
		d, err := documentNamed([]byte(strings.Replace(base, "APPROVERS", approvers, 1)))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	none, page := doc("min: 1"), doc("kelso_page_only: true")
	strong, two := doc("client_step_up: [passkey]"), doc("client_step_up: [passkey, totp]")
	for _, tc := range []struct {
		name       string
		prev, next *Document
		want       bool
	}{
		{"set kelso_page_only", none, page, false},
		{"drop kelso_page_only", page, none, true},
		{"set client_step_up", none, strong, false},
		{"drop client_step_up", strong, none, true},
		{"add a method", strong, two, true},
		{"take a method away", two, strong, false},
		{"step-up list to page only", strong, page, false},
		{"page only to a step-up list", page, strong, true},
	} {
		if got := IsWidening(tc.prev, tc.next); got != tc.want {
			t.Errorf("%s: IsWidening = %v, want %v: %v", tc.name, got, tc.want, WideningReasons(tc.prev, tc.next))
		}
	}
}
