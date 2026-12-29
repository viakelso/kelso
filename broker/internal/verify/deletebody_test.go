package verify_test

import (
	"bytes"
	"net/http"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/grant"
)

// TestDeleteBody (and the raw read tier's body check): a DELETE route that declares delete_body (github.issue.assignee.remove in the fakes' manifest)
// carries its JSON body; the grant's request hash binds that body, so the same request with other logins is
// refused (step 7), and a body on a DELETE route without delete_body (github.repo.delete) is refused at step 8 even
// when the grant hashes it.
func TestDeleteBody(t *testing.T) {
	h := newHarness(t)
	unassign := func(body string) httpReq {
		return httpReq{method: http.MethodDelete, url: "https://api.github.com/repos/acme/app/issues/1/assignees",
			header: http.Header{"Content-Type": {"application/json"}}, body: []byte(body)}
	}
	var sent []byte
	h.out.answer = func(c verify.Call, _ []byte) (*verify.Response, error) {
		sent = bytes.Clone(c.Body)
		return &verify.Response{Status: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: []byte(`{"id":1}`)}, nil
	}
	r := unassign(`{"assignees":["octo"]}`)
	g := h.baseGrant(h.con, "github.issue.assignee.remove@1", r)
	expectStatus(t, h.execHTTP(h.sign(h.gk, g), r), brokerv1.ExecResult_OK, "")
	if string(sent) != `{"assignees":["octo"]}` {
		t.Fatalf("the service got body %q", sent)
	}

	// The grant pins the logins: another body under the same grant is a mismatch, and nothing is sent.
	n := h.out.count()
	g2 := h.baseGrant(h.con, "github.issue.assignee.remove@1", r)
	expectStatus(t, h.execHTTP(h.sign(h.gk, g2), unassign(`{"assignees":["octo","other"]}`)), brokerv1.ExecResult_REFUSED,
		grant.RefusalRequestMismatch)

	// Other DELETE routes still refuse a body, even one the grant hashes.
	del := httpReq{method: http.MethodDelete, url: "https://api.github.com/repos/acme/app",
		header: http.Header{"Content-Type": {"application/json"}}, body: []byte(`{}`)}
	g3 := h.baseGrant(h.con, "github.repo.delete@1", del)
	g3.Cls.Eff = []grant.Effect{grant.EffectDestructive, grant.EffectIrreversible}
	g3.Cls.Crit = true
	expectStatus(t, h.execHTTP(h.sign(h.gk, g3), del), brokerv1.ExecResult_REFUSED, grant.RefusalRouteMismatch)
	// The same grant class without a body passes step 8: the refusal above is the body's.
	del.body, del.header = nil, nil
	g4 := h.baseGrant(h.con, "github.repo.delete@1", del)
	g4.Cls = g3.Cls
	expectStatus(t, h.execHTTP(h.sign(h.gk, g4), del), brokerv1.ExecResult_OK, "")
	n++
	if h.out.count() != n {
		t.Fatalf("a refused request was sent: %d calls, want %d", h.out.count(), n)
	}

	// The raw read tier carries no body either: a raw GET with one is refused, the same GET without one passes.
	raw := httpReq{method: http.MethodGet, url: "https://api.github.com/repos/acme/app",
		header: http.Header{"Content-Type": {"application/json"}}, body: []byte(`{"x":1}`)}
	expectStatus(t, h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, "http.raw", raw)), raw), brokerv1.ExecResult_REFUSED,
		grant.RefusalRouteMismatch)
	raw.body, raw.header = nil, nil
	expectStatus(t, h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, "http.raw", raw)), raw), brokerv1.ExecResult_OK, "")
}
