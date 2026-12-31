package verify_test

import (
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

const (
	backgroundRead = "github.issue.get@1"
	ordinaryCall   = ceiling.OpRawHTTP // on the same route, so it draws from the same rate group
)

// backgroundHarness is a harness whose github.issue.get is background work in group, a connection of it with the ceiling
// rate, and a function that sends one request of an op there. Raw requests on no op's route have a group of their own.
func backgroundHarness(t *testing.T, group manifest.RateGroup, rate brokerlocal.Rate) (*harness, string, func(op string) verify.Result) {
	t.Helper()
	h, _ := groupsHarness(t, func(m *manifest.Manifest) {
		m.RateGroups = map[string]manifest.RateGroup{"core": group, "other": {RPS: 1000, Burst: 1000}}
		m.Raw.RateGroup, m.Raw.PrefixRateGroups = "other", nil
		for i := range m.Ops {
			m.Ops[i].RateGroup = "core"
			m.Ops[i].Background = m.Ops[i].ID == "github.issue.get"
		}
	})
	c := brokerlocal.Ceiling{Access: brokerlocal.AccessReadWrite, Ops: []string{"github.*"}, Raw: brokerlocal.TierAllow,
		MCP: brokerlocal.TierDeny, Rate: rate}
	rec, err := h.state.LocalAddConnection(h.ctx, state.LocalConnection{Connector: "github", Major: 1, Ceiling: &c, AllowSharedAccount: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.state.LocalSetCredential(h.ctx, state.Commit{Connection: rec.ID, Slot: "default", Kind: store.KindToken,
		Secret: []byte(h.secret)}); err != nil {
		t.Fatal(err)
	}
	return h, rec.ID, func(op string) verify.Result {
		r := issueGet()
		return h.execHTTP(h.sign(h.gk, h.baseGrant(rec.ID, op, r)), r)
	}
}

// An approved read isn't held for the connection's rate either: a held request takes a token ahead of its time, and calls
// after it would wait behind it.
func TestBackgroundReadIsNotHeldForTheConnection(t *testing.T) {
	h, con, send := backgroundHarness(t, manifest.RateGroup{RPS: 100, Burst: 1000}, brokerlocal.Rate{RPS: 1, Burst: 2, Concurrency: 4})
	for range 2 {
		expectStatus(t, send(ordinaryCall), brokerv1.ExecResult_OK, "")
	}
	req, r := h.heldReq(5*time.Second, 5*time.Second)
	req.Grant = h.sign(h.gk, h.baseGrant(con, backgroundRead, r))
	res := h.exec.Exec(h.ctx, req, r.body)
	expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalRateLimited)
	if ms := res.Frame.GetRetryAfterMs(); ms != 1000 {
		t.Fatalf("retry_after_ms %d, want 1000", ms)
	}
	h.clock.Advance(time.Second)
	expectStatus(t, send(ordinaryCall), brokerv1.ExecResult_OK, "")
	if n := h.out.count(); n != 3 {
		t.Fatalf("%d requests sent, want 3", n)
	}
}
