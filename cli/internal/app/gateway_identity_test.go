package app

import (
	"encoding/base64"
	"strings"
	"testing"

	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/gatewayid"
)

// putWith runs a credential put for the test connection; sasArg "" relies on the pin.
func (h *harness) putWith(sasArg string) result {
	h.t.Helper()
	args := []string{"connections", "credential", "github-org"}
	if sasArg != "" {
		args = append(args, "--sas", sasArg)
	}
	return h.runIn(canary.New("credential")+"\n", args...)
}

// TestTLSKeyRotationKeepsPinsAndSAS (GI acceptance): the gateway's TLS key changes between connections; with the
// key signed into the binding, every command keeps working, the gateway and broker pins stay, and the SAS the broker
// printed still verifies (it covers the identity, not the TLS key).
func TestTLSKeyRotationKeepsPinsAndSAS(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	withConnection(h.g)
	b := newBroker(t, h.g)
	h.g.SealTarget = b.target
	want := sasFor(t, b)
	if r := h.putWith(want); r.code != 0 {
		t.Fatalf("first put: %d %s", r.code, r.err)
	}
	identity, pins := h.cfg().GatewayIdentity, len(h.cfg().Pins)
	for i := range 3 {
		h.g.RotateTLSKey(true)
		before := h.g.Discoveries()
		if r := h.run("whoami"); r.code != 0 || strings.Contains(r.err, "warning") {
			t.Fatalf("rotation %d: whoami %d %s", i, r.code, r.err)
		}
		if h.g.Discoveries() == before {
			t.Fatal("the new connection was not checked against the binding")
		}
		if r := h.putWith(want); r.code != 0 {
			t.Fatalf("rotation %d: SAS no longer verifies: %d %s", i, r.code, r.err)
		}
		if r := h.putWith(""); r.code != 0 {
			t.Fatalf("rotation %d: pin no longer verifies: %d %s", i, r.code, r.err)
		}
	}
	if cfg := h.cfg(); cfg.GatewayIdentity != identity || len(cfg.Pins) != pins || pins != 1 {
		t.Fatalf("pins changed: %+v", cfg)
	}
}

// TestIdentityRotationThroughChain: a new identity key signed by the pinned one is accepted and re-pinned; brokers
// that joined under the old identity keep verifying (join_gid is an ancestor on the chain).
func TestIdentityRotationThroughChain(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	withConnection(h.g)
	b := newBroker(t, h.g) // joined under the first identity
	h.g.SealTarget = b.target
	if r := h.putWith(sasFor(t, b)); r.code != 0 {
		t.Fatalf("put: %d %s", r.code, r.err)
	}
	old := h.g.Fingerprint()
	h.g.RotateIdentity(true)
	h.g.RotateIdentity(true)
	r := h.run("whoami")
	if r.code != 0 || !strings.Contains(r.err, old) || !strings.Contains(r.err, h.g.Fingerprint()) {
		t.Fatalf("whoami after a chained rotation: %d %s", r.code, r.err)
	}
	if cfg := h.cfg(); cfg.GatewayIdentity != h.g.Fingerprint() || len(cfg.Pins) != 1 {
		t.Fatalf("not re-pinned: %+v", cfg)
	}
	// The pinned broker, joined under the old identity: still verifies.
	if r := h.putWith(""); r.code != 0 {
		t.Fatalf("pinned broker after rotation: %d %s", r.code, r.err)
	}
	// A new broker that joined under the old identity: its SAS verifies through the chain.
	c := brokerWith(newBroker(t, h.g).id, newBroker(t, h.g).sealing, mustGID(t, old))
	h.g.SealTarget = c.target
	if r := h.putWith(sasFor(t, c)); r.code != 0 {
		t.Fatalf("broker joined under an ancestor: %d %s", r.code, r.err)
	}
	// A broker that joined an unrelated gateway identity: refused, whatever string the operator typed.
	x := brokerWith(newBroker(t, h.g).id, newBroker(t, h.g).sealing, make([]byte, 32))
	h.g.SealTarget = x.target
	if r := h.putWith(sasFor(t, x)); r.code != 4 || r.errJSON(t)["code"] != "broker_mismatch" {
		t.Fatalf("broker of another gateway: %d %s", r.code, r.err)
	}
}

// TestExplicitRepinRechecksBrokers: after the user re-pins an identity no chain links (old key possibly
// compromised), broker pins are kept but a broker that joined under the old identity is refused at its next use.
func TestExplicitRepinRechecksBrokers(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	withConnection(h.g)
	b := newBroker(t, h.g)
	h.g.SealTarget = b.target
	if r := h.putWith(sasFor(t, b)); r.code != 0 {
		t.Fatalf("put: %d %s", r.code, r.err)
	}
	h.g.RotateIdentity(false)
	if r := h.run("gateway", "repin", "--expect", h.g.Fingerprint()); r.code != 0 {
		t.Fatalf("repin: %d %s", r.code, r.err)
	}
	if len(h.cfg().Pins) != 1 {
		t.Fatal("broker pins dropped")
	}
	if r := h.putWith(""); r.code != 4 || r.errJSON(t)["code"] != "broker_mismatch" {
		t.Fatalf("broker joined under the replaced identity: %d %s", r.code, r.err)
	}
	// A broker that re-joined under the new identity verifies with its new string.
	n := newBroker(t, h.g)
	h.g.SealTarget = n.target
	if r := h.putWith(sasFor(t, n)); r.code != 0 {
		t.Fatalf("re-joined broker: %d %s", r.code, r.err)
	}
}

func TestJoinTokenCarriesTheVerifiedIdentity(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	r := h.run("brokers", "join-token", "default", "--ttl", "15m")
	if r.code != 0 {
		t.Fatalf("join-token: %d %s", r.code, r.err)
	}
	if m := r.json(t); m["gateway_identity"] != base64.RawURLEncoding.EncodeToString(h.g.GID()) || !strings.Contains(m["command"].(string), "kelso-broker join") {
		t.Fatalf("%v", m)
	}
	if !strings.Contains(r.err, h.g.Fingerprint()) {
		t.Fatalf("the fingerprint the broker will pin is not shown:\n%s", r.err)
	}
	if r := h.run("brokers", "join-token", "default", "--ttl", "2h"); r.code != 2 {
		t.Fatalf("ttl over 1h: %d", r.code)
	}
	// A gateway that hands out tokens for another identity: refused, and the token is not printed.
	h.g.JoinTokenGID = make([]byte, 32)
	r = h.run("brokers", "join-token", "default")
	if r.code != 4 || r.errJSON(t)["code"] != "gateway_identity_changed" || strings.Contains(r.out, "kelso_join_") {
		t.Fatalf("mismatched token: %d %s %s", r.code, r.out, r.err)
	}
}

func mustGID(t *testing.T, fp string) []byte {
	t.Helper()
	g, err := gatewayid.ParseFingerprint(fp)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// TestPrePinUpgraded: a broker pin saved before ADR-0025 (no join_gid or join token id) gains both at its next
// verified use, and the keys it pinned stay.
func TestPrePinUpgraded(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	withConnection(h.g)
	b := newBroker(t, h.g)
	h.g.SealTarget = b.target
	if r := h.putWith(sasFor(t, b)); r.code != 0 {
		t.Fatalf("first put: %d %s", r.code, r.err)
	}
	st := config.Store{Dir: h.dir}
	cfg := h.cfg()
	full := cfg.Pins[b.target.Broker]
	if full.JoinGID == "" || full.JoinTokenID == "" {
		t.Fatalf("new pin without join fields: %+v", full)
	}
	old := full
	old.JoinGID, old.JoinTokenID = "", ""
	cfg.Pins[b.target.Broker] = old
	if err := st.Save(cfg); err != nil {
		t.Fatal(err)
	}
	if r := h.putWith(""); r.code != 0 {
		t.Fatalf("put with the old pin: %d %s", r.code, r.err)
	}
	if got := h.cfg().Pins[b.target.Broker]; got != full {
		t.Fatalf("pin %+v, want %+v", got, full)
	}
}
