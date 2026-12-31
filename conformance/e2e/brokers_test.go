package e2e

import (
	"encoding/base64"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/sas"
)

// brokerHost is one broker installation: its state directory and, while it runs, the `kelso-broker run` process.
type brokerHost struct {
	w   *world
	dir string
	id  string
	sas string
	run *proc
}

func (h *brokerHost) env() []string {
	services := h.w.front.ServicesEnv()
	if len(h.w.services) > 0 {
		services += "," + strings.Join(h.w.services, ",")
	}
	return append(h.w.baseEnv(h.dir), "KELSO_BROKER_HOME="+h.dir, "KELSO_E2E_SERVICES="+services)
}

// cmd runs a broker command to completion (it reaches the running broker over its control socket).
func (h *brokerHost) cmd(stdin string, args ...string) string {
	h.w.t.Helper()
	return h.w.mustRun("kelso-broker "+strings.Join(args, " "), h.env(), stdin, bins.broker, args...)
}

var (
	reBrokerID = regexp.MustCompile(`Broker:?\s+(brk_[a-z0-9]+)`)
	reSAS      = regexp.MustCompile(`SAS:?\s+([0-9A-Z]{5}(?:-[0-9A-Z]{5}){3})`)
)

// brokerGroup returns the id of the first broker group, creating one when there is none.
func (w *world) brokerGroup(b *browser) string {
	w.t.Helper()
	var page struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	b.must(http.StatusOK, request{method: "GET", route: "/v1/admin/broker-groups"}).decode(w.t, &page)
	if len(page.Items) > 0 {
		return page.Items[0].ID
	}
	var g struct {
		ID string `json:"id"`
	}
	b.must(http.StatusCreated, request{method: "POST", route: "/v1/admin/broker-groups",
		body: map[string]any{"name": "default"}}).decode(w.t, &g)
	return g.ID
}

// joinToken is what the admin page shows for a new broker: the join token and the command to run on the host.
type joinToken struct {
	ID              string `json:"id"`
	Token           string `json:"token"`
	GatewayURL      string `json:"gateway_url"`
	GatewayIdentity string `json:"gateway_identity"`
	TrustBundleHash string `json:"trust_bundle_hash"`
	Command         string `json:"command"`
}

// newJoinToken creates a join token in the admin (passkey step-up) and checks that it names this gateway's identity.
func (w *world) newJoinToken(b *browser) joinToken {
	w.t.Helper()
	var tok joinToken
	b.must(http.StatusCreated, request{method: "POST", route: "/v1/admin/broker-groups/{group}/join-tokens",
		params: map[string]string{"group": w.brokerGroup(b)}, body: map[string]any{"ttl": "10m"}, stepUp: true}).decode(w.t, &tok)
	gid, err := base64.RawURLEncoding.DecodeString(tok.GatewayIdentity)
	if err != nil {
		w.t.Fatalf("join token gateway_identity: %v", err)
	}
	if got := gatewayid.Fingerprint(gid); got != w.gid {
		w.t.Fatalf("join token names gateway identity %s, init printed %s", got, w.gid)
	}
	return tok
}

// joinBroker enrols a new broker host: a join token from the admin, `kelso-broker join` (which prints the SAS and
// waits), the admin compares the SAS and approves, then `kelso-broker run`. flags are more flags of the join.
func (w *world) joinBroker(b *browser, name string, flags ...string) *brokerHost {
	w.t.Helper()
	h := &brokerHost{w: w, dir: filepath.Join(w.dir, name)}
	if err := os.MkdirAll(h.dir, 0o700); err != nil {
		w.t.Fatal(err)
	}
	tok := w.newJoinToken(b)
	join := w.start("kelso-broker join ("+name+")", h.env(), nil, bins.broker, append([]string{"join", "--gateway", tok.GatewayURL,
		"--token", tok.Token, "--gateway-identity", w.gid, "--trust-bundle-hash", tok.TrustBundleHash}, flags...)...)
	w.approveJoin(b, h, tok, join)
	<-join.Done
	if join.Err != nil {
		w.t.Fatalf("join: %v\n%s", join.Err, join.Out.String())
	}
	h.start()
	waitFor(w.t, "the broker to connect", 30*time.Second, func() bool { return w.brokerConnected(b, h.id) })
	return h
}

// approveJoin reads the broker id and SAS a joining host prints (p), has the admin page compare the SAS with the
// one it recomputes from the broker's raw keys (never the gateway's string), and approves with a passkey step-up.
func (w *world) approveJoin(b *browser, h *brokerHost, tok joinToken, p *proc) {
	w.t.Helper()
	w.checkSAS(b, h, tok, p)
	b.must(http.StatusOK, request{method: "POST", route: "/v1/admin/brokers/{broker}/approve",
		params: map[string]string{"broker": h.id}, body: map[string]any{"sas": h.sas}, stepUp: true})
	w.waitOutput(p, regexp.MustCompile(`(Joined workspace)`), 30*time.Second)
}

// installerApproves waits until the installer (p) has approved the broker it started, with that broker's own SAS and
// once the owner was enrolled: nobody opens the admin page for it.
func (w *world) installerApproves(b *browser, h *brokerHost, tok joinToken, p *proc) {
	w.t.Helper()
	w.checkSAS(b, h, tok, p)
	if id := w.waitOutput(p, regexp.MustCompile(`Approved broker (brk_[a-z0-9]+) in group default\.`), 60*time.Second); id != h.id {
		w.t.Fatalf("the installer approved %s, its broker is %s", id, h.id)
	}
	w.waitOutput(p, regexp.MustCompile(`(Joined workspace)`), 60*time.Second)
}

// checkSAS reads the broker id and SAS a joining host prints and compares the SAS with the one it recomputes from the
// broker's raw keys at the gateway.
func (w *world) checkSAS(b *browser, h *brokerHost, tok joinToken, p *proc) {
	w.t.Helper()
	h.id = w.waitOutput(p, reBrokerID, 60*time.Second)
	h.sas = w.waitOutput(p, reSAS, 30*time.Second)
	var brk struct {
		ID          string `json:"id"`
		IdentityPub string `json:"identity_pub"`
		SealingPub  string `json:"sealing_pub"`
		JoinGID     string `json:"join_gid"`
		JoinTokenID string `json:"join_token_id"`
	}
	waitFor(w.t, "the pending broker", 30*time.Second, func() bool {
		r := b.call(request{method: "GET", route: "/v1/admin/brokers/{broker}", params: map[string]string{"broker": h.id}})
		if r.status != http.StatusOK {
			return false
		}
		r.decode(w.t, &brk)
		return true
	})
	dec := func(s string) []byte {
		v, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			w.t.Fatalf("broker key: %v", err)
		}
		return v
	}
	if brk.JoinGID != tok.GatewayIdentity || brk.JoinTokenID != tok.ID {
		w.t.Fatalf("broker joined under gid %s / token %s, want the token's %s / %s", brk.JoinGID, brk.JoinTokenID,
			tok.GatewayIdentity, tok.ID)
	}
	mine, err := sas.Derive(dec(brk.IdentityPub), dec(brk.SealingPub), dec(brk.JoinGID), brk.JoinTokenID)
	if err != nil {
		w.t.Fatal(err)
	}
	if mine != h.sas {
		w.t.Fatalf("SAS from the broker's keys %s != the host's %s", mine, h.sas)
	}
}

// brokerConnected reports whether the gateway sees the broker's tunnel.
func (w *world) brokerConnected(b *browser, id string) bool {
	var brk struct {
		Connected bool   `json:"connected"`
		Status    string `json:"status"`
	}
	r := b.call(request{method: "GET", route: "/v1/admin/brokers/{broker}", params: map[string]string{"broker": id}})
	if r.status != http.StatusOK {
		return false
	}
	r.decode(w.t, &brk)
	return brk.Connected
}

// start runs `kelso-broker run`.
func (h *brokerHost) start() {
	h.run = h.w.start("kelso-broker run ("+filepath.Base(h.dir)+")", h.env(), nil, bins.broker, "run")
}

// restart stops the broker (SIGTERM) and starts it again.
func (h *brokerHost) restart() {
	h.w.stop(h.run)
	h.start()
}
