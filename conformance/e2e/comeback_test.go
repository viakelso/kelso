package e2e

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
)

// TestComesBackAfterItsCertificateExpired: somebody switches kelso off for longer than a broker's certificate lives, and
// on again. Nobody does anything else, and a call goes through a connection from before. Once for a broker on a host of its
// own, whose gateway ran on, and once for gateway and broker on one host.
func TestComesBackAfterItsCertificateExpired(t *testing.T) {
	t.Parallel()
	u := newUploadWorld(t)
	u.connect("github", "github", nil, fakes.GitHubToken)
	cli := u.w.newCLI("owner-cli")
	cli.login(u.b)
	ag, _ := cli.newAgent("reader", "--connections", "github", "--ttl", "1h", "--resource", "api")
	call := func(when string) {
		t.Helper()
		r := ag.op("github", "github.issue.list", map[string]any{"owner": "kelso-test", "name": "widgets"})
		if r.status != http.StatusOK {
			t.Fatalf("%s: %d %s", when, r.status, r.body)
		}
	}
	call("before")
	back := func(when string) {
		t.Helper()
		waitFor(t, "the broker to connect: "+when, 60*time.Second, func() bool { return u.w.brokerConnected(u.b, u.h.id) })
		call(when)
	}

	const life = 5 * time.Second
	env := u.w.gwEnv
	// shortLived stops the broker and joins it again at a gateway whose certificates live for a few seconds, then waits until
	// the one it got has expired.
	shortLived := func() {
		t.Helper()
		u.w.stop(u.h.run)
		u.w.gwEnv = append(slices.Clone(env), "KELSO_E2E_BROKER_CERT_LIFE="+life.String())
		u.w.restartGateway()
		tok := u.w.newJoinToken(u.b)
		u.h.cmd("", "join", "--rejoin", "--gateway", tok.GatewayURL, "--token", tok.Token, "--gateway-identity", u.w.gid,
			"--trust-bundle-hash", tok.TrustBundleHash)
		time.Sleep(life + time.Second)
		u.w.gwEnv = env
	}

	shortLived()
	u.w.restartGateway()
	u.h.start()
	back("the broker was off alone")

	shortLived()
	u.w.stop(u.w.gateway)
	u.h.start() // it is up first, and waits for its gateway
	u.w.startGateway()
	back("everything was off")
}
