package e2e

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// TestBrokerManagementModes runs the management modes and locks (27 Broker management modes and locks, ADR-0039)
// with the real binaries and the fakes. A connection fully locked on the broker host takes no credential from the
// admin but still disables, and clearing the lock lets one in again; a ceiling lock shows its maximum; a local
// broker creates nothing from the admin and takes no first credential, but re-authorises a pinned account; a
// confirmed one creates a connector without config only with the owner's passkey confirmation, which the broker
// verifies. The owner's passkey lists the broker that pins it.
func TestBrokerManagementModes(t *testing.T) {
	w := newWorld(t)
	step := func(s string) { t.Logf("=== %s", s) }

	step("install, enrol the owner, join a broker, create two GitHub connections and put a token in one")
	w.initGateway()
	w.startGateway()
	b := newBrowser(t, w)
	b.enrol(w.enrol)
	b.signIn()
	w.owner = b
	h := w.joinBroker(b, "broker-a")
	group := w.brokerGroup(b)
	body := func(label string) map[string]any {
		return map[string]any{"connector": "github", "label": label, "broker_group": group, "scope": "shared", "shortcut": "read-only"}
	}
	var gh, bare connection
	b.must(http.StatusCreated, request{method: "POST", route: "/v1/admin/connections", stepUp: true, body: body("gh")}).decode(t, &gh)
	w.waitConnection(b, gh.ID, "the broker's stored record", func(c connection) bool { return c.StoredCeiling != nil })
	if acct := w.sealCredential(b, gh.ID, h.sas, fakes.GitHubToken); acct == "" {
		t.Fatal("no account pinned")
	}
	b.must(http.StatusCreated, request{method: "POST", route: "/v1/admin/connections", stepUp: true, body: body("bare")}).decode(t, &bare)
	w.waitConnection(b, bare.ID, "the broker's stored record", func(c connection) bool { return c.StoredCeiling != nil })

	step("the owner's passkey lists the broker that pins it")
	var keys struct {
		Items []struct {
			PinnedBy []string `json:"pinned_by"`
		} `json:"items"`
	}
	b.must(http.StatusOK, request{method: "GET", route: "/v1/me/passkeys"}).decode(t, &keys)
	if len(keys.Items) != 1 || !slices.Equal(keys.Items[0].PinnedBy, []string{h.id}) {
		t.Fatalf("passkeys %+v", keys)
	}

	type lockView struct {
		Full bool `json:"full"`
		Max  *struct {
			Access string `json:"access"`
		} `json:"max"`
	}
	lockOf := func(what string, con string, ok func(*lockView) bool) {
		t.Helper()
		waitFor(t, what, 30*time.Second, func() bool {
			var c struct {
				Lock *lockView `json:"lock"`
			}
			b.must(http.StatusOK, request{method: "GET", route: "/v1/connections/{connection}", params: map[string]string{"connection": con}}).decode(t, &c)
			return ok(c.Lock)
		})
	}
	credential := func(con string) resp {
		t.Helper()
		// The target is refused as the credential is, so that nobody types one in vain.
		put := b.call(request{method: "POST", route: "/v1/admin/connections/{connection}/credentials",
			params: map[string]string{"connection": con}, stepUp: true, body: map[string]any{"broker": h.id, "op": "rotate",
				"slot": "default", "sealed": base64.RawURLEncoding.EncodeToString(make([]byte, 128)),
				"number": base64.RawURLEncoding.EncodeToString(make([]byte, 16))}})
		if r := b.call(request{method: "GET", route: "/v1/admin/connections/{connection}/seal-target",
			params: map[string]string{"connection": con}}); r.status != put.status || r.m(t)["refusal"] != put.m(t)["refusal"] {
			t.Fatalf("seal target: %d %s, but the credential: %d %s", r.status, r.body, put.status, put.body)
		}
		return put
	}

	step("the host fully locks the connection: the admin's credential entry is refused, disabling still works")
	h.cmd("", "lock", "set", gh.ID, "--frozen", "--full")
	lockOf("the reported full lock", gh.ID, func(l *lockView) bool { return l != nil && l.Full && l.Max != nil })
	if put := credential(gh.ID); put.status != http.StatusBadRequest || put.m(t)["refusal"] != brokerlocal.CodeCeilingLocked ||
		!strings.Contains(string(put.body), "kelso-broker lock clear "+gh.ID) {
		t.Fatalf("credential on a locked connection: %d %s", put.status, put.body)
	}
	if r := b.call(request{method: "POST", route: "/v1/admin/connections/{connection}/oauth", params: map[string]string{"connection": gh.ID},
		stepUp: true, body: map[string]any{}}); r.status != http.StatusBadRequest || r.m(t)["refusal"] != brokerlocal.CodeCeilingLocked {
		t.Fatalf("OAuth on a locked connection: %d %s", r.status, r.body)
	}
	b.must(http.StatusOK, request{method: "POST", route: "/v1/admin/connections/{connection}/disable", params: map[string]string{"connection": gh.ID}})
	w.waitConnection(b, gh.ID, "disabled", func(c connection) bool { return c.Status == "disabled" })
	var shown struct {
		Mode  string `json:"mode"`
		Locks []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
			Full   bool   `json:"full"`
		} `json:"locks"`
	}
	waitFor(t, "the broker's disabled record", 30*time.Second, func() bool {
		if err := json.Unmarshal([]byte(h.cmd("", "manage", "show")), &shown); err != nil || shown.Mode != brokerlocal.ModeRemote ||
			len(shown.Locks) != 1 || shown.Locks[0].ID != gh.ID || !shown.Locks[0].Full {
			t.Fatalf("manage show %+v: %v", shown, err)
		}
		return shown.Locks[0].Status == brokerlocal.StatusDisabled
	})
	h.cmd("", "connection", "enable", gh.ID) // re-enabling widens: only the host does it
	w.waitConnection(b, gh.ID, "enabled", func(c connection) bool { return c.Status == "active" })

	step("the host clears the lock: the admin's credential entry works again, end to end")
	h.cmd("", "lock", "clear", gh.ID)
	lockOf("the cleared lock", gh.ID, func(l *lockView) bool { return l == nil })
	if acct := w.sealCredential(b, gh.ID, h.sas, fakes.GitHubToken); acct == "" {
		t.Fatal("no account after the lock was cleared")
	}

	step("a read-only lock: the admin shows its maximum")
	h.cmd("", "lock", "set", bare.ID, "--access", "read", "--raw", "deny", "--mcp", "deny")
	lockOf("the reported read-only lock", bare.ID, func(l *lockView) bool { return l != nil && !l.Full && l.Max != nil && l.Max.Access == "read" })

	mode := func(want string) {
		t.Helper()
		waitFor(t, "the reported mode "+want, 30*time.Second, func() bool {
			var page struct {
				Items []struct {
					ID             string  `json:"id"`
					ManagementMode *string `json:"management_mode"`
				} `json:"items"`
			}
			b.must(http.StatusOK, request{method: "GET", route: "/v1/admin/brokers"}).decode(t, &page)
			for _, it := range page.Items {
				if it.ID == h.id {
					return it.ManagementMode != nil && *it.ManagementMode == want
				}
			}
			return false
		})
	}

	step("a local broker: the admin creates nothing and puts no first credential, but re-authorises a pinned account")
	h.cmd("", "manage", "set", "local")
	mode(brokerlocal.ModeLocal)
	if r := b.call(request{method: "POST", route: "/v1/admin/connections", stepUp: true, body: body("gh-2")}); r.status != http.StatusBadRequest ||
		r.m(t)["refusal"] != brokerlocal.CodeModeLocal {
		t.Fatalf("create on a local broker: %d %s", r.status, r.body)
	}
	if put := credential(bare.ID); put.status != http.StatusBadRequest || put.m(t)["refusal"] != brokerlocal.CodeModeLocal {
		t.Fatalf("a first credential on a local broker: %d %s", put.status, put.body)
	}
	if acct := w.sealCredential(b, gh.ID, h.sas, fakes.GitHubToken); acct == "" {
		t.Fatal("re-authorising the pinned account on a local broker")
	}

	step("a confirmed broker: a GitHub connection needs the owner's passkey, which the broker verifies")
	h.cmd("", "manage", "set", "confirmed")
	mode(brokerlocal.ModeConfirmed)
	if r := b.call(request{method: "POST", route: "/v1/admin/connections", stepUp: true, body: body("gh-2")}); r.status != http.StatusBadRequest ||
		r.m(t)["refusal"] != brokerlocal.CodeConfirmationRequired {
		t.Fatalf("an unconfirmed create on a confirmed broker: %d %s", r.status, r.body)
	}
	var conf confirmation
	b.must(http.StatusOK, request{method: "POST", route: "/v1/admin/connections/confirmation", body: body("gh-2")}).decode(t, &conf)
	confirmed := body("gh-2")
	confirmed["confirmation"] = map[string]any{"statement": conf.Statement, "credential": b.assertFor(conf.PublicKey).JSON()}
	var gh2 connection
	b.must(http.StatusCreated, request{method: "POST", route: "/v1/admin/connections", body: confirmed}).decode(t, &gh2)
	if gh2.ID != conf.ConnectionID {
		t.Fatalf("confirmed connection %+v", gh2)
	}
	w.waitConnection(b, gh2.ID, "the broker's stored record", func(c connection) bool { return c.StoredCeiling != nil })

	step("the change log has every management change")
	if log := h.cmd("", "state", "log"); strings.Count(log, brokerlocal.ManagementID) < 5 {
		t.Fatalf("management changes in the log:\n%s", log)
	}
}
