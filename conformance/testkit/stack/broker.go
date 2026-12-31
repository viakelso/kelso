package stack

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/sas"
	"viakelso.com/kelso/sdk/go/api"
	"viakelso.com/kelso/sdk/go/seal"
)

// Admin is what the broker and connection helpers need of an installation: the owner's signed-in browser, the
// gateway identity init printed, and a way to start and run processes with the installation's environment.
type Admin struct {
	Owner *Browser
	GID   string // kelso-gw:…
	// Env returns the environment of a process whose HOME is home.
	Env func(home string) []string
	// Start starts a tracked long-running process.
	Start func(name string, env []string, bin string, args ...string) (*Proc, error)
}

// BrokerHost is one broker installation: its state directory and, while it runs, the `kelso-broker run` process.
type BrokerHost struct {
	Dir      string
	ID       string
	SAS      string
	Bin      string
	Services string // KELSO_E2E_SERVICES
	Run      *Proc

	a *Admin
}

// Env is the broker host's process environment.
func (h *BrokerHost) Env() []string {
	return append(h.a.Env(h.Dir), "KELSO_BROKER_HOME="+h.Dir, "KELSO_E2E_SERVICES="+h.Services)
}

// Cmd runs a broker command to completion (it reaches the running broker over its control socket) and returns its
// stdout. stdin carries secrets; they are never part of an error.
func (h *BrokerHost) Cmd(ctx context.Context, stdin string, args ...string) (string, error) {
	r := Run(ctx, h.Env(), stdin, h.Bin, args...)
	if r.Err != nil {
		return r.Stdout, fmt.Errorf("kelso-broker %s: %w\n%s", strings.Join(args, " "), r.Err, Tail(r.Stderr, 2000))
	}
	return r.Stdout, nil
}

// StartRun runs `kelso-broker run`.
func (h *BrokerHost) StartRun() error {
	p, err := h.a.Start("kelso-broker run ("+filepath.Base(h.Dir)+")", h.Env(), h.Bin, "run")
	if err != nil {
		return err
	}
	h.Run = p
	return nil
}

var (
	reBrokerID = regexp.MustCompile(`Broker:\s+(brk_[a-z0-9]+)`)
	reSAS      = regexp.MustCompile(`SAS:\s+([0-9A-Z]{5}(?:-[0-9A-Z]{5}){3})`)
)

// BrokerGroup returns the id of the first broker group, creating one when there is none.
func (a *Admin) BrokerGroup() (string, error) {
	var page struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	r, err := a.Owner.Must(http.StatusOK, Request{Method: "GET", Route: "/v1/admin/broker-groups"})
	if err != nil {
		return "", err
	}
	if err := r.Decode(&page); err != nil {
		return "", err
	}
	if len(page.Items) > 0 {
		return page.Items[0].ID, nil
	}
	var g struct {
		ID string `json:"id"`
	}
	r, err = a.Owner.Must(http.StatusCreated, Request{Method: "POST", Route: "/v1/admin/broker-groups",
		Body: map[string]any{"name": "default"}})
	if err != nil {
		return "", err
	}
	if err := r.Decode(&g); err != nil {
		return "", err
	}
	return g.ID, nil
}

// JoinToken is what the admin page shows for a new broker: the join token and the command to run on the host.
type JoinToken struct {
	ID              string `json:"id"`
	Token           string `json:"token"`
	GatewayURL      string `json:"gateway_url"`
	GatewayIdentity string `json:"gateway_identity"`
	TrustBundleHash string `json:"trust_bundle_hash"`
	Command         string `json:"command"`
}

// NewJoinToken creates a join token in the admin (passkey step-up) and checks that it names this gateway's identity.
func (a *Admin) NewJoinToken() (JoinToken, error) {
	var tok JoinToken
	g, err := a.BrokerGroup()
	if err != nil {
		return tok, err
	}
	r, err := a.Owner.Must(http.StatusCreated, Request{Method: "POST", Route: "/v1/admin/broker-groups/{group}/join-tokens",
		Params: map[string]string{"group": g}, Body: map[string]any{"ttl": "10m"}, StepUp: true})
	if err != nil {
		return tok, err
	}
	if err := r.Decode(&tok); err != nil {
		return tok, err
	}
	gid, err := base64.RawURLEncoding.DecodeString(tok.GatewayIdentity)
	if err != nil {
		return tok, fmt.Errorf("join token gateway_identity: %w", err)
	}
	if got := gatewayid.Fingerprint(gid); got != a.GID {
		return tok, fmt.Errorf("join token names gateway identity %s, init printed %s", got, a.GID)
	}
	return tok, nil
}

// JoinBroker enrols a new broker host in dir: a join token from the admin, `kelso-broker join` (which prints the
// SAS and waits), the admin compares the SAS and approves, then `kelso-broker run`, until the gateway sees it.
func (a *Admin) JoinBroker(dir, bin, services string) (*BrokerHost, error) {
	h := &BrokerHost{a: a, Dir: dir, Bin: bin, Services: services}
	if err := os.MkdirAll(h.Dir, 0o700); err != nil {
		return nil, err
	}
	tok, err := a.NewJoinToken()
	if err != nil {
		return nil, err
	}
	join, err := a.Start("kelso-broker join ("+filepath.Base(dir)+")", h.Env(), bin, "join", "--gateway", tok.GatewayURL,
		"--token", tok.Token, "--gateway-identity", a.GID, "--trust-bundle-hash", tok.TrustBundleHash)
	if err != nil {
		return nil, err
	}
	if err := a.ApproveJoin(h, tok, join); err != nil {
		join.Stop(5 * time.Second)
		return nil, err
	}
	<-join.Done
	if join.Err != nil {
		return nil, fmt.Errorf("join: %w\n%s", join.Err, Tail(join.Out.String(), 4000))
	}
	if err := h.StartRun(); err != nil {
		return nil, err
	}
	return h, WaitFor("the broker to connect", 30*time.Second, func() (bool, error) { return a.BrokerConnected(h.ID), nil })
}

// ApproveJoin reads the broker id and SAS a joining host prints (p), has the admin page compare the SAS with the
// one it recomputes from the broker's raw keys (never the gateway's string), and approves with a passkey step-up.
func (a *Admin) ApproveJoin(h *BrokerHost, tok JoinToken, p *Proc) error {
	var err error
	if h.ID, err = p.WaitOutput(reBrokerID, 60*time.Second); err != nil {
		return err
	}
	if h.SAS, err = p.WaitOutput(reSAS, 30*time.Second); err != nil {
		return err
	}
	var brk struct {
		ID          string `json:"id"`
		IdentityPub string `json:"identity_pub"`
		SealingPub  string `json:"sealing_pub"`
		JoinGID     string `json:"join_gid"`
		JoinTokenID string `json:"join_token_id"`
	}
	err = WaitFor("the pending broker", 30*time.Second, func() (bool, error) {
		r, err := a.Owner.Call(Request{Method: "GET", Route: "/v1/admin/brokers/{broker}", Params: map[string]string{"broker": h.ID}})
		if err != nil || r.Status != http.StatusOK {
			return false, err
		}
		return true, r.Decode(&brk)
	})
	if err != nil {
		return err
	}
	var keys [3][]byte
	for i, s := range []string{brk.IdentityPub, brk.SealingPub, brk.JoinGID} {
		if keys[i], err = base64.RawURLEncoding.DecodeString(s); err != nil {
			return fmt.Errorf("broker key: %w", err)
		}
	}
	if brk.JoinGID != tok.GatewayIdentity || brk.JoinTokenID != tok.ID {
		return fmt.Errorf("broker joined under gid %s / token %s, want the token's %s / %s", brk.JoinGID, brk.JoinTokenID,
			tok.GatewayIdentity, tok.ID)
	}
	mine, err := sas.Derive(keys[0], keys[1], keys[2], brk.JoinTokenID)
	if err != nil {
		return err
	}
	if mine != h.SAS {
		return fmt.Errorf("SAS from the broker's keys %s != the host's %s", mine, h.SAS)
	}
	if _, err := a.Owner.Must(http.StatusOK, Request{Method: "POST", Route: "/v1/admin/brokers/{broker}/approve",
		Params: map[string]string{"broker": h.ID}, Body: map[string]any{"sas": h.SAS}, StepUp: true}); err != nil {
		return err
	}
	_, err = p.WaitOutput(regexp.MustCompile(`(Joined workspace)`), 30*time.Second)
	return err
}

// BrokerConnected reports whether the gateway sees the broker's tunnel.
func (a *Admin) BrokerConnected(id string) bool {
	var brk struct {
		Connected bool `json:"connected"`
	}
	r, err := a.Owner.Call(Request{Method: "GET", Route: "/v1/admin/brokers/{broker}", Params: map[string]string{"broker": id}})
	if err != nil || r.Status != http.StatusOK || r.Decode(&brk) != nil {
		return false
	}
	return brk.Connected
}

// Connection is the gateway's view of a connection (the fields the stack and the tests read).
type Connection struct {
	ID            string   `json:"id"`
	Connector     string   `json:"connector"`
	Label         string   `json:"label"`
	Status        string   `json:"status"`
	Origin        string   `json:"origin"`
	AccountID     *string  `json:"account_id"`
	AppClientID   *string  `json:"app_client_id"`
	AccountLabel  *string  `json:"account_label"`
	AdoptedAt     *string  `json:"adopted_at"`
	StoredCeiling *Ceiling `json:"stored_ceiling"`
	RecordDigest  *string  `json:"record_digest"`
}

// Ceiling is a connection's ceiling.
type Ceiling struct {
	Access string   `json:"access"`
	Ops    []string `json:"ops"`
	Raw    string   `json:"raw"`
	MCP    string   `json:"mcp"`
	Rate   struct {
		RPS         int `json:"rps"`
		Burst       int `json:"burst"`
		Concurrency int `json:"concurrency"`
	} `json:"rate"`
}

// ReadWriteCeiling is every op, no raw HTTP or MCP, with room for watches.
func ReadWriteCeiling() Ceiling {
	c := Ceiling{Access: "read_write", Ops: []string{"*"}, Raw: "deny", MCP: "deny"}
	c.Rate.RPS, c.Rate.Burst, c.Rate.Concurrency = 10, 20, 4
	return c
}

// GetConnection returns the admin view of a connection.
func (a *Admin) GetConnection(id string) (Connection, bool, error) {
	var c Connection
	r, err := a.Owner.Call(Request{Method: "GET", Route: "/v1/connections/{connection}", Params: map[string]string{"connection": id}})
	if err != nil || r.Status != http.StatusOK {
		return c, false, err
	}
	if err := r.Decode(&c); err != nil {
		return c, false, err
	}
	return c, true, nil
}

// WaitConnection polls the gateway's view of a connection until ok holds.
func (a *Admin) WaitConnection(id, what string, ok func(Connection) bool) (Connection, error) {
	var c Connection
	err := WaitFor(id+": "+what, 30*time.Second, func() (bool, error) {
		var found bool
		var err error
		c, found, err = a.GetConnection(id)
		return found && ok(c), err
	})
	return c, err
}

// AllowSharedPersonAccounts turns the workspace's shared_person_accounts setting on (passkey step-up), so a shared
// connection may hold a person's token.
func (a *Admin) AllowSharedPersonAccounts() error {
	_, err := a.Owner.Must(http.StatusOK, Request{Method: "POST", Route: "/v1/admin/workspace-settings", StepUp: true,
		Body: map[string]any{"shared_person_accounts": true}})
	return err
}

// Adopt adopts a connection a broker's local operator created (passkey step-up); its ceiling stays as stored.
// It names the broker record shown (record_digest), as the admin page does.
func (a *Admin) Adopt(id, label, preset string) (Connection, error) {
	shown, err := a.WaitConnection(id, "its broker record", func(c Connection) bool { return c.RecordDigest != nil })
	if err != nil {
		return Connection{}, err
	}
	if _, err := a.Owner.Must(http.StatusOK, Request{Method: "POST", Route: "/v1/admin/connections/{connection}/adopt",
		Params: map[string]string{"connection": id}, StepUp: true,
		Body: map[string]any{"label": label, "scope": "shared", "shortcut": preset, "record": *shown.RecordDigest}}); err != nil {
		return Connection{}, err
	}
	return a.WaitConnection(id, "adoption", func(c Connection) bool { return c.AdoptedAt != nil })
}

// CreateAtGateway creates a connection in the admin (passkey step-up). The broker group's broker stores the record
// and reports it back; until then the connection has no holder.
func (a *Admin) CreateAtGateway(connector, label, preset string) (Connection, error) {
	g, err := a.BrokerGroup()
	if err != nil {
		return Connection{}, err
	}
	var c Connection
	r, err := a.Owner.Must(http.StatusCreated, Request{Method: "POST", Route: "/v1/admin/connections", StepUp: true,
		Body: map[string]any{"connector": connector, "label": label, "broker_group": g, "scope": "shared", "shortcut": preset}})
	if err != nil {
		return c, err
	}
	if err := r.Decode(&c); err != nil {
		return c, err
	}
	return a.WaitConnection(c.ID, "the broker's stored record", func(c Connection) bool { return c.StoredCeiling != nil })
}

// CredentialMetadata is what the gateway returns for a credential it forwarded.
type CredentialMetadata struct {
	AccountID string `json:"account_id"`
	ClientID  string `json:"client_id"`
}

// SealTo puts a credential the way the web admin does: it fetches the seal target, checks it against the gateway
// identity this client pinned and the SAS the broker host printed (recomputed from the raw keys), seals the secret
// to the broker's key with HPKE, and sends only the ciphertext, with a passkey step-up bound to it.
func (a *Admin) SealTo(con, brokerSAS, slot string, sealFn func(*seal.Target) ([]byte, error), secret string) (CredentialMetadata, error) {
	var md CredentialMetadata
	var target api.SealTarget
	r, err := a.Owner.Must(http.StatusOK, Request{Method: "GET", Route: "/v1/admin/connections/{connection}/seal-target",
		Params: map[string]string{"connection": con}, Query: url.Values{"slot": {slot}}})
	if err != nil {
		return md, err
	}
	if err := r.Decode(&target); err != nil {
		return md, err
	}
	var disc api.Discovery
	if r, err = a.Owner.Must(http.StatusOK, Request{Method: "GET", Route: "/.well-known/kelso"}); err != nil {
		return md, err
	}
	if err := r.Decode(&disc); err != nil {
		return md, err
	}
	pinned, err := gatewayid.ParseFingerprint(a.GID)
	if err != nil {
		return md, err
	}
	if disc.GatewayIdentityPub == nil {
		return md, fmt.Errorf("discovery without the gateway identity key")
	}
	pub, err := base64.RawURLEncoding.DecodeString(string(*disc.GatewayIdentityPub))
	if err != nil || !gatewayid.EqualGID(gatewayid.GID(pub), pinned) {
		return md, fmt.Errorf("discovery names another gateway identity than %s", a.GID)
	}
	t, err := seal.Default.Verify(target, seal.Gateway{Pinned: pinned, IdentityPub: pub}, con, brokerSAS, nil)
	if err != nil {
		return md, fmt.Errorf("seal target: %w", err)
	}
	blob, err := sealFn(t)
	if err != nil {
		return md, err
	}
	if strings.Contains(string(blob), secret) {
		return md, fmt.Errorf("the sealed blob contains the secret")
	}
	r, err = a.Owner.Must(http.StatusOK, Request{Method: "POST", Route: "/v1/admin/connections/{connection}/credentials",
		Params: map[string]string{"connection": con}, StepUp: true, Body: map[string]any{
			"broker": t.Broker, "op": "put", "slot": slot, "sealed": base64.RawURLEncoding.EncodeToString(blob),
			"number": base64.RawURLEncoding.EncodeToString(t.Number)}})
	if err != nil {
		return md, err
	}
	err = r.Decode(&md)
	return md, err
}

// AddAtBroker creates a connection on the broker host with a token credential, the way a local operator does: the
// secret goes to the broker on stdin and never passes through a page; the operator sets a read_write ceiling; the
// owner then adopts it in the browser with preset.
func (a *Admin) AddAtBroker(ctx context.Context, h *BrokerHost, connector, label, preset string, config map[string]string,
	slot, secret string) (Connection, error) {
	args := []string{"connection", "add", "--connector", connector, "--label", label, "--preset", preset}
	for k, v := range config {
		args = append(args, "--config", k+"="+v)
	}
	out, err := h.Cmd(ctx, "", args...)
	if err != nil {
		return Connection{}, err
	}
	var rec struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(out), &rec); err != nil || rec.ID == "" {
		return Connection{}, fmt.Errorf("connection add %s: %q: %w", connector, out, err)
	}
	if slot == "" {
		slot = "default"
	}
	if _, err := h.Cmd(ctx, secret, "credential", "set", "--connection", rec.ID, "--slot", slot); err != nil {
		return Connection{}, err
	}
	cj, _ := json.Marshal(ReadWriteCeiling())
	if _, err := h.Cmd(ctx, string(cj), "ceiling", "apply", "--connection", rec.ID); err != nil {
		return Connection{}, err
	}
	if _, err := a.WaitConnection(rec.ID, "the account pin and the read_write ceiling", func(c Connection) bool {
		return c.AccountID != nil && c.StoredCeiling != nil && c.StoredCeiling.Access == "read_write"
	}); err != nil {
		return Connection{}, err
	}
	return a.Adopt(rec.ID, label, preset)
}
