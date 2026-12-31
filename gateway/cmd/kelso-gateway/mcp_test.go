package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/mcpserver"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/tokens"
)

var b64 = base64.RawURLEncoding

// proofKey is the CLI's DPoP key as the test holds it: it signs proofs for the token endpoint and is written to the
// CLI's config directory, so the CLI signs with the same key the token is bound to.
type proofKey struct{ priv *ecdsa.PrivateKey }

func (k proofKey) jwk() map[string]string {
	b, _ := k.priv.PublicKey.Bytes()
	return map[string]string{"crv": "P-256", "kty": "EC", "x": b64.EncodeToString(b[1:33]), "y": b64.EncodeToString(b[33:])}
}

// jkt is the key's RFC 7638 thumbprint.
func (k proofKey) jkt() string {
	jwk, _ := json.Marshal(k.jwk()) // the members in lexicographic order: the thumbprint's input
	sum := sha256.Sum256(jwk)
	return b64.EncodeToString(sum[:])
}

func newProofKey(t *testing.T) proofKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return proofKey{priv: priv}
}

// proof is a DPoP proof for a request; accessToken is the token the request carries, if any.
func (k proofKey) proof(t *testing.T, method, u, nonce string, accessToken ...string) string {
	t.Helper()
	jti := make([]byte, 16)
	_, _ = rand.Read(jti)
	hdr, _ := json.Marshal(map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": k.jwk()})
	claims := map[string]any{"jti": b64.EncodeToString(jti), "htm": method, "htu": u, "iat": time.Now().Unix()}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	for _, tok := range accessToken {
		ath := sha256.Sum256([]byte(tok))
		claims["ath"] = b64.EncodeToString(ath[:])
	}
	cl, _ := json.Marshal(claims)
	in := b64.EncodeToString(hdr) + "." + b64.EncodeToString(cl)
	sum := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, k.priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return in + "." + b64.EncodeToString(sig)
}

// ipCert writes a self-signed certificate for localhost (and 127.0.0.1) and its key.
func ipCert(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	c, k := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(c, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(k, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		t.Fatal(err)
	}
	return c, k
}

// buildCLI builds the kelso CLI from this workspace.
func buildCLI(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "kelso")
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go command on PATH to build the CLI with")
	}
	//nolint:gosec // G204: the output path is a test temp dir
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", bin, "viakelso.com/kelso/cli/cmd/kelso")
	cmd.Dir = filepath.Join("..", "..", "..") // the workspace root (go.work)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building the CLI: %v\n%s", err, out)
	}
	return bin
}

// TestKelsoMCPAgainstTheGateway runs `kelso mcp` against the real endpoint: the assembled gateway serves TLS on
// loopback, the real CLI is signed in (pinned identity, TLS binding, a DPoP key and a token for /mcp minted by the real
// token service), and a stdio MCP client talks to `kelso mcp` at the pinned revision and at the previous one.
const (
	cliRedirect = "http://127.0.0.1:53682/callback"
	cliScopes   = "ops:read ops:write catalog:read approvals:wait events:read"
)

var cliVerifier = b64.EncodeToString([]byte(strings.Repeat("v", 40)))

// cliCode signs a device of the user in as `kelso login` does, up to the authorization code: a code of g's workspace for
// the resource path, bound to pk.
func cliCode(t *testing.T, g *gateway, pk proofKey, handle, resource string) string {
	t.Helper()
	ctx, wsp, jkt := t.Context(), g.cfg.Workspace, pk.jkt()
	var user string
	// The key is a signed-in device of the user's (the code flow binds kelso-cli's consent to one).
	if err := g.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		u, err := q.GetUserByHandle(ctx, string(wsp), handle)
		if err != nil {
			return err
		}
		user = u.ID
		dev := ids.New(ids.PrefixDevice)
		if _, err := q.InsertDevice(ctx, store.InsertDeviceParams{WorkspaceID: string(wsp), ID: dev, UserID: user,
			Name: "laptop", DpopJkt: &jkt}); err != nil {
			return err
		}
		_, err = q.InsertTokenFamily(ctx, store.InsertTokenFamilyParams{WorkspaceID: string(wsp), ID: ids.New(ids.PrefixFamily),
			PrincipalID: dev, RootPrincipalID: &user, Level: string(core.LevelStandard), Scopes: []string{core.ScopeOpsRead},
			Constraints: json.RawMessage(`{}`), DpopJkt: &jkt, ExpiresAt: time.Now().Add(time.Hour), Refreshable: true})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	challenge := sha256.Sum256([]byte(cliVerifier))
	web := core.Principal{Workspace: wsp, ID: core.PrincipalID(user), Kind: ids.KindUser, Level: core.LevelStandard,
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(user)}}, WebSession: "wss_test", AuthTime: time.Now()}
	ar, err := g.tokens.DecideAuthorization(ctx, web, core.AuthorizeRequest{ResponseType: "code", ClientID: "kelso-cli",
		RedirectURI: cliRedirect, CodeChallenge: b64.EncodeToString(challenge[:]), CodeChallengeMethod: "S256", State: "s",
		Scope: cliScopes, Resource: g.cfg.Origin + resource, DPoPJKT: jkt},
		core.AuthorizationDecision{Allow: true, PasskeyAt: web.AuthTime})
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	cb, err := url.Parse(ar.RedirectURI)
	if err != nil {
		t.Fatal(err)
	}
	return cb.Query().Get("code")
}

// redeemCode redeems a code of cliCode at g's token service.
func redeemCode(t *testing.T, g *gateway, pk proofKey, code string) (core.TokenResult, error) {
	t.Helper()
	req := core.TokenRequest{GrantType: tokens.GrantAuthorizationCode, ClientID: "kelso-cli", Code: code,
		CodeVerifier: cliVerifier, RedirectURI: cliRedirect, Method: "POST", URL: g.cfg.Origin + "/oauth2/token"}
	nonce, err := g.tokens.DPoPNonce(t.Context(), g.cfg.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	req.DPoP = pk.proof(t, "POST", req.URL, nonce)
	return g.tokens.Token(t.Context(), g.cfg.Workspace, req)
}

func TestKelsoMCPAgainstTheGateway(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	origin := "https://localhost:" + port // WebAuthn has no relying party id for an IP address
	fp := initJSON(t, "--origin", origin, "--owner-handle", "alice").GatewayIdentity
	cert, key := ipCert(t)
	cli(t, "tls", "bind", "--cert", cert)

	ctx := t.Context()
	f := serveFlags{dir: dir, listen: ln.Addr().String(), cert: cert, key: key, accessTTL: 3 * time.Second}
	g, err := assemble(ctx, f, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.close)
	tc, err := g.tlsConfig(ctx, f)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.refreshBinding(ctx); err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: g.handler, TLSConfig: tc, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = hs.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = hs.Close() })

	// Sign the CLI in: a DPoP-bound token for /mcp through authorization code + PKCE, as `kelso login` gets one.
	pk := newProofKey(t)
	tr, err := redeemCode(t, g, pk, cliCode(t, g, pk, "alice", mcpserver.Path))
	if err != nil || tr.TokenType != "DPoP" {
		t.Fatalf("token: %v %+v", err, tr)
	}

	cfgDir := filepath.Join(t.TempDir(), "kelso")
	if err := os.Mkdir(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(cfgDir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	jsonFile := func(name string, v any) {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		write(name, b)
	}
	jsonFile("config.json", map[string]any{"gateway": origin, "gateway_identity": fp, "tls_binding_only": true,
		"client_id": "kelso-cli"})
	jsonFile("tokens.json", map[string]any{"refresh_token": tr.RefreshToken, "access": map[string]any{
		mcpserver.Path: map[string]any{"token": tr.AccessToken, "type": tr.TokenType, "scope": tr.Scope,
			"expiry": time.Now().Add(time.Duration(tr.ExpiresIn) * time.Second).UTC().Format(time.RFC3339)}}})
	der, err := x509.MarshalPKCS8PrivateKey(pk.priv)
	if err != nil {
		t.Fatal(err)
	}
	write("dpop-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))

	bin := buildCLI(t)
	for _, tc := range []struct {
		name string
		msgs []string
	}{
		{mcpserver.Revision, []string{
			`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{` + mcpMeta + `}}`,
			`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{` + mcpMeta + `}}`,
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{` + mcpMeta + `,"name":"kelso_ops_search","arguments":{"query":"github"}}}`,
			`{"jsonrpc":"2.0","id":4,"method":"ping","params":{` + mcpMeta + `}}`,
			`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{` + mcpMeta + `,"name":"no_such_tool","arguments":{}}}`,
		}},
		{"2025-11-25", []string{
			`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`,
			`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
			`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"kelso_ops_search","arguments":{"query":"github"}}}`,
			`{"jsonrpc":"2.0","id":4,"method":"ping"}`,
			`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"no_such_tool","arguments":{}}}`,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runMCP(t, bin, cfgDir, tc.msgs)
			if r := got["1"]; r["result"] == nil {
				t.Fatalf("discover/initialize: %v", r)
			}
			tools, _ := got["2"]["result"].(map[string]any)["tools"].([]any)
			var names []string
			for _, tl := range tools {
				names = append(names, tl.(map[string]any)["name"].(string))
			}
			if !strings.Contains(strings.Join(names, " "), mcpserver.ToolApprovalWait) {
				t.Fatalf("tools/list: %v", got["2"])
			}
			res, _ := got["3"]["result"].(map[string]any)
			if res == nil || res["isError"] == true || res["structuredContent"] == nil {
				t.Fatalf("tools/call: %v", got["3"])
			}
			if got["4"]["result"] == nil {
				t.Fatalf("ping: %v", got["4"])
			}
			// The protocol layer's error reaches the client as a JSON-RPC error, not as a gateway problem.
			if e, _ := got["5"]["error"].(map[string]any); e == nil || e["code"] == float64(-32000) {
				t.Fatalf("unknown tool: %v", got["5"])
			}
		})
	}
	// The gateway ends a listen stream with its access token. The client only learns that its tools may have changed.
	t.Run("a stream outlives its token", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, "mcp")
		cmd.Env = []string{"KELSO_CONFIG_DIR=" + cfgDir, "KELSO_KEYSTORE=file", "HOME=" + t.TempDir(), "PATH=/usr/bin:/bin"}
		in, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(in, `{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen","params":{`+mcpMeta+
			`,"notifications":{"toolsListChanged":true}}}`+"\n"); err != nil {
			t.Fatal(err)
		}
		lines := bufio.NewScanner(stdout)
		for _, want := range []string{"notifications/subscriptions/acknowledged", "notifications/tools/list_changed"} {
			if !lines.Scan() {
				t.Fatalf("ended before %s: %v", want, lines.Err())
			}
			if !strings.Contains(lines.Text(), `"method":"`+want+`"`) || !strings.Contains(lines.Text(), `"io.modelcontextprotocol/subscriptionId":1`) {
				t.Fatalf("%s, want %s", lines.Text(), want)
			}
		}
		_ = in.Close()
		if lines.Scan() {
			t.Errorf("also sent: %s", lines.Text())
		}
		if err := cmd.Wait(); err != nil {
			t.Fatal(err)
		}
	})
}

const mcpMeta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",` +
	`"io.modelcontextprotocol/clientInfo":{"name":"t","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}`

// runMCP runs `kelso mcp` with the config directory, writes each message after the previous request's answer, and
// returns the answers by id.
func runMCP(t *testing.T, bin, cfgDir string, msgs []string) map[string]map[string]any {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "mcp")
	cmd.Env = []string{"KELSO_CONFIG_DIR=" + cfgDir, "KELSO_KEYSTORE=file", "HOME=" + t.TempDir(), "PATH=/usr/bin:/bin"}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	got := map[string]map[string]any{}
	lines := bufio.NewScanner(stdout)
	lines.Buffer(make([]byte, 64<<10), 8<<20)
	for _, m := range msgs {
		if _, err := io.WriteString(in, m+"\n"); err != nil {
			t.Fatal(err)
		}
		var env struct {
			ID json.RawMessage `json:"id"`
		}
		_ = json.Unmarshal([]byte(m), &env)
		if len(env.ID) == 0 {
			continue // a notification: no answer
		}
		for {
			if !lines.Scan() {
				t.Fatalf("kelso mcp ended before answering %s: %v\nstderr: %s", m, lines.Err(), stderr.String())
			}
			var a map[string]any
			if err := json.Unmarshal(lines.Bytes(), &a); err != nil {
				t.Fatalf("stdout line %q", lines.Text())
			}
			id, _ := json.Marshal(a["id"])
			if a["method"] != nil { // a notification from the server
				continue
			}
			got[string(id)] = a
			if string(id) == string(env.ID) {
				break
			}
		}
	}
	_ = in.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("kelso mcp: %v\nstderr: %s", err, stderr.String())
	}
	return got
}
