package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

// init --upstream adds the workspace's provider with the owner's enrol code; admin upstream set changes it from the
// host (issuer and client included), show prints it, test fetches discovery and keys.
func TestInitUpstreamAndAdminUpstream(t *testing.T) {
	op := fakes.StartOIDC(t, fakes.OIDCOptions{})
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, op.CA.PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("canary-secret-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	t.Setenv("KELSO_UPSTREAM_CA_FILE", ca)
	t.Setenv("KELSO_UPSTREAM_CLIENT_SECRET_FILE", secret)

	// Incomplete upstream flags are refused before anything is created.
	if err := run(context.Background(), []string{"init", "--origin", "https://gw.test", "--upstream", op.Issuer},
		io.Discard, io.Discard); err == nil {
		t.Fatal("init --upstream without a client")
	}
	if _, err := os.Stat(filepath.Join(dir, "gateway.json")); err == nil {
		t.Fatal("a refused init bootstrapped the workspace")
	}
	r := initJSON(t, "--origin", "https://gw.test", "--upstream", op.Issuer, "--upstream-client-id", "kelso",
		"--upstream-client-auth", "client_secret_basic", "--upstream-allow-private-network")
	if r.UpstreamIdP == "" || r.UpstreamRedirectURI != "https://gw.test/auth/upstream/callback" || r.EnrolCode == "" {
		t.Fatalf("init --upstream: %+v", r)
	}
	// Again on a set-up gateway: the host command is the way.
	if err := run(context.Background(), []string{"init", "--upstream", op.Issuer, "--upstream-client-id", "kelso",
		"--upstream-client-auth", "client_secret_basic"}, io.Discard, io.Discard); err == nil {
		t.Fatal("init --upstream on a set-up gateway")
	}

	var shown map[string]any
	if err := json.Unmarshal([]byte(cli(t, "admin", "upstream", "show", "--json")), &shown); err != nil {
		t.Fatal(err)
	}
	if shown["id"] != r.UpstreamIdP || shown["issuer"] != op.Issuer || shown["client_secret_set"] != true {
		t.Fatalf("show: %v", shown)
	}
	// The host changes the client to private_key_jwt: the public key to register is printed.
	t.Setenv("KELSO_UPSTREAM_CLIENT_SECRET_FILE", "")
	out := cli(t, "admin", "upstream", "set", "--client-id", "kelso-2", "--client-auth", "private_key_jwt")
	if !strings.Contains(out, `"kty":"OKP"`) || !strings.Contains(out, "kelso-2 (private_key_jwt)") ||
		!strings.Contains(out, "https://gw.test/auth/upstream/callback") {
		t.Fatalf("set: %s", out)
	}
	if strings.Contains(out, "canary-secret-1") {
		t.Fatal("the secret was printed")
	}
	// What a confirmation must carry, from the host at once: set, then cleared.
	cli(t, "admin", "upstream", "set", "--amr-any", "hwk,otp", "--acr-any", "phr", "--skew-seconds", "30")
	if err := json.Unmarshal([]byte(cli(t, "admin", "upstream", "show", "--json")), &shown); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(shown["amr_any"]) != "[hwk otp]" || fmt.Sprint(shown["acr_any"]) != "[phr]" || shown["skew_seconds"] != float64(30) {
		t.Fatalf("requirements: %v", shown)
	}
	cli(t, "admin", "upstream", "set", "--amr-any", "")
	if err := json.Unmarshal([]byte(cli(t, "admin", "upstream", "show", "--json")), &shown); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(shown["amr_any"]) != "[]" || fmt.Sprint(shown["acr_any"]) != "[phr]" {
		t.Fatalf("amr_any cleared: %v", shown)
	}
	// Extra scopes and the recheck, from the host at once.
	cli(t, "admin", "upstream", "set", "--extra-scopes", "urn:example:org:id:42", "--offline-access",
		"--recheck-interval-seconds", "900")
	if err := json.Unmarshal([]byte(cli(t, "admin", "upstream", "show", "--json")), &shown); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(shown["extra_scopes"]) != "[urn:example:org:id:42]" || shown["offline_access"] != true ||
		shown["recheck_interval_seconds"] != float64(900) {
		t.Fatalf("extra scopes and recheck: %v", shown)
	}
	// A private_key_jwt key the provider made is imported from a file, under its kid.
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(ek)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "client-key.pem")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KELSO_UPSTREAM_CLIENT_KEY_FILE", keyFile)
	out = cli(t, "admin", "upstream", "set", "--client-key-id", "made-by-the-provider")
	t.Setenv("KELSO_UPSTREAM_CLIENT_KEY_FILE", "")
	if !strings.Contains(out, `"kty":"EC"`) || !strings.Contains(out, `"kid":"made-by-the-provider"`) || strings.Contains(out, "PRIVATE KEY") {
		t.Fatalf("imported key: %s", out)
	}
	// Before the owner links (or enrols a passkey), enrol-code --check says there is no way in, and issues nothing.
	if err := run(context.Background(), []string{"admin", "enrol-code", "--check"}, io.Discard, io.Discard); err == nil {
		t.Fatal("enrol-code --check before the owner has a way in")
	}
	// A new issuer with a linked user is refused until confirmed, with what it does (before any discovery).
	team.New(t, db).Exec(`INSERT INTO oidc_links (workspace_id, id, user_id, idp_id, issuer, subject, created_at)
		SELECT workspace_id, $2, id, $1, $3, 'alice', now() FROM users LIMIT 1`,
		r.UpstreamIdP, ids.New(ids.PrefixOIDCLink), op.Issuer)
	if out := cli(t, "admin", "enrol-code", "--check"); !strings.Contains(out, "has a way in: 0 passkeys, 1 link") {
		t.Fatalf("enrol-code --check after the link: %q", out)
	}
	var errb bytes.Buffer
	err = run(context.Background(), []string{"admin", "upstream", "set", "--issuer", "https://other.invalid"}, io.Discard, &errb)
	if err == nil || !strings.Contains(err.Error(), "removes the links of 1 user") || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("new issuer: %v", err)
	}
	var tested map[string]any
	if err := json.Unmarshal([]byte(cli(t, "admin", "upstream", "test", "--json")), &tested); err != nil {
		t.Fatal(err)
	}
	if tested["issuer"] != op.Issuer || len(tested["key_thumbprints"].([]any)) != 1 || tested["end_session"] != true {
		t.Fatalf("test: %v", tested)
	}
	if err := run(context.Background(), []string{"admin", "upstream", "frob"}, io.Discard, io.Discard); err == nil {
		t.Fatal("unknown verb")
	}
}

// admin upstream test --issuer previews a provider before anything is stored: the hosts its discovery document
// names, and the URLs to register. set --accept-hosts binds a provider to the hosts the operator confirmed, on creation
// and when a stored provider's hosts changed (the installer's path).
func TestAdminUpstreamPreviewAndAcceptHosts(t *testing.T) {
	op := fakes.StartOIDC(t, fakes.OIDCOptions{EndpointsOnOtherHost: true})
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, op.CA.PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	t.Setenv("KELSO_UPSTREAM_CA_FILE", ca)
	initJSON(t, "--origin", "https://gw.test")
	hosts := []string{strings.TrimPrefix(op.Issuer, "https://"), strings.TrimPrefix(op.OtherHost, "https://")}
	csv := strings.Join(hosts, ",")
	none := func(stage string) {
		t.Helper()
		if err := run(context.Background(), []string{"admin", "upstream", "show"}, io.Discard, io.Discard); err == nil {
			t.Fatalf("%s: a provider was stored", stage)
		}
	}

	// The preview needs no client and no secret, and stores nothing.
	var preview map[string]any
	if err := json.Unmarshal([]byte(cli(t, "admin", "upstream", "test", "--issuer", op.Issuer,
		"--allow-private-network", "--json")), &preview); err != nil {
		t.Fatal(err)
	}
	if preview["issuer"] != op.Issuer || fmt.Sprint(preview["hosts"]) != fmt.Sprint(hosts) ||
		preview["redirect_uri"] != "https://gw.test/auth/upstream/callback" ||
		preview["post_logout_redirect_uri"] != "https://gw.test/" || preview["end_session"] != true {
		t.Fatalf("preview: %v", preview)
	}
	none("preview")
	// A private address is refused without --allow-private-network, as set refuses it.
	if err := run(context.Background(), []string{"admin", "upstream", "test", "--issuer", op.Issuer}, io.Discard,
		io.Discard); err == nil {
		t.Fatal("preview of a private address")
	}

	// Hosts other than the document's are refused on creation, and nothing is stored.
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("canary-secret-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KELSO_UPSTREAM_CLIENT_SECRET_FILE", secret)
	set := []string{"admin", "upstream", "set", "--issuer", op.Issuer, "--client-id", "kelso",
		"--client-auth", "client_secret_basic", "--allow-private-network"}
	if err := run(context.Background(), append(set, "--accept-hosts", hosts[0]), io.Discard, io.Discard); err == nil {
		t.Fatal("set with hosts other than the document's")
	}
	none("wrong hosts")
	// A new provider says what it does to top_direct (ADR-0027 §4); a change to it doesn't again.
	if out := cli(t, append(set, "--accept-hosts", csv)...); !strings.Contains(out, "top_direct relaxations") {
		t.Fatalf("a new provider without the top_direct note: %s", out)
	}
	if out := cli(t, "admin", "upstream", "set", "--skew-seconds", "60"); strings.Contains(out, "top_direct") {
		t.Fatalf("a change repeats the top_direct note: %s", out)
	}

	// As if the provider moved its endpoints to a second host since it was pinned: set refuses until the new list
	// is accepted, then takes it.
	team.New(t, db).Exec(`UPDATE identity_providers SET allowed_hosts = $1`, hosts[:1])
	if err := run(context.Background(), []string{"admin", "upstream", "set", "--amr-any", "hwk"}, io.Discard,
		io.Discard); err == nil {
		t.Fatal("set with unaccepted hosts")
	}
	cli(t, "admin", "upstream", "set", "--amr-any", "hwk", "--accept-hosts", csv)
	var shown map[string]any
	if err := json.Unmarshal([]byte(cli(t, "admin", "upstream", "show", "--json")), &shown); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(shown["allowed_hosts"]) != fmt.Sprint(hosts) || fmt.Sprint(shown["amr_any"]) != "[hwk]" {
		t.Fatalf("show: %v", shown)
	}
}
