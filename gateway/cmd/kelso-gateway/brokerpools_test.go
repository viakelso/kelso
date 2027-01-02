package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/brokerpools"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/sas"
)

// A broker pool is paired on the gateway's host alone: the token, the approval by the code that the pool shows, and the end of it.
// Each step is in the home workspace's log.
func TestBrokerPoolCommands(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", filepath.Join(t.TempDir(), "state"))
	cli(t, "init", "--origin", "https://gw.test", "--owner-handle", "alice")
	refused := func(want string, args ...string) {
		t.Helper()
		var out, errb bytes.Buffer
		if err := run(t.Context(), append([]string{"admin", "broker-pools"}, args...), &out, &errb); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%v: %v, want %q\n%s", args, err, want, out.String())
		}
	}
	if out := cli(t, "admin", "broker-pools", "list"); !strings.Contains(out, "No broker pools") {
		t.Fatalf("list:\n%s", out)
	}
	out := cli(t, "admin", "broker-pools", "token", "--tunnel-origin", "https://tunnel.test")
	token := regexp.MustCompile(`kelso_join_\S+`).FindString(out)
	for _, want := range []string{"kelso-broker pool setup --gateway https://tunnel.test --token " + token, "--gateway-identity kelso-gw:", "--trust-bundle-hash "} {
		if token == "" || !strings.Contains(out, want) {
			t.Fatalf("no %q in\n%s", want, out)
		}
	}

	// A token that nobody used can be taken back by the id that the list shows.
	spare, _ := tunnelhub.ParseJoinToken(regexp.MustCompile(`kelso_join_\S+`).FindString(cli(t, "admin", "broker-pools", "token")))
	if out := cli(t, "admin", "broker-pools", "list"); !strings.Contains(out, spare.ID) || strings.Contains(out, spare.Secret) {
		t.Fatalf("list: want the unused token by its id, without its secret\n%s", out)
	}
	if out := cli(t, "admin", "broker-pools", "revoke", "--pool", spare.ID, "--yes"); !strings.Contains(out, spare.ID) {
		t.Fatalf("revoke:\n%s", out)
	}
	refused("--pool", "approve", "--pool", spare.ID, "--sas", "x")

	// The pool joins. Its frames are tested in internal/tunnelhub.
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sealing, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := tunnelhub.ParseJoinToken(token)
	fix := team.New(t, db)
	id := grant.BrokerID(pub)
	code, err := sas.Derive(pub, sealing.PublicKey().Bytes(), make([]byte, 32), parsed.ID)
	if err != nil {
		t.Fatal(err)
	}
	fix.Exec(`UPDATE `+db.IdentitySchema+`.broker_pools SET status = 'pending', id = $1, identity_pub = $2, sealing_pub = $3, sas = $4
		WHERE join_token_id = $5`, id, []byte(pub), sealing.PublicKey().Bytes(), code, parsed.ID)

	refused("the code", "approve", "--pool", id, "--sas", "apple-banana-cherry")
	refused("--pool", "approve", "--sas", code)
	refused("--sas", "approve", "--pool", id)
	refused("--yes", "revoke", "--pool", id)
	if out := cli(t, "admin", "broker-pools", "list"); !strings.Contains(out, id) || !strings.Contains(out, "pending") || strings.Contains(out, code) {
		t.Fatalf("list: want it waiting, without the code that its host shows\n%s", out)
	}
	if out := cli(t, "admin", "broker-pools", "approve", "--pool", id, "--sas", code); !strings.Contains(out, id) {
		t.Fatalf("approve:\n%s", out)
	}
	if out := cli(t, "admin", "broker-pools", "list"); !strings.Contains(out, "active") {
		t.Fatalf("list:\n%s", out)
	}
	if out := cli(t, "admin", "broker-pools", "stores"); !strings.Contains(out, "No store waits") {
		t.Fatalf("stores:\n%s", out)
	}
	// Settlement is audited in its workspace, which needs its rows and keys as well as an identity-side store.
	wsp := fix.Scalar(`SELECT workspace_id FROM workspaces`).(string)
	fix.Exec(`INSERT INTO `+db.IdentitySchema+`.pool_stores (workspace_id, pool_id, app_id, state, enrolment_id, broker_id, sealing_pub, created_at, changed_at)
		VALUES ($1, $2, 'app_aaaaaaaaaaaaaaaaaaaaaaaaaa', 'removing', 'enr_aaaaaaaaaaaaaaaaaaaaaaaaaa', 'brk_aaaaaaaaaaaaaaaaaaaaaaaaaa', '\x00', now(), now())`, wsp, id)
	refused("hasn't said", "settle", "--workspace", wsp, "--yes")
	fix.Exec(`UPDATE `+db.IdentitySchema+`.pool_stores SET missing_at = now(), missing_epoch = 1 WHERE workspace_id = $1`, wsp)
	refused("hasn't said", "settle", "--workspace", wsp, "--yes") // that was at another connection of the pool
	fix.Exec(`UPDATE `+db.IdentitySchema+`.broker_pools SET epoch = 1 WHERE id = $1`, id)
	if out := cli(t, "admin", "broker-pools", "stores"); !strings.Contains(out, wsp) || !strings.Contains(out, "doesn't have it") {
		t.Fatalf("stores: want the one that its pool doesn't have\n%s", out)
	}
	refused("--yes", "settle", "--workspace", wsp)
	refused("--workspace", "settle", "--workspace", id, "--yes")
	if out := cli(t, "admin", "broker-pools", "settle", "--workspace", wsp, "--yes"); !strings.Contains(out, wsp) {
		t.Fatalf("settle:\n%s", out)
	}
	refused("no store that is being removed", "settle", "--workspace", wsp, "--yes")
	cli(t, "admin", "broker-pools", "revoke", "--pool", id, "--yes")
	if out := cli(t, "admin", "broker-pools", "list"); !strings.Contains(out, "revoked") {
		t.Fatalf("list:\n%s", out)
	}
	refused("revoked", "approve", "--pool", id, "--sas", code)
	if n := fix.Count(`SELECT count(*) FROM ` + fix.Ident("audit_outbox")); n != 0 {
		t.Errorf("%d audit entries left undelivered", n)
	}
	for event, want := range map[string]int{brokerpools.EventToken: 2, brokerpools.EventWithdrawn: 1, brokerpools.EventApproved: 1, brokerpools.EventRevoked: 1, brokerpools.EventSettled: 1} {
		if n := fix.Count(`SELECT count(*) FROM audit_entries WHERE entry->>'event' = $1 AND convert_from(content, 'UTF8')::jsonb->>'via' = 'host'`, event); n != want {
			t.Errorf("%d entries of %s, want %d", n, event, want)
		}
	}
}

// The pool can't reach a gateway with a certificate of its own unless it is told to go by the gateway's identity, and with Docker
// Compose the host has no kelso-broker.
func TestPoolSetupCommandFitsTheInstall(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", filepath.Join(t.TempDir(), "state"))
	cli(t, "init", "--origin", "https://gw.test", "--owner-handle", "alice")
	byIdentity := regexp.MustCompile(`kelso-broker pool setup .* --trust-bundle-hash \S+ --binding-only\n`)
	t.Setenv("KELSO_TLS_CERT", ownCertificate(t))
	if out := cli(t, "admin", "broker-pools", "token"); !byIdentity.MatchString(out) || strings.Contains(out, "kelso-pool") {
		t.Errorf("a gateway with its own certificate:\n%s", out)
	}
	if out := cli(t, "admin", "broker-pools", "token", "--tunnel-origin", "https://tunnel.test"); byIdentity.MatchString(out) || !strings.Contains(out, "add --binding-only") {
		t.Errorf("a listener whose certificate isn't known here:\n%s", out)
	}
	t.Setenv("KELSO_COMPOSE", "true")
	if out := cli(t, "admin", "broker-pools", "token"); !byIdentity.MatchString(out) || !strings.Contains(out, "./kelso-pool setup") {
		t.Errorf("with Docker Compose:\n%s", out)
	}
	cli(t, "tls", "bind", "--cert", ownCertificate(t))
	if out := cli(t, "admin", "broker-pools", "token"); byIdentity.MatchString(out) || !strings.Contains(out, "add --binding-only") {
		t.Errorf("behind a proxy:\n%s", out)
	}
}

// A pool checks a public certificate by its authority, and isn't told to leave that out.
func TestPoolSetupCommandWithAPublicCertificate(t *testing.T) {
	file := ownCertificate(t)
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	public := x509.NewCertPool()
	public.AppendCertsFromPEM(b)
	bound := state{dir: t.TempDir()}.boundKeys()
	for _, tc := range []struct {
		name  string
		roots *x509.CertPool
		want  string
	}{{"public", public, "setup"}, {"private", x509.NewCertPool(), "setup --binding-only"}} {
		if got, known := forCertificate("setup", file, "", bound, tc.roots); got != tc.want || !known {
			t.Errorf("%s: %q, known %v", tc.name, got, known)
		}
	}
}

// ownCertificate writes a certificate that no authority vouches for, and returns its file.
func ownCertificate(t *testing.T) string {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"gw.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, c, c, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "cert.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
