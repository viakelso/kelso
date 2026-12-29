package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

// admin confirmations set|show changes how step-ups and approvals are confirmed from the host: with one owner, no
// confirmation and no second person; a switch to upstream needs a provider and the floor passkey's choice, allowing
// password-only sign-ins the acknowledgement.
func TestAdminConfirmations(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	cli(t, "init", "--origin", "https://gw.test", "--json")

	show := func() map[string]any {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal([]byte(cli(t, "admin", "confirmations", "show", "--json")), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	if m := show(); m["method"] != "per_person" || m["floor_passkey"] != false {
		t.Fatalf("default: %v", m)
	}
	fails := func(args ...string) string {
		t.Helper()
		var errb bytes.Buffer
		err := run(context.Background(), append([]string{"admin", "confirmations"}, args...), io.Discard, &errb)
		if err == nil {
			t.Fatalf("%v went ahead", args)
		}
		return err.Error()
	}
	if msg := fails("set", "upstream", "--floor-passkey", "on"); !strings.Contains(msg, "upstream provider") {
		t.Fatalf("upstream without a provider: %s", msg)
	}
	// per_person needs none: without a provider everyone confirms with a passkey. Setting it unchanged writes nothing.
	cli(t, "admin", "confirmations", "set", "per_person")
	fails("set", "sometimes")

	op := fakes.StartOIDC(t, fakes.OIDCOptions{})
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, op.CA.PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KELSO_UPSTREAM_CA_FILE", ca)
	cli(t, "admin", "upstream", "set", "--issuer", op.Issuer, "--client-id", "kelso", "--client-auth", "private_key_jwt",
		"--allow-private-network")
	if msg := fails("set", "upstream"); !strings.Contains(msg, "--floor-passkey") {
		t.Fatalf("no floor choice: %s", msg)
	}
	var errb bytes.Buffer
	var out bytes.Buffer
	if err := run(context.Background(), []string{"admin", "confirmations", "set", "upstream", "--floor-passkey", "on"}, &out, &errb); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errb.String(), "fresh sign-in at the provider") {
		t.Fatalf("no notice before the switch: %s", errb.String())
	}
	if m := show(); m["method"] != "upstream" || m["floor_passkey"] != true {
		t.Fatalf("after set: %v", m)
	}
	fails("set", "upstream", "--allow-password-only", "on")
	cli(t, "admin", "confirmations", "set", "upstream", "--allow-password-only", "on", "--accept-password-only")
	if m := show(); m["allow_password_only"] != true || m["floor_passkey"] != true {
		t.Fatalf("password-only: %v", m)
	}
	if out := cli(t, "admin", "confirmations", "set", "passkey"); !strings.Contains(out, "enrol-code") {
		t.Fatalf("back to passkey: %s", out)
	}
	if m := show(); m["method"] != "passkey" {
		t.Fatalf("passkey: %v", m)
	}
	// Back to per_person: it confirms at the provider too, so the floor passkey is chosen again.
	if msg := fails("set", "per_person"); !strings.Contains(msg, "--floor-passkey") {
		t.Fatalf("per_person without a floor choice: %s", msg)
	}
	cli(t, "admin", "confirmations", "set", "per_person", "--floor-passkey", "off")
	if m := show(); m["method"] != "per_person" || m["floor_passkey"] != false {
		t.Fatalf("per_person: %v", m)
	}
}
