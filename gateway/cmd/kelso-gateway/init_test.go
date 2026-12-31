package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/hpke"
	"viakelso.com/kelso/pkg/termout"
)

func TestPrintMigrationsSummarizes(t *testing.T) {
	files := fstest.MapFS{}
	for i := 1; i <= 12; i++ {
		files[fmt.Sprintf("%04d_change_number_%d.sql", i, i)] = &fstest.MapFile{
			Data: fmt.Appendf(nil, "-- +goose Up\nCREATE TABLE t%d (id text);\n", i)}
	}
	ms, err := store.ParseMigrations(files)
	if err != nil || len(ms) != 12 {
		t.Fatal(ms, err)
	}
	res := store.MigrateResult{Applied: ms[:2], Unknown: []int64{99999}}
	var b bytes.Buffer
	printMigrations(&b, res, false)
	out := b.String()
	if !strings.Contains(out, "migrations: applied 2 ("+ms[0].Name+", "+ms[1].Name+")") || !strings.Contains(out, "99999") {
		t.Fatalf("summary: %s", out)
	}
	if strings.Contains(out, "CREATE") || strings.Count(out, "\n") != 2 {
		t.Fatalf("the summary prints SQL: %s", out)
	}
	b.Reset()
	printMigrations(&b, res, true)
	if !strings.Contains(b.String(), "-- "+ms[0].Name+"\n") || !strings.Contains(b.String(), strings.TrimSpace(ms[0].SQL())) {
		t.Fatalf("verbose: %s", b.String())
	}
	// Many migrations at once: the names wrap, each line within the width, none lost.
	b.Reset()
	printMigrations(&b, store.MigrateResult{Applied: ms}, false)
	lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	if len(lines) < 2 || lines[0] != fmt.Sprintf("migrations: applied %d:", len(ms)) {
		t.Fatalf("wrapped: %s", b.String())
	}
	for _, l := range lines {
		if len(l) > maxMigrationsLine {
			t.Fatalf("a line over %d: %q", maxMigrationsLine, l)
		}
	}
	for _, m := range ms {
		if !strings.Contains(b.String(), m.Name) {
			t.Fatalf("%s missing from %s", m.Name, b.String())
		}
	}
	// In init's summary the wrapped names line up under the first line's value, labelled once.
	var sum bytes.Buffer
	if err := (initResult{GatewayIdentity: "kelso-gw:x", Workspace: "wsp_x", RecoveryKeySet: true}).print(termout.Plain(&sum), b.String()); err != nil {
		t.Fatal(err)
	}
	if strings.Count(sum.String(), "database") != 1 || !strings.Contains(sum.String(), "\n  database  migrations: applied") ||
		!strings.Contains(sum.String(), "\n            "+ms[0].Name) {
		t.Fatalf("init summary:\n%s", sum.String())
	}
	// What an update couldn't carry over is named, without letting a login's name write to the terminal.
	b.Reset()
	printMigrations(&b, store.MigrateResult{Applied: ms[:1], Notes: []string{"login fam_x of agt_x (bot\x1b[2J)"}}, false)
	if !strings.Contains(b.String(), "migrations: 1 logins to look at:\n  login fam_x of agt_x (bot?[2J)\n") {
		t.Fatalf("notes: %q", b.String())
	}
	b.Reset()
	printMigrations(&b, store.MigrateResult{}, false)
	if b.String() != "migrations: up to date\n" {
		t.Fatalf("nothing applied: %q", b.String())
	}
}

func TestSecretEnvFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil { // #nosec G703 -- a test temp dir
			t.Fatal(err)
		}
		return p
	}
	t.Setenv("KELSO_TEST_SECRET", "")
	t.Setenv("KELSO_TEST_SECRET_FILE", "")
	if v, err := secretEnv("KELSO_TEST_SECRET"); v != "" || err != nil {
		t.Fatal(v, err)
	}
	t.Setenv("KELSO_TEST_SECRET", "from-env")
	if v, err := secretEnv("KELSO_TEST_SECRET"); v != "from-env" || err != nil {
		t.Fatal(v, err)
	}
	t.Setenv("KELSO_TEST_SECRET_FILE", write("a", "from-file\n"))
	if _, err := secretEnv("KELSO_TEST_SECRET"); err == nil {
		t.Fatal("both set")
	}
	t.Setenv("KELSO_TEST_SECRET", "")
	if v, err := secretEnv("KELSO_TEST_SECRET"); v != "from-file" || err != nil {
		t.Fatal(v, err)
	}
	for _, bad := range []string{"", "\n", "two\nlines\n"} {
		t.Setenv("KELSO_TEST_SECRET_FILE", write("b", bad))
		if _, err := secretEnv("KELSO_TEST_SECRET"); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	t.Setenv("KELSO_TEST_SECRET_FILE", filepath.Join(dir, "missing"))
	if _, err := secretEnv("KELSO_TEST_SECRET"); err == nil {
		t.Fatal("missing file")
	}
}

// TestInitReadsTheDatabaseURLFromAFile: compose mounts the database URLs as secrets; init and admin read them
// through the _FILE variables, with nothing in the environment.
func TestInitReadsTheDatabaseURLFromAFile(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	dir := t.TempDir()
	app := filepath.Join(dir, "app")
	if err := os.WriteFile(app, []byte(db.AppDSN+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	identity := filepath.Join(dir, "identity")
	if err := os.WriteFile(identity, []byte(db.IdentityDSN+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KELSO_DATABASE_URL", "")
	t.Setenv("KELSO_DATABASE_URL_FILE", app)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", "")
	t.Setenv("KELSO_IDENTITY_DATABASE_URL_FILE", identity)
	t.Setenv("KELSO_STATE_DIR", filepath.Join(dir, "state"))
	out := cli(t, "init", "--origin", "https://gw.test")
	if !strings.Contains(out, "(new, owner owner)") {
		t.Fatalf("init: %s", out)
	}
	if out := cli(t, "admin", "enrol-code"); !reCopy("https://gw.test/enrol").MatchString(out) || !strings.Contains(out, "Enrol code (single use") ||
		!strings.Contains(out, "Enrol code for @owner (account acc_") {
		t.Fatalf("enrol-code: %s", out)
	}
}

// init --check runs beside a gateway in service: it sets nothing up, and without the owner's role it says so instead of
// reporting that all is well.
func TestInitCheckSetsNothingUp(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_STATE_DIR", dir)
	t.Setenv("KELSO_MIGRATE_DATABASE_URL_FILE", "")
	t.Setenv("KELSO_MIGRATE_DATABASE_URL", "")
	if err := run(context.Background(), []string{"init", "--check"}, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "KELSO_MIGRATE_DATABASE_URL") {
		t.Fatalf("without the owner's role: %v", err)
	}
	t.Setenv("KELSO_MIGRATE_DATABASE_URL", db.OwnerDSN)
	if out := cli(t, "init", "--check"); !strings.Contains(out, "can be converted") {
		t.Fatalf("init --check: %s", out)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("init --check made the state directory: %v", err)
	}
}

// reCopy matches value as a block to copy: alone on its line, indented by four spaces, between blank lines.
func reCopy(value string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)^\n    ` + regexp.QuoteMeta(value) + `\n\n`)
}

var reJoinCmd = regexp.MustCompile(`^kelso-broker join --gateway (\S+) --token (kelso_join_\S+) --gateway-identity (\S+) --trust-bundle-hash (\S+)$`)

// initJSON runs init --json and decodes its result.
func initJSON(t *testing.T, args ...string) initResult {
	t.Helper()
	var r initResult
	out := cli(t, append([]string{"init", "--json"}, args...)...)
	if strings.Count(out, "\n") != 1 || json.Unmarshal([]byte(out), &r) != nil {
		t.Fatalf("init --json printed more than one JSON line:\n%s", out)
	}
	return r
}

// TestInitMintsTheFirstJoinTokenAndNoRecoveryKey: init prints the first broker's join token with its command (16
// Install, step 4), as blocks to copy and as JSON; it makes no recovery key (ADR-0045): the owner sets one in the web
// admin. `admin join-token` makes more tokens on the host.
func TestInitMintsTheFirstJoinTokenAndNoRecoveryKey(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	r := initJSON(t, "--origin", "https://gw.test")
	m := reJoinCmd.FindStringSubmatch(r.JoinCommand)
	if m == nil || !r.Bootstrapped || !r.IdentityCreated || r.EnrolCode == "" || r.EnrolURL != "https://gw.test/enrol" || r.RecoveryKeySet {
		t.Fatalf("init: %+v", r)
	}
	fp := r.GatewayIdentity
	if m[1] != "https://gw.test" || m[3] != fp || m[2] != r.JoinToken {
		t.Fatalf("join command %q", m[0])
	}
	if _, ok := tunnelhub.ParseJoinToken(m[2]); !ok {
		t.Fatalf("token %q", m[2])
	}
	if _, err := os.Stat(filepath.Join(dir, recoveryPub)); !os.IsNotExist(err) {
		t.Fatalf("init made a recovery key: %v", err)
	}
	// The token commits to the trust bundle the serving gateway presents.
	g, err := assemble(context.Background(), serveFlags{dir: dir, listen: "127.0.0.1:0"}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.close)
	_, hash, err := g.hub.TrustBundle(context.Background(), g.cfg.Workspace)
	if err != nil || base64.RawURLEncoding.EncodeToString(hash) != m[4] {
		t.Fatalf("trust bundle hash %v, init printed %s", err, m[4])
	}

	// A second init shows neither the code nor a token again, and says what is next: the recovery key.
	again := cli(t, "init", "--origin", "https://gw.test")
	if strings.Contains(again, "kelso_join_") || strings.Contains(again, "Enrol code") || !strings.Contains(again, "Recovery key") {
		t.Fatalf("second init:\n%s", again)
	}
	more := cli(t, "admin", "join-token", "--tunnel-origin", "https://gw.test:8444")
	var cmd string
	for l := range strings.Lines(more) {
		if c := strings.TrimSpace(l); strings.HasPrefix(c, "kelso-broker join ") {
			cmd = c
		}
	}
	m2 := reJoinCmd.FindStringSubmatch(cmd)
	if m2 == nil || !reCopy(cmd).MatchString(more) || m2[2] == m[2] || m2[1] != "https://gw.test:8444" || m2[3] != fp {
		t.Fatalf("admin join-token:\n%s", more)
	}
	var j map[string]string
	if err := json.Unmarshal([]byte(cli(t, "admin", "join-token", "--json")), &j); err != nil || reJoinCmd.FindStringSubmatch(j["join_command"]) == nil {
		t.Fatalf("admin join-token --json: %v %v", j, err)
	}
	if err := run(context.Background(), []string{"admin", "join-token", "--tunnel-origin", "https://gw.test"}, io.Discard, io.Discard); err == nil {
		t.Fatal("a tunnel origin equal to the origin")
	}
}

// TestRecoveryKeyIsSetOnceAndNeverPrintedOffATerminal: the API's port stores the public half once and refuses a
// second (conflict), recording recovery_key.set; `recovery-key new` refuses to print the key anywhere but a
// terminal; `recovery-key show` gives the fingerprint the web admin shows.
func TestRecoveryKeyIsSetOnceAndNeverPrintedOffATerminal(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	initJSON(t, "--origin", "https://gw.test")
	var out bytes.Buffer
	if err := run(context.Background(), []string{"recovery-key", "new"}, &out, io.Discard); err == nil || !strings.Contains(err.Error(), "only to a terminal") || out.Len() != 0 {
		t.Fatalf("recovery-key new into a buffer: %v %q", err, out.String())
	}
	if show := cli(t, "recovery-key", "show"); !strings.Contains(show, "Not set.") {
		t.Fatal(show)
	}
	h, err := openHost(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	r := recoveryKeys{st: h.st, db: h.db, alog: h.alog, ws: h.cfg.Workspace}
	unsequenced := func() int64 {
		t.Helper()
		var n int64
		if err := h.db.WithWorkspace(context.Background(), h.cfg.Workspace, func(q *store.Queries) (err error) {
			n, err = q.CountUnsequencedAuditEntries(context.Background(), string(h.cfg.Workspace))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := unsequenced()
	k, err := hpke.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	owner := core.Principal{Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(h.cfg.Owner)}}}
	got, err := r.Set(context.Background(), owner, k.PublicKey().Bytes())
	if err != nil || !got.Set || got.Fingerprint != recoveryFingerprint(k.PublicKey().Bytes()) || len(got.Fingerprint) != 19 {
		t.Fatalf("set: %+v %v", got, err)
	}
	other, _ := hpke.GenerateKey()
	if _, err := r.Set(context.Background(), owner, other.PublicKey().Bytes()); err == nil || !strings.Contains(err.Error(), "recovery-key new --replace") {
		t.Fatalf("a second set: %v", err)
	}
	if st, _ := r.Status(context.Background()); st.Fingerprint != got.Fingerprint {
		t.Fatalf("status %+v", st)
	}
	var s map[string]any
	if err := json.Unmarshal([]byte(cli(t, "recovery-key", "show", "--json")), &s); err != nil || s["fingerprint"] != got.Fingerprint {
		t.Fatalf("show --json: %v %v", s, err)
	}
	// One audit entry, from the first set only (the store counts them: only the store touches SQL).
	if n := unsequenced(); n != before+1 {
		t.Fatalf("audit entries written by the sets: %d", n-before)
	}
}

// TestKeyringExportNeedsTheRecoveryKey: without a recovery key export says how to set one; with one, the export
// opens only with that key, into a state directory without a keyring.
func TestKeyringExportNeedsTheRecoveryKey(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	tmp := t.TempDir()
	dir := filepath.Join(tmp, "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	initJSON(t, "--origin", "https://gw.test")
	exp := filepath.Join(tmp, "keyring.export")
	if err := run(context.Background(), []string{"keys", "export", "--to-recovery-key", "--out", exp}, io.Discard, io.Discard); err == nil ||
		!strings.Contains(err.Error(), "Recovery key") {
		t.Fatalf("export without a recovery key: %v", err)
	}
	if _, err := os.Stat(exp); !os.IsNotExist(err) {
		t.Fatal("a failed export left its file")
	}
	key, err := hpke.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeRecoveryPub(state{dir: dir}, key.PublicKey().Bytes(), false); err != nil {
		t.Fatal(err)
	}
	if out := cli(t, "keys", "export", "--to-recovery-key", "--out", exp); !strings.Contains(out, exp) {
		t.Fatal(out)
	}
	if err := run(context.Background(), []string{"keys", "export", "--to-recovery-key", "--out", exp}, io.Discard, io.Discard); err == nil {
		t.Fatal("export overwrote a file")
	}
	orig, err := os.ReadFile(filepath.Join(dir, "keyring.json"))
	if err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(exp); bytes.Contains(raw, orig[:min(len(orig), 40)]) {
		t.Fatal("the export holds the keyring in the clear")
	}
	restore := func(key string) error {
		kf := filepath.Join(tmp, "key")
		if err := os.WriteFile(kf, []byte(key+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("KELSO_RECOVERY_KEY_FILE", kf)
		return run(context.Background(), []string{"keys", "restore", "--from", exp, "--state-dir", filepath.Join(tmp, "new")}, io.Discard, io.Discard)
	}
	if err := run(context.Background(), []string{"keys", "restore", "--from", exp}, io.Discard, io.Discard); err == nil {
		t.Fatal("restored over an existing keyring")
	}
	other, err := hpke.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := restore(encodeRecoveryKey(other)); err == nil {
		t.Fatal("opened with another key")
	}
	if err := restore(encodeRecoveryKey(key)); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(tmp, "new", "keyring.json"))
	if err != nil || !bytes.Equal(got, orig) {
		t.Fatalf("restored keyring differs: %v", err)
	}
	if fi, _ := os.Stat(filepath.Join(tmp, "new", "keyring.json")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	// The export can come through a pipe named by a link into another directory, as /dev/stdin is (a link to
	// /proc/self/fd/0): the compose recovery runs keys restore --from /dev/stdin < keyring-DATE.json.
	fifo := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "stdin")
	if err := os.Symlink(fifo, link); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(exp)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		w, err := os.OpenFile(fifo, os.O_WRONLY, 0)
		if err != nil {
			return
		}
		_, _ = w.Write(raw)
		_ = w.Close()
	}()
	if err := run(context.Background(), []string{"keys", "restore", "--from", link, "--state-dir", filepath.Join(tmp, "piped")}, io.Discard, io.Discard); err != nil {
		t.Fatalf("restore from a pipe: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(tmp, "piped", "keyring.json")); err != nil || !bytes.Equal(got, orig) {
		t.Fatalf("keyring restored from a pipe differs: %v", err)
	}
	// The restored state directory keeps the recovery key that opened the export.
	if pub, _ := os.ReadFile(filepath.Join(tmp, "new", recoveryPub)); string(pub) != base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())+"\n" {
		t.Fatalf("restored recovery.pub %q", pub)
	}
	// The web admin's download works as it is, through KELSO_RECOVERY_KEY_FILE and on stdin (the shape of
	// web/packages/sdk-ts/src/recovery.ts file()).
	fp := recoveryFingerprint(key.PublicKey().Bytes())
	download := "# Kelso gateway recovery key\n#\n# Gateway      https://gw.test\n# Fingerprint  " + fp + "\n#\n" +
		"#   KELSO_RECOVERY_KEY_FILE=/path/to/this-file kelso-gateway keys restore --from keyring-export.json\n\n" +
		encodeRecoveryKey(key) + "\n"
	df := filepath.Join(tmp, "kelso-recovery-key-"+fp+".txt")
	if err := os.WriteFile(df, []byte(download), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KELSO_RECOVERY_KEY_FILE", df)
	var out bytes.Buffer
	if err := run(context.Background(), []string{"keys", "restore", "--from", exp, "--state-dir", filepath.Join(tmp, "from-file")}, &out, io.Discard); err != nil ||
		!strings.Contains(out.String(), fp) {
		t.Fatalf("restore with the downloaded file: %v %s", err, out.String())
	}
	t.Setenv("KELSO_RECOVERY_KEY_FILE", "")
	if err := cmdKeys(context.Background(), "restore", []string{"--from", exp, "--state-dir", filepath.Join(tmp, "from-stdin")}, strings.NewReader(download), io.Discard, io.Discard); err != nil {
		t.Fatalf("restore with the downloaded file on stdin: %v", err)
	}
	t.Setenv("KELSO_RECOVERY_KEY", encodeRecoveryKey(key))
	t.Setenv("KELSO_RECOVERY_KEY_FILE", df)
	if err := cmdKeys(context.Background(), "restore", []string{"--from", exp, "--state-dir", filepath.Join(tmp, "both")}, strings.NewReader(""), io.Discard, io.Discard); err == nil {
		t.Fatal("took both KELSO_RECOVERY_KEY and KELSO_RECOVERY_KEY_FILE")
	}
}

// The files an operator names (tls bind --cert, keys export --out, keys restore --from, KELSO_RECOVERY_KEY_FILE and
// admin apps add --jwks-file) are opened as the caller, before the drop to the state's owner: here the drop makes their directory unreachable,
// as root's 0700 home or certbot's live/ is for the service user, and each command still works. Other commands drop
// before they start.
func TestOperatorFilesOpenBeforeTheDrop(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	tmp := t.TempDir()
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", filepath.Join(tmp, "state"))
	initJSON(t, "--origin", "https://gw.test")
	rkey, err := hpke.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeRecoveryPub(state{dir: filepath.Join(tmp, "state")}, rkey.PublicKey().Bytes(), false); err != nil {
		t.Fatal(err)
	}
	rk := []string{"", encodeRecoveryKey(rkey)}
	ops := filepath.Join(tmp, "operator")
	if err := os.Mkdir(ops, 0o700); err != nil {
		t.Fatal(err)
	}
	cert := filepath.Join(ops, "fullchain.pem")
	if err := os.Rename(certFile(t), cert); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(ops, "recovery.key")
	if err := os.WriteFile(key, []byte(rk[1]+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	drops := 0
	orig := dropToOwner
	t.Cleanup(func() { dropToOwner = orig; _ = os.Chmod(ops, 0o700) }) //nolint:gosec // G302: a directory, searchable by its owner
	dropToOwner = func(dir string, stderr io.Writer) error {
		drops++
		if err := os.Chmod(ops, 0); err != nil { // from here on the operator's files are out of reach
			t.Fatal(err)
		}
		return orig(dir, stderr)
	}
	reachable := func() {
		t.Helper()
		if err := os.Chmod(ops, 0o700); err != nil { //nolint:gosec // G302: a directory, searchable by its owner
			t.Fatal(err)
		}
	}

	if out := cli(t, "tls", "bind", "--cert", cert); !strings.Contains(out, "recorded 1 TLS key") {
		t.Fatalf("tls bind: %s", out)
	}
	reachable()
	exp := filepath.Join(ops, "keyring.export")
	if out := cli(t, "keys", "export", "--to-recovery-key", "--out", exp); !strings.Contains(out, exp) {
		t.Fatalf("keys export: %s", out)
	}
	reachable()
	if fi, err := os.Stat(exp); err != nil || fi.Size() == 0 || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the export: %v %v", fi, err)
	}
	t.Setenv("KELSO_RECOVERY_KEY_FILE", key)
	if out := cli(t, "keys", "restore", "--from", exp, "--state-dir", filepath.Join(tmp, "restored")); out == "" {
		t.Fatal("keys restore printed nothing")
	}
	reachable()
	if _, err := os.Stat(filepath.Join(tmp, "restored", "keyring.json")); err != nil {
		t.Fatal(err)
	}
	if drops != 3 {
		t.Fatalf("each command dropped once: %d", drops)
	}
	// A command that names no file drops before it starts.
	cli(t, "admin", "enrol-code")
	reachable()
	if drops != 4 {
		t.Fatalf("enrol-code: %d", drops)
	}
	jwks := filepath.Join(ops, "jwks.json")
	if err := os.WriteFile(jwks, []byte(`{"keys":[{"kty":"EC","crv":"P-256","kid":"e2e","use":"sig","alg":"ES256",`+
		`"x":"_HaYe5cKEi7v07Y2GkLaPsgRyS5v-BbbJRRulcUWbJs","y":"0uwkM_-A4XmRQ3CI_8MukRIK11PXnamCqnvQGaUuH-g"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := cli(t, "admin", "apps", "add", "--name", "Board", "--redirect-uri", "https://board.test/cb", "--jwks-file", jwks,
		"--scope", "ops:read", "--automation", "interactive"); !strings.Contains(out, "app_") {
		t.Fatalf("admin apps add: %s", out)
	}
	reachable()
	if drops != 5 {
		t.Fatalf("admin apps add: %d", drops)
	}

	// An export that fails after its file was created leaves no file behind.
	dropToOwner = orig
	bad := filepath.Join(tmp, "bad.export")
	if err := run(context.Background(), []string{"keys", "export", "--to-recovery-key", "--out", bad, "--state-dir", filepath.Join(tmp, "empty")},
		io.Discard, io.Discard); err == nil {
		t.Fatal("export without a recovery key")
	}
	if _, err := os.Stat(bad); !os.IsNotExist(err) {
		t.Fatalf("a failed export left %s: %v", bad, err)
	}
}
