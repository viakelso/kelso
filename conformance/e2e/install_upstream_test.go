package e2e

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/tlog"
	kelso "viakelso.com/kelso/sdk/go"
)

// TestInstallerSignInOptions: the installer's sign-in and confirmation options are checked before anything is
// downloaded or installed, and each refusal says what to give instead.
func TestInstallerSignInOptions(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	secret := filepath.Join(home, "secret")
	writeFile(t, secret, []byte("s3cret\n"))
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "LC_ALL=C",
		"KELSO_RELEASE_URL=file://" + filepath.Join(home, "no-release")}
	issuer := []string{"--upstream-issuer", "https://id.example.org", "--upstream-client-id", "kelso",
		"--upstream-client-secret-file", secret}
	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"an unknown sign-in", []string{"--sign-in", "password"}, "--sign-in is passkey or upstream"},
		{"an unknown confirmation method", []string{"--confirm", "sms"}, "--confirm is passkey, upstream or per_person"},
		{"upstream sign-in without the provider", []string{"--sign-in", "upstream"}, "--sign-in upstream needs --upstream-issuer"},
		{"upstream sign-in without the client", []string{"--sign-in", "upstream", "--upstream-issuer", "https://id.example.org"},
			"--sign-in upstream needs --upstream-issuer, --upstream-client-id"},
		{"confirmations at a provider without one", []string{"--confirm", "upstream"}, "--confirm upstream needs --sign-in upstream"},
		{"a provider without upstream sign-in", issuer, "--upstream-issuer and the other --upstream- options go with --sign-in upstream"},
		{"a plain-http issuer", []string{"--sign-in", "upstream", "--upstream-issuer", "http://id.example.org",
			"--upstream-client-id", "kelso", "--upstream-client-secret-file", secret}, "--upstream-issuer is an https URL"},
		{"an unreadable secret file", []string{"--sign-in", "upstream", "--upstream-issuer", "https://id.example.org",
			"--upstream-client-id", "kelso", "--upstream-client-secret-file", filepath.Join(home, "missing")}, "cannot read --upstream-client-secret-file"},
		{"a malformed client id", append([]string{"--sign-in", "upstream", "--upstream-client-id", "a b"}, issuer[:2]...), "the client id is malformed"},
		{"the floor passkey without upstream confirmations", append([]string{"--sign-in", "upstream", "--floor-passkey", "on"}, issuer...),
			"--floor-passkey goes with --confirm upstream or per_person"},
		{"a floor passkey that is neither on nor off", append([]string{"--sign-in", "upstream", "--confirm", "upstream", "--floor-passkey", "yes"}, issuer...),
			"--floor-passkey is on or off"},
		{"amr requirements without upstream confirmations", append([]string{"--sign-in", "upstream", "--upstream-amr-any", "mfa"}, issuer...),
			"--upstream-amr-any and --upstream-acr-any go with --confirm upstream or per_person"},
		{"a malformed amr list", append([]string{"--sign-in", "upstream", "--confirm", "upstream", "--upstream-amr-any", "mfa;rm -rf"}, issuer...),
			"--upstream-amr-any is a comma-separated list"},
		{"an invite for an owner", []string{"--invite", "owner"}, "--invite takes member, approver, auditor or admin"},
	} {
		out, err := runInstaller(t, env, "", c.args...)
		if err == nil || !strings.Contains(out, c.want) {
			t.Errorf("%s: %v, want %q in:\n%s", c.name, err, c.want, out)
		}
		if strings.Contains(out, "Downloading") {
			t.Errorf("%s: the installer downloaded before checking its options:\n%s", c.name, out)
		}
	}
	if out, _ := runInstaller(t, env, "", "--help"); !strings.Contains(out, "--sign-in passkey|upstream") ||
		!strings.Contains(out, "--confirm passkey|upstream|per_person") || !strings.Contains(out, "--floor-passkey on|off") ||
		!strings.Contains(out, "--upstream-client-secret-file FILE") || !strings.Contains(out, "--invite ROLE") {
		t.Errorf("--help doesn't explain the sign-in options:\n%s", out)
	}
}

// binaryInstall is an install of the release in binary mode, as root, on a clean host (TestInstallBinaryMode's
// setting): an existing Postgres with an empty schema the installer migrates, the system tools faked where they
// need root, the units' services started by the test as their units say.
type binaryInstall struct {
	w                  *world
	dir, prefix, units string
	env, args          []string // the installer's environment and arguments (a re-run's)
	answer             *io.PipeWriter
	inst               *proc
}

func (w *world) startBinaryInstall(args ...string) *binaryInstall {
	t := w.t
	t.Helper()
	r := newRelease(t)
	empty := testkit.NewMigratedDB(t, fstest.MapFS{})
	sep := "?"
	if strings.Contains(os.Getenv(testkit.EnvPG), "?") {
		sep = "&"
	}
	home := filepath.Join(w.dir, "host")
	in := &binaryInstall{w: w, dir: filepath.Join(home, "kelso"), prefix: filepath.Join(home, "bin"), units: filepath.Join(home, "units")}
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	in.env = []string{"KELSO_RELEASE_URL=file://" + r.dir,
		"KELSO_E2E_SERVICES=" + w.front.ServicesEnv(), "FAKE_ROOT_LOG=" + filepath.Join(home, "root.log"),
		"KELSO_SYSTEMD_UNIT_DIR=" + in.units,
		"KELSO_DATABASE_URL=" + empty.AppDSN, "KELSO_IDENTITY_DATABASE_URL=" + empty.IdentityDSN,
		"KELSO_MIGRATE_DATABASE_URL=" + os.Getenv(testkit.EnvPG) + sep + "search_path=" + empty.Schema,
		"KELSO_HOST_ENV_DIR=" + filepath.Join(home, "hostenv")}
	fake := fakeBins(t, rootFakes(t))
	for _, e := range w.baseEnv(home) {
		if p, ok := strings.CutPrefix(e, "PATH="); ok {
			e = "PATH=" + fake + string(os.PathListSeparator) + p
		}
		in.env = append(in.env, e)
	}
	answers, answer := io.Pipe()
	t.Cleanup(func() { _ = answer.Close() })
	in.answer = answer
	all := append([]string{installScript, "--mode", "binary", "--origin", w.origin, "--dir", in.dir, "--prefix", in.prefix,
		"--answers-from-stdin", "--listen", w.listen}, args...)
	in.args = all[1:]
	in.inst = w.start("install.sh", in.env, answers, "sh", all...)
	// Runs before the world's stopAll: an installer stopped early leaves `kelso-broker join` holding its output, and
	// the installer's own wait would never end. Its process tree (started here) is killed first.
	t.Cleanup(func() {
		select {
		case <-in.inst.Done:
		default:
			killTree(in.inst.Cmd.Process.Pid)
		}
	})
	return in
}

// killTree kills pid's descendants and then pid (Linux /proc; a process this test started).
func killTree(pid int) {
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "stat"))
		if err != nil {
			continue
		}
		// pid (comm) state ppid …; comm may hold spaces, so read after its closing parenthesis.
		f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+1:]))
		child, err1 := strconv.Atoi(e.Name())
		if len(f) > 1 && err1 == nil && f[1] == strconv.Itoa(pid) {
			killTree(child)
		}
	}
	if p, err := os.FindProcess(pid); err == nil {
		_ = p.Kill()
	}
}

// say answers the installer's next prompt.
func (in *binaryInstall) say(s string) {
	in.w.t.Helper()
	if _, err := io.WriteString(in.answer, s+"\n"); err != nil {
		in.w.t.Fatalf("answer the installer: %v\n%s", err, in.inst.Out.String())
	}
}

// wait waits for text matching re in the installer's output.
func (in *binaryInstall) wait(re string, d time.Duration) string {
	in.w.t.Helper()
	return in.w.waitOutput(in.inst, regexp.MustCompile(re), d)
}

// startGateway runs the gateway as its unit says, once the installer started the unit, and trusts the installer's
// local CA (as the owner imports it).
func (in *binaryInstall) startGateway() {
	w := in.w
	w.t.Helper()
	in.wait(`(fake systemctl: restart kelso-gateway)`, 120*time.Second)
	w.gid = in.wait(reGID.String(), time.Second)
	w.enrol = in.wait(reEnrol.String(), time.Second)
	_, gwRun := unitService(w.t, filepath.Join(in.units, "kelso-gateway.service"))
	self, err := os.ReadFile(filepath.Join(in.dir, "ca", "kelso-ca.pem"))
	if err != nil || !w.roots.AppendCertsFromPEM(self) {
		w.t.Fatalf("local CA: %v", err)
	}
	w.caFile = w.file("ca.pem", append(append([]byte{}, w.ca.PEM...), self...))
	w.releasePort()
	w.gateway = w.start("kelso-gateway (installed unit)", w.baseEnv(in.dir), nil, "sh", "-c", gwRun)
}

// joinBroker waits until the installer has approved the broker it joins and runs that broker as its unit says.
func (in *binaryInstall) joinBroker(b *browser) *brokerHost {
	w := in.w
	w.t.Helper()
	in.wait(`Join token (join_[a-z0-9]+) \(single use\), used now\.`, 60*time.Second)
	jc := regexp.MustCompile(`Join token (join_[a-z0-9]+) `).FindStringSubmatch(in.inst.Out.String())
	gid, err := gatewayid.ParseFingerprint(w.gid)
	if err != nil {
		w.t.Fatal(err)
	}
	tok := joinToken{ID: jc[1], GatewayIdentity: base64.RawURLEncoding.EncodeToString(gid)}
	h := &brokerHost{w: w, dir: filepath.Join(in.dir, "broker")}
	w.installerApproves(b, h, tok, in.inst)
	in.wait(`(fake systemctl: restart kelso-broker)`, 30*time.Second)
	_, brRun := unitService(w.t, filepath.Join(in.units, "kelso-broker.service"))
	h.run = w.start("kelso-broker (installed unit)", h.env(), nil, "sh", "-c", brRun)
	waitFor(w.t, "the broker to connect", 30*time.Second, func() bool { return w.brokerConnected(b, h.id) })
	return h
}

// githubAtHost answers the installer's first-connection prompts with GitHub, its OAuth app typed in and the consent
// given in b, and a read_write ceiling; it returns the connection's id once the installer is done.
func (in *binaryInstall) githubAtHost(b *browser) string {
	w := in.w
	w.t.Helper()
	in.wait(`(Connector \(github)`, 60*time.Second)
	in.say("github")
	in.say("") // label: the default
	in.say(fakes.GitHubClient.ID)
	in.say(fakes.GitHubClient.Secret)
	w.followOAuth(b, in.wait(`\n  (https://github\.com/login/oauth/authorize\?\S+)`, 30*time.Second))
	in.wait(`(Ceiling: read or read_write)`, 60*time.Second)
	in.say("read_write")
	in.say("") // ops: *
	in.say("") // raw: deny
	_ = in.answer.Close()
	select {
	case <-in.inst.Done:
	case <-time.After(60 * time.Second):
		w.t.Fatalf("the installer didn't finish:\n%s", in.inst.Out.String())
	}
	if in.inst.Err != nil {
		w.t.Fatalf("installer: %v\n%s", in.inst.Err, in.inst.Out.String())
	}
	con := regexp.MustCompile(`\((con_[a-z0-9]+)\) is ready`).FindStringSubmatch(in.inst.Out.String())
	if con == nil {
		w.t.Fatalf("no connection id in:\n%s", in.inst.Out.String())
	}
	return con[1]
}

// TestInstallUpstreamMode covers the installer in upstream mode, with exitFlowOne run on what it installed:
// the one-line installer in binary mode, as root, with sign-in and confirmations at the workspace's identity
// provider (the fake), no passkey anywhere. The installer shows the URLs to register at the provider and the hosts
// it pinned from the discovery document, asks to confirm them, sets the confirmation method with the floor passkey
// off and the amr requirement given, and prints the invite commands asked for. The owner then links their identity
// with the enrol code, signs in, approves a held write and activates a widening policy, each by a
// fresh sign-in at the provider, and an auditor verifies the decision offline from an audit export.
func TestInstallUpstreamMode(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	p := w.startProvider(fakes.OIDCOptions{})
	in := w.startBinaryInstall("--sign-in", "upstream", "--upstream-issuer", p.Issuer, "--upstream-client-id", p.clientID,
		"--upstream-client-secret-file", p.secretFile, "--upstream-ca-file", p.caFile, "--upstream-allow-private-network",
		"--confirm", "upstream", "--floor-passkey", "off", "--upstream-amr-any", "mfa,hwk",
		"--invite", "member", "--invite", "admin")

	// What to register at the provider, then the hosts pinned from its discovery document, confirmed before the
	// gateway starts.
	in.wait(`(Register kelso at the provider)`, 120*time.Second)
	host := strings.TrimPrefix(p.Issuer, "https://")
	in.wait(`(Are these your provider's hosts\?)`, 30*time.Second)
	out := in.inst.Out.String()
	for _, want := range []string{
		"Redirect URI (sign-in, linking and confirmations):\n\n    " + w.origin + "/auth/upstream/callback\n",
		"Post-logout redirect URI:\n\n    " + w.origin + "/\n",
		"client id " + p.clientID,
		"\n  " + host + "\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the installer doesn't show %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, p.secret) {
		t.Fatal("the installer printed the provider's client secret")
	}
	in.say("yes")
	in.startGateway()
	out = in.inst.Out.String()
	for _, want := range []string{"method                  upstream", "floor passkey           off",
		"Link the owner's sign-in at the identity provider", "no passkey is needed",
		"delete your own copy, " + p.secretFile} {
		if !strings.Contains(out, want) {
			t.Errorf("the installer's confirmation settings or first-run section lack %q:\n%s", want, out)
		}
	}
	gwEnv, err := os.ReadFile(filepath.Join(in.dir, "etc", "gateway", "gateway.env"))
	if err != nil || !bytes.Contains(gwEnv, []byte("KELSO_UPSTREAM_CA_FILE='"+filepath.Join(in.dir, "etc", "gateway", "upstream_ca.pem")+"'\n")) {
		t.Fatalf("gateway.env doesn't name the provider's CA (serve reads it): %v\n%s", err, gwEnv)
	}
	if fi, err := os.Stat(filepath.Join(in.dir, "etc", "gateway", "upstream_ca.pem")); err != nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("the provider's CA file: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(filepath.Dir(in.dir), "root.log")); bytes.Contains(b, []byte(p.secret)) {
		t.Error("the client secret went on a command line")
	}

	step := func(s string) { t.Logf("=== %s", s) }
	step("exit flow 1: the owner links their identity at the provider with the enrol code; no passkey anywhere")
	in.wait(`(Joining the broker on this host)`, 60*time.Second)
	b := newBrowser(t, w).atProvider(p, "owner-sub")
	if me := b.linkWithEnrolCode(w.enrol); !strings.Contains(fmt.Sprint(me["roles"]), "owner") {
		t.Fatalf("the linked principal %v is not the owner", me)
	}
	b.signInUpstream()
	b.noPasskeys(t)
	w.owner = b
	in.joinBroker(b)
	con := in.githubAtHost(b)
	if !regexp.MustCompile(`\nInvite your team\n(?s:.*)\n    kelso team invite --role member\n(?s:.*)\n    kelso team invite --role admin\n`).MatchString(in.inst.Out.String()) {
		t.Errorf("the installer doesn't print the invites asked for:\n%s", in.inst.Out.String())
	}
	w.exitFlowOne(b, con, func(file string) {
		home := filepath.Dir(in.dir)
		env := append(w.baseEnv(home), "KELSO_HOST_ENV_DIR="+filepath.Join(home, "hostenv"))
		if out, errOut, err := w.run("kelso-gateway admin audit-export", env, "", filepath.Join(in.prefix, "kelso-gateway"),
			"admin", "audit-export", "--out", file); err != nil {
			t.Fatalf("admin audit-export: %v\n%s%s", err, out, errOut)
		}
	})

	// The provider as stored: what a confirmation must carry and the hosts pinned.
	stored := func() (amr, hosts string) {
		t.Helper()
		var page struct {
			Items []struct {
				AmrAny       []string `json:"amr_any"`
				AllowedHosts []string `json:"allowed_hosts"`
			} `json:"items"`
		}
		b.must(http.StatusOK, request{method: "GET", route: "/v1/admin/identity-providers"}).decode(t, &page)
		if len(page.Items) != 1 {
			t.Fatalf("identity providers: %+v", page)
		}
		return fmt.Sprint(page.Items[0].AmrAny), fmt.Sprint(page.Items[0].AllowedHosts)
	}
	amr, hosts := stored()
	if amr != "[mfa hwk]" || hosts != "["+host+"]" {
		t.Fatalf("the provider as installed: amr_any %s, allowed_hosts %s", amr, hosts)
	}
	step("a re-run with another amr requirement, its hosts answered no: the provider is left as it was")
	out, err = runInstaller(t, in.env, "no\n", append(slices.Clone(in.args), "--upstream-amr-any", "hwk")...)
	if a, h := stored(); a != amr || h != hosts {
		t.Fatalf("a re-run answered no changed the provider: amr_any %s, allowed_hosts %s\n%s", a, h, out)
	}
	if err == nil || !strings.Contains(out, "the provider is unchanged") {
		t.Fatalf("the re-run answered no: %v\n%s", err, out)
	}

	step("the provider moves its endpoints to a second host: a re-run shows the new list and, confirmed, accepts it")
	p.oidc.SetEndpointsOnOtherHost(true)
	other := strings.TrimPrefix(p.oidc.OtherHost, "https://")
	out, err = runInstaller(t, in.env, "yes\n", in.args...)
	if err != nil || !strings.Contains(out, "\n  "+other+"\n") {
		t.Fatalf("the re-run after the hosts changed: %v\n%s", err, out)
	}
	if _, h := stored(); h != fmt.Sprint([]string{host, other}) {
		t.Fatalf("the accepted hosts: %s", h)
	}
	in.deprovisionByEvent(p, b)
	newBrowser(t, w).atProvider(p, "owner-sub").signInUpstream()
}

// deprovisionByEvent is ADR-0027 §8 on an install: the operator gives the gateway the provider's events secret on
// the host (as a Zitadel target's signing key), and the provider's signed user.deactivated for the owner ends the
// owner's session (b) at once; delivered again it is accepted and changes nothing. A fresh sign-in at the provider
// works afterwards.
func (in *binaryInstall) deprovisionByEvent(p *provider, b *browser) {
	w, t := in.w, in.w.t
	t.Helper()
	t.Logf("=== the provider deprovisions the owner with a signed event: their session ends at once")
	unit, _ := unitService(t, filepath.Join(in.units, "kelso-gateway.service"))
	envFile := regexp.MustCompile(`(?m)^EnvironmentFile=(.+)$`).FindStringSubmatch(unit)[1]
	secret := canary.New("upstream-events-secret")
	adm := w.start("kelso-gateway admin upstream set (events)", append(w.baseEnv(in.dir), "KELSO_UPSTREAM_EVENTS_SECRET="+secret), nil,
		"sh", "-c", "set -a; . "+envFile+"; set +a; exec "+filepath.Join(in.prefix, "kelso-gateway")+
			" admin upstream set --events-subject /aggregateID --events-type /event_type --json")
	select {
	case <-adm.Done:
	case <-time.After(60 * time.Second):
		t.Fatalf("admin upstream set didn't finish:\n%s", adm.Out.String())
	}
	var out struct {
		EventsURL       string `json:"events_url"`
		EventsSecretSet bool   `json:"events_secret_set"`
		EventsType      string `json:"events_type"`
	}
	printed := adm.Out.String()
	printed = printed[max(strings.Index(printed, "{"), 0):]
	if adm.Err != nil || json.Unmarshal([]byte(strings.TrimSpace(printed)), &out) != nil || !out.EventsSecretSet || out.EventsURL == "" ||
		out.EventsType != "/event_type" {
		t.Fatalf("admin upstream set with the events secret: %v\n%s", adm.Err, adm.Out.String())
	}
	b.must(http.StatusOK, request{method: "GET", route: "/v1/me"})
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: w.roots, MinVersion: tls.VersionTLS12}}}
	ev := fakes.OIDCEvent{URL: out.EventsURL, Type: "user.deactivated", Subject: "owner-sub", Secret: secret}
	ev.At = time.Now()
	for i := range 2 {
		if status, err := p.oidc.SendEvent(context.Background(), hc, ev); err != nil || status != http.StatusAccepted {
			t.Fatalf("event delivery %d: %d %v", i+1, status, err)
		}
	}
	if r := b.call(request{method: "GET", route: "/v1/me"}); r.status != http.StatusUnauthorized {
		t.Fatalf("the owner's session after the event: %d %s", r.status, r.body)
	}
}

// exitFlowOne is the upstream sign-in flow on an install whose owner (b) confirms at the provider and has no passkey:
// adopt the connection, sign in the CLI (device and top level), approve a held write, activate a widening policy
// through the CLI's hand-off, each by a fresh sign-in at the provider, and verify the decision offline from an audit
// export, which export writes on the gateway's host.
func (w *world) exitFlowOne(b *browser, con string, export func(file string)) {
	t := w.t
	t.Helper()
	step := func(s string) { t.Logf("=== %s", s) }
	step("adopt the host's GitHub connection: a step-up at the provider")
	if c := w.adopt(b, con, "github", "approve-writes"); c.AccountID == nil {
		t.Fatalf("adopted connection %+v", c)
	}
	step("the CLI signs in: the device and the top level confirmed at the provider")
	cli := w.newCLI("owner-cli")
	cli.login(b)
	cli.loginAdmin(b)

	step("an agent's write is held and approved once by a fresh sign-in at the provider")
	ag, _ := cli.newAgent("e2e-agent", "--connections", "github", "--ttl", "1h", "--resource", "api")
	r := ag.op("github", "github.issue.create", map[string]any{"owner": "kelso-test", "name": "widgets",
		"title": "Held for an upstream approval", "body": "from the e2e agent"})
	if r.status != http.StatusAccepted {
		t.Fatalf("issue create: %d %s, want 202", r.status, r.body)
	}
	var held heldCall
	r.decode(t, &held)
	b.approve(held.Approval.ID, "github.issue.create")
	if done := ag.wait(held.Approval.ID); status(done) != "executed" {
		t.Fatalf("the approved write: %v", done)
	}

	step("a widening policy activation from the CLI, confirmed at the provider on the /step-up page")
	narrowed, previous := cli.limitAgentRepos("kelso-test/widgets")
	if out, stepped := cli.runWithStepUp(b, "policy", "activate", fmt.Sprint(previous), "--no-browser"); !stepped {
		t.Fatalf("rolling back to version %d (it removes a deny rule) asked for no confirmation:\n%s", previous, out)
	}
	if v := cli.activePolicy(); v.Version != previous || v.Version == narrowed {
		t.Fatalf("active policy version %d after the rollback, want %d", v.Version, previous)
	}

	step("kelso audit verify-approval verifies the decision offline, from an audit export")
	w.waitCheckpointed(b, ag, held.Approval.ID)
	w.verifyUpstreamDecisionOffline(b, held.Approval.ID, export)
	b.noPasskeys(t)
}

// verifyUpstreamDecisionOffline has an auditor with no session, only the log key, verify the approval from the
// workspace's audit export. The audit list can't stand in for the export: it leaves out the evidence, which holds the
// approver's ID token.
func (w *world) verifyUpstreamDecisionOffline(b *browser, apr string, export func(file string)) {
	t := w.t
	t.Helper()
	listed := 0
	l := w.readAuditLog(b)
	for _, raw := range l.entries {
		r, err := kelso.ParseAuditRecord(raw)
		if err != nil {
			t.Fatal(err)
		}
		if tlog.EntryField(r.Entry, "event") != tlog.EventApprovalDecided {
			continue
		}
		listed++
		if !r.Redacted || len(r.Salt) != 0 || tlog.EntryField(r.Entry, "evidence") != "" || tlog.EntryField(r.Content, "evidence") != "" {
			t.Errorf("the audit list shows the evidence of a decision confirmed at the provider (entry %d)", r.Seq)
		}
	}
	if listed == 0 {
		t.Fatal("the audit list has no approval.decided entry")
	}
	auditor := w.newCLI("auditor")
	file := filepath.Join(auditor.dir, "audit.jsonl")
	export(file)
	args := []string{"audit", "verify-approval", apr, "--export", file, "--json"}
	for _, k := range l.vkeys {
		args = append(args, "--vkey", k)
	}
	out := auditor.must("", args...)
	var res struct {
		OK        bool `json:"ok"`
		Decisions []struct {
			Op       string          `json:"op"`
			Method   string          `json:"method"`
			Upstream json.RawMessage `json:"upstream"`
		} `json:"decisions"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || !res.OK || len(res.Decisions) != 1 ||
		res.Decisions[0].Method != "upstream" || len(res.Decisions[0].Upstream) == 0 {
		t.Fatalf("verify-approval --export: %v %s", err, tail(out, 2000))
	}
}
