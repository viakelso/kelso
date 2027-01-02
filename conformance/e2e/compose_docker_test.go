package e2e

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/gatewayid"
)

// envDocker enables TestInstallComposeWithDocker. The test needs Docker with the compose plugin and, already pulled
// (it pulls nothing), the pinned Postgres and distroless images and registry:2; it talks to them on loopback only.
const envDocker = "KELSO_E2E_DOCKER"

// docker runs a docker command and returns its output, failing the test on an error.
func docker(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("docker", args...) //nolint:gosec // G204: docker with the test's own arguments
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out.String())
	}
	return strings.TrimSpace(out.String())
}

// TestInstallComposeWithDocker runs the default install for real: --mode compose with a self-signed certificate.
// The kelso images are built from deploy/Dockerfile with static binaries of this tree and pushed to a registry on
// loopback, so the release names them by digest as a real one does. Postgres creates the roles from the initdb
// script, the installer runs the migrations as kelso_owner, the gateway serves the self-signed certificate, the
// owner enrols, the broker joins with --binding-only and connects; every container runs hardened; the broker comes back
// by itself after everything that stops or replaces the gateway's container; a second run keeps the installation.
func TestInstallComposeWithDocker(t *testing.T) {
	installComposeWithDocker(t, false)
}

// TestInstallComposeUpstreamWithDocker is the same install in upstream mode: sign-in and confirmations at
// the fake identity provider, with its CA and the client secret file mounted into the gateway's container. The
// provider runs in a container on the install's network as "idp" (conformance/cmd/kelso-fake-oidc), so the gateway
// reaches it with no traffic from a container to the host, and the test's browsers reach it on a loopback port. The
// owner links their identity with the enrol code and the installer then approves the broker it started; no
// passkey anywhere. The re-run with the same options confirms the provider's hosts again. Its origin is a name,
// not localhost, so the broker reaches the gateway by that name as it would through DNS: a container on the edge network
// carries it and forwards to the gateway.
func TestInstallComposeUpstreamWithDocker(t *testing.T) {
	installComposeWithDocker(t, true)
}

func installComposeWithDocker(t *testing.T, upstream bool) {
	if os.Getenv(envDocker) != "1" {
		t.Skip(envDocker + "=1 runs the compose install with Docker")
	}
	w := newWorld(t)
	compose, err := os.ReadFile(filepath.Join(composeDir, "compose.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	dockerfile, err := os.ReadFile(filepath.Join(repoRoot, "deploy", "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	pg := regexp.MustCompile(`image: (\S+postgres@sha256:[0-9a-f]{64})`).FindSubmatch(compose)
	base := regexp.MustCompile(`(?m)^FROM (\S+)`).FindSubmatch(dockerfile)
	for _, img := range []string{string(pg[1]), string(base[1]), "registry:2"} {
		if exec.Command("docker", "image", "inspect", img).Run() != nil { //nolint:gosec // G204: images this repository pins
			t.Fatalf("%s is not pulled; this test pulls nothing (docker pull %s)", img, img)
		}
	}
	// Static release binaries (the images are distroless/static), built from this tree.
	bin := t.TempDir()
	for _, b := range []struct{ module, pkg, out string }{
		{"gateway", "./cmd/kelso-gateway", "kelso-gateway"},
		{"broker", "./cmd/kelso-broker", "kelso-broker"},
		{"conformance", "./cmd/kelso-fake-oidc", "kelso-fake-oidc"}, // not in the images: the provider's container
	} {
		cmd := exec.Command(goTool(), "build", "-trimpath", "-ldflags", "-X main.version="+e2eVersion, "-o", filepath.Join(bin, b.out), b.pkg) //nolint:gosec // G204: the go tool on fixed packages
		cmd.Dir = filepath.Join(repoRoot, b.module)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", b.pkg, err, out)
		}
	}

	// The licence files the Dockerfile copies; the dependencies' notices are a release's own (scripts/notices.sh).
	if err := os.Mkdir(filepath.Join(bin, "licenses"), 0o755); err != nil { //nolint:gosec // G301: public files in an image
		t.Fatal(err)
	}
	license, err := os.ReadFile(filepath.Join(repoRoot, "LICENSE"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "licenses", "LICENSE"), license, 0o644); err != nil { //nolint:gosec // G306: a public file in an image
		t.Fatal(err)
	}

	// A registry on loopback, so the images have digests to pin.
	reg := docker(t, "run", "-d", "--rm", "-p", "127.0.0.1::5000", "registry:2")
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", reg).Run() }) //nolint:gosec // G204: the registry this test started
	regAddr := docker(t, "port", reg, "5000/tcp")
	images := map[string]string{}
	for _, name := range []string{"kelso-gateway", "kelso-broker"} {
		tag := regAddr + "/" + name + ":e2e"
		docker(t, "build", "-q", "-f", filepath.Join(repoRoot, "deploy", "Dockerfile"), "--build-arg", "BINARY="+name, "-t", tag, bin)
		var digest string
		waitFor(t, "the push of "+name, 60*time.Second, func() bool {
			out, err := exec.Command("docker", "push", tag).CombinedOutput() //nolint:gosec // G204: the image this test built
			if err != nil {
				return false
			}
			m := regexp.MustCompile(`digest: (sha256:[0-9a-f]{64})`).FindSubmatch(out)
			if m != nil {
				digest = string(m[1])
			}
			return m != nil
		})
		images[name] = regAddr + "/" + name + "@" + digest
	}
	r := newRelease(t)
	r.sign(t, r.manifest(t, images))

	project := make([]byte, 4)
	_, _ = rand.Read(project)
	name := "kelso-e2e-" + hex.EncodeToString(project)
	dir := filepath.Join(w.dir, "kelso")
	env := append(installEnv(t, w.dir, r, nil), "COMPOSE_PROJECT_NAME="+name)
	for _, k := range []string{"DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CONTEXT"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	if _, ok := os.LookupEnv("DOCKER_CONFIG"); !ok {
		env = append(env, "DOCKER_CONFIG="+filepath.Join(os.Getenv("HOME"), ".docker")) // the compose plugin
	}
	var p *provider
	if upstream {
		// The install's edge network, made first so the provider's container is on it when the installer's one-off
		// containers fetch its discovery document; compose takes it over by its labels, and down removes it.
		edge := name + "_edge"
		docker(t, "network", "create", "--label", "com.docker.compose.project="+name,
			"--label", "com.docker.compose.network=edge", edge)
		t.Cleanup(func() { _ = exec.Command("docker", "network", "rm", edge).Run() }) //nolint:gosec // G204: the network this test made; gone after down
	}
	dc := func(args ...string) string {
		return docker(t, append([]string{"compose", "--project-directory", dir, "-f", filepath.Join(dir, "compose.yaml"), "-p", name}, args...)...)
	}
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := exec.Command("docker", "compose", "-p", name, "logs", "--no-color", "--tail", "60").CombinedOutput() //nolint:gosec // G204: this test's project
			t.Logf("compose logs:\n%s", out)
		}
		_ = exec.Command("docker", "compose", "--project-directory", dir, "-f", filepath.Join(dir, "compose.yaml"), "-p", name, //nolint:gosec // G204: this test's project
			"down", "-v", "--remove-orphans").Run()
	})

	listen := ""
	if upstream {
		const host = "gw.example.test"
		_, port, _ := strings.Cut(strings.TrimPrefix(w.origin, "https://"), ":")
		w.origin = "https://" + host + ":" + port
		// Published on Docker's own bridge address: not loopback, and reachable from this host alone.
		listen = docker(t, "network", "inspect", "bridge", "--format", "{{(index .IPAM.Config 0).Gateway}}") + ":" + port
		fwd := docker(t, "run", "-d", "--rm", "--network", name+"_edge", "--network-alias", host, "--user", "70:70", "--read-only",
			"--cap-drop", "ALL", "--entrypoint", "nc", string(pg[1]), "-lk", "-p", port, "-e", "nc", "gateway", port)
		t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", fwd).Run() }) //nolint:gosec // G204: the container this test started
		p = w.startProviderContainer(name+"_edge", filepath.Join(bin, "kelso-fake-oidc"), string(base[1]))
		w.browserHosts[host] = listen
	}

	answers, answer := io.Pipe()
	t.Cleanup(func() { _ = answer.Close() })
	args := []string{installScript, "--mode", "compose", "--dir", dir, "--origin", w.origin, "--answers-from-stdin"}
	if upstream {
		args = append(args, "--listen", listen)
	}
	rerunStdin := ""
	if upstream {
		args = append(args, "--sign-in", "upstream", "--upstream-issuer", p.Issuer, "--upstream-client-id", p.clientID,
			"--upstream-client-secret-file", p.secretFile, "--upstream-ca-file", p.caFile, "--upstream-allow-private-network",
			"--confirm", "upstream", "--floor-passkey", "off", "--upstream-amr-any", "mfa")
		rerunStdin = "yes\n" // the provider's hosts, confirmed again
	}
	w.releasePort() // the installer refuses a port that somebody listens on
	inst := w.start("install.sh (compose)", env, answers, "sh", args...)
	if upstream {
		w.waitOutput(inst, regexp.MustCompile(`(Are these your provider's hosts\?)`), 5*time.Minute)
		if strings.Contains(inst.Out.String(), p.secret) {
			t.Fatal("the installer printed the provider's client secret")
		}
		_, _ = io.WriteString(answer, "yes\n")
	}

	// init in a container (the migrations as kelso_owner), then the gateway, with the certificate the installer made.
	w.enrol = w.waitOutput(inst, reEnrol, 5*time.Minute)
	w.gid = w.waitOutput(inst, reGID, time.Second)
	self, err := os.ReadFile(filepath.Join(dir, "secrets", "tls_cert.pem"))
	if err != nil || !w.roots.AppendCertsFromPEM(self) {
		t.Fatalf("self-signed certificate: %v", err)
	}
	w.waitOutput(inst, regexp.MustCompile(`Open:\n\n    (https://\S+/enrol)\n`), 5*time.Minute)
	// The enrol URL is printed once the gateway answers; then the installer joins the broker.
	w.waitOutput(inst, regexp.MustCompile(`(Joining the broker on this host)`), 5*time.Minute)
	b := newBrowser(t, w)
	if upstream {
		b.atProvider(p, "owner-sub")
		if me := b.linkWithEnrolCode(w.enrol); !strings.Contains(fmt.Sprint(me["roles"]), "owner") {
			t.Fatalf("the linked principal %v is not the owner", me)
		}
		b.signInUpstream()
	} else {
		b.enrol(w.enrol)
		b.signIn()
	}
	w.owner = b

	// The broker joins from its container with the token init minted (untyped), trusting the self-signed gateway
	// through the TLS binding alone; the installer approves it once the owner has a way in.
	w.waitOutput(inst, regexp.MustCompile(`Join token (join_[a-z0-9]+) \(single use\), used now\.`), 60*time.Second)
	out := inst.Out.String()
	if strings.Contains(out, "kelso-recovery") || strings.Contains(out, "kelso_join_") {
		t.Fatalf("the installer printed a recovery key or a join token:\n%s", out)
	}
	jc := regexp.MustCompile(`Join token (join_[a-z0-9]+) `).FindStringSubmatch(out)
	gid, err := gatewayid.ParseFingerprint(w.gid)
	if err != nil {
		t.Fatal(err)
	}
	tok := joinToken{ID: jc[1], GatewayIdentity: base64.RawURLEncoding.EncodeToString(gid)}
	h := &brokerHost{w: w}
	w.installerApproves(b, h, tok, inst)
	waitFor(t, "the broker to connect", 2*time.Minute, func() bool { return w.brokerConnected(b, h.id) })
	_ = answer.Close()
	select {
	case <-inst.Done:
	case <-time.After(2 * time.Minute):
		t.Fatalf("the installer didn't finish:\n%s", inst.Out.String())
	}
	if inst.Err != nil || !strings.Contains(inst.Out.String(), "\nDone\nOpen kelso:\n\n    "+w.origin+"\n\n") ||
		!strings.Contains(inst.Out.String(), "Sign in with the CLI:\n\n    "+dir+"/kelso login ") {
		t.Fatalf("installer: %v\n%s", inst.Err, inst.Out.String())
	}

	// The schema belongs to kelso_owner, who ran the migrations; the gateway logs in as kelso_app.
	owners := dc("exec", "-T", "postgres", "psql", "-U", "postgres", "-d", "kelso", "-Atc",
		"SELECT DISTINCT tableowner FROM pg_tables WHERE schemaname = 'public'")
	if owners != "kelso_owner" {
		t.Errorf("the tables belong to %q, want kelso_owner", owners)
	}
	// Every container is hardened as compose.yaml says.
	for _, svc := range []string{"postgres", "gateway", "broker"} {
		id := dc("ps", "-q", svc)
		got := docker(t, "inspect", "--format",
			"{{.Config.User}}|{{.HostConfig.ReadonlyRootfs}}|{{.HostConfig.CapDrop}}|{{.HostConfig.SecurityOpt}}|{{.State.Running}}", id)
		f := strings.Split(got, "|")
		if f[0] == "" || f[0] == "0" || strings.HasPrefix(f[0], "0:") || strings.HasPrefix(f[0], "root") || f[1] != "true" ||
			f[2] != "[ALL]" || !strings.Contains(f[3], "no-new-privileges") || f[4] != "true" {
			t.Errorf("%s runs as %s", svc, got)
		}
	}

	// The broker is on the edge network alone, whatever the origin: no way to Postgres.
	broker := docker(t, "inspect", "--format", "{{.HostConfig.NetworkMode}} {{range $n, $_ := .NetworkSettings.Networks}}{{$n}} {{end}}",
		dc("ps", "-q", "broker"))
	if want := name + "_edge " + name + "_edge"; strings.TrimSpace(broker) != want {
		t.Errorf("the broker's networks are %q, want %q", broker, want)
	}

	if upstream {
		b.noPasskeys(t)
		if secret, err := os.ReadFile(filepath.Join(dir, "secrets", "upstream_client_secret")); err == nil || !os.IsNotExist(err) {
			t.Errorf("the client secret file stays in the install directory: %q %v", secret, err)
		}
	}

	if !upstream {
		w.brokerSurvivesRestarts(b, h.id, dir, string(pg[1]), dc)
	}

	// A second run goes on in place: no new join, the broker comes back on its enrolment.
	out, err = runInstaller(t, env, rerunStdin, args[1:]...)
	if err != nil || !strings.Contains(out, "Already on kelso v0.0.0-e2e\nGateway identity: "+w.gid) {
		t.Fatalf("re-run: %v\n%s", err, out)
	}
	// The scripts in the install folder are the commands that the pages name, for the programs in the containers.
	for name, arg := range map[string][]string{"kelso-broker": {"status"}, "kelso-gateway": {"admin", "enrol-code", "--check"}} {
		cmd := exec.Command(filepath.Join(dir, name), arg...)          //nolint:gosec // G204: what the installer wrote
		cmd.Env = append(env, "KELSO_GATEWAY_IMAGE=nothing.invalid/x") // compose prefers the shell's to .env's
		if b, err := cmd.CombinedOutput(); err != nil || name == "kelso-broker" && !strings.Contains(string(b), h.id) {
			t.Errorf("%s %v: %v\n%s", name, arg, err, b)
		}
	}
	waitFor(t, "the broker to reconnect", 2*time.Minute, func() bool { return w.brokerConnected(b, h.id) })
}

// brokerSurvivesRestarts: after whatever stops, ends or replaces the gateway's container, the broker is connected again
// and nobody has to do anything. Its own container is left alone in the first three cases.
func (w *world) brokerSurvivesRestarts(b *browser, broker, dir, image string, dc func(args ...string) string) {
	t := w.t
	t.Helper()
	started := func(svc string) string {
		return docker(t, "inspect", "--format", "{{.Id}} {{.State.StartedAt}}", dc("ps", "-a", "-q", svc))
	}
	connects := func(t *testing.T, before string) {
		t.Helper()
		waitFor(t, "another start of the gateway", time.Minute, func() bool { return started("gateway") != before })
		waitFor(t, "the gateway to answer", time.Minute, func() bool {
			res, err := b.hc.Get(w.origin + "/healthz")
			if err == nil {
				_ = res.Body.Close()
			}
			return err == nil // any answer: the browser's session cookie alone gets a 401 there
		})
		waitFor(t, "the broker to connect again", 2*time.Minute, func() bool { return w.brokerConnected(b, broker) })
	}
	for _, tc := range []struct {
		name string
		do   func(t *testing.T)
		same bool // the broker's container wasn't touched
	}{
		{"the gateway is restarted", func(*testing.T) { dc("restart", "gateway") }, true},
		{"the gateway crashes", func(*testing.T) {
			// SIGQUIT ends a Go program with an error; the restart policy starts it again.
			docker(t, "run", "--rm", "--pid", "container:"+dc("ps", "-q", "gateway"), "--user", "65532:65532", "--network", "none",
				"--entrypoint", "kill", image, "-QUIT", "1")
		}, true},
		{"the gateway gets a new container", func(t *testing.T) {
			f, err := os.OpenFile(filepath.Join(dir, "gateway.env"), os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = f.WriteString("KELSO_ADMIN_SESSION_MAX=11h\n")
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			dc("up", "-d")
		}, true},
		{"everything is restarted", func(*testing.T) { dc("restart") }, false},
		// As after a restart of the machine: each container is started by itself, in any order.
		{"everything stops, and the broker starts first", func(*testing.T) {
			ids := map[string]string{}
			for _, svc := range []string{"postgres", "gateway", "broker"} {
				ids[svc] = dc("ps", "-q", svc)
			}
			dc("stop")
			docker(t, "start", ids["broker"])
			docker(t, "start", ids["gateway"])
			docker(t, "start", ids["postgres"])
		}, false},
	} {
		gateway, own := started("gateway"), started("broker")
		tc.do(t)
		t.Log(tc.name)
		connects(t, gateway)
		if tc.same && started("broker") != own {
			t.Errorf("%s: the broker's container was started again", tc.name)
		}
	}
}

// startProviderContainer runs the fake provider (conformance/cmd/kelso-fake-oidc, the static binary bin) in a
// container of image on network as "idp", the name the gateway's containers reach it by: its issuer is
// https://idp:8443. The issuer and control ports are published on loopback; the browsers dial idp there. The
// container goes when the test ends, before the network.
func (w *world) startProviderContainer(network, bin, image string) *provider {
	t := w.t
	t.Helper()
	id := docker(t, "run", "-d", "--rm", "--network", network, "--network-alias", "idp",
		"-p", "127.0.0.1::8443", "-p", "127.0.0.1::8080", "--read-only", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "-v", bin+":/kelso-fake-oidc:ro", "--entrypoint", "/kelso-fake-oidc",
		image, "-name", "idp", "-listen", ":8443", "-control", ":8080")
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := exec.Command("docker", "logs", "--tail", "40", id).CombinedOutput() //nolint:gosec // G204: the container this test started
			t.Logf("provider container logs:\n%s", out)
		}
		_ = exec.Command("docker", "rm", "-f", id).Run() //nolint:gosec // G204: the container this test started
	})
	p := &provider{control: "http://" + docker(t, "port", id, "8080/tcp")}
	w.browserHosts = map[string]string{"idp": docker(t, "port", id, "8443/tcp")}
	get := func(path string) ([]byte, error) {
		res, err := http.Get(p.control + path)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%s: %d", path, res.StatusCode)
		}
		return io.ReadAll(res.Body)
	}
	var issuer []byte
	waitFor(t, "the provider's container to answer", 30*time.Second, func() bool {
		var err error
		issuer, err = get("/issuer")
		return err == nil
	})
	if p.Issuer = string(issuer); p.Issuer != "https://idp:8443" {
		t.Fatalf("the provider's issuer is %q", p.Issuer)
	}
	caPEM, err := get("/ca")
	if err != nil {
		t.Fatal(err)
	}
	p.setUp(w, caPEM, func(c fakes.OIDCControlClient) { p.post(t, "/register", c) })
	return p
}
