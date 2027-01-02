package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/grant"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/tunnel/tunneltest"
	"viakelso.com/kelso/conformance/fakes"
)

// testFilesManifests have file downloads (test manifests, not the real connectors'): filesvc with an inject host and a
// cred: none host, and selfhost whose fence and inject file host both take config.
var testFilesManifests = []string{
	`{"id":"filesvc","version":"1.0.0","contract":1,
 "auth":{"variants":[{"id":"pat","kind":"bearer","header":{"name":"Authorization","scheme":"Bearer"}}]},
 "account":{"id":"/id","probe":{"method":"GET","path":"/user"},"steady":"always"},
 "fence":{"default":["https://api.filesvc.test/"]},
 "files":{"hosts":[
   {"id":"media","host":"media.filesvc.test","cred":"inject","note":"the service's own media host"},
   {"id":"store","host":"blob.storage.test","cred":"none"}]},
 "ops":[
  {"id":"filesvc.meta.get","version":1,"kind":"read","risk":1,"effects":[],"routes":[{"method":"GET","path":"/meta/{id}"}]},
  {"id":"filesvc.file.download","version":1,"kind":"read","risk":1,"effects":[],"transfer":"download",
   "reads":["filesvc.meta.get"],"routes":[{"method":"GET","path":"/files/{id}/content","file":true}],"bind":["id"],
   "file":{"binding":"route"}},
  {"id":"filesvc.blob.download","version":1,"kind":"read","risk":1,"effects":[],"transfer":"download",
   "reads":["filesvc.meta.get"],"routes":[{"method":"GET","path":"/blob/{name+}","host":"media","file":true}],
   "bind":["name"],"file":{"binding":"metadata"}}]}`,
	`{"id":"selfhost","version":"1.0.0","contract":1,
 "auth":{"variants":[{"id":"pat","kind":"bearer","header":{"name":"Authorization","scheme":"Bearer"}}]},
 "account":{"id":"/id","probe":{"method":"GET","path":"/user"},"steady":"always"},
 "config":[
  {"name":"host","description":"The server's host name.","pattern":"^[a-z0-9.-]+$"},
  {"name":"files","description":"The server's file host name.","pattern":"^[a-z0-9.-]+$"}],
 "fence":{"default":["https://{config.host}/api/"]},
 "files":{"hosts":[{"id":"media","host":"{config.files}","cred":"inject","note":"the server's own file host"}]},
 "ops":[
  {"id":"selfhost.meta.get","version":1,"kind":"read","risk":1,"effects":[],"routes":[{"method":"GET","path":"/meta/{id}"}]},
  {"id":"selfhost.file.download","version":1,"kind":"read","risk":1,"effects":[],"transfer":"download",
   "reads":["selfhost.meta.get"],"routes":[{"method":"GET","path":"/f/{name+}","host":"media","file":true}],
   "bind":["name"],"file":{"binding":"metadata"}}]}`,
}

// newFilesHost is newHost with the file manifests loaded too, joined and running against a gateway that announces
// file protocol fp; it returns once the broker has the gateway's Welcome.
func newFilesHost(t *testing.T, fp uint32) (*host, *app) {
	t.Helper()
	h := joinedFilesHost(t, fp)
	return h, h.runFiles(fp)
}

func joinedFilesHost(t *testing.T, fp uint32) *host {
	t.Helper()
	h := newHost(t)
	var src []state.ManifestSource
	for _, id := range fakes.ManifestIDs {
		m, err := fakes.Manifest(id)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(m)
		src = append(src, state.ManifestSource{JSON: b})
	}
	for _, m := range testFilesManifests {
		src = append(src, state.ManifestSource{JSON: []byte(m)})
	}
	ms, err := state.NewManifests(src)
	if err != nil {
		t.Fatal(err)
	}
	h.opts.manifests = ms
	h.gw.FileProtocol = fp
	h.join()
	return h
}

func (h *host) runFiles(fp uint32) *app {
	t := h.t
	t.Helper()
	a, _ := h.run()
	waitFor(t, "the gateway's Welcome", func() bool { return a.state.GatewayFileProtocol() == fp && a.client.Connected() })
	if fp >= grant.FileProtocol {
		waitFor(t, "the join cap's file fields", func() bool {
			st, err := a.state.Settings()
			return err == nil && brokerlocal.HasFileFields(st.CreationCap)
		})
	}
	return a
}

// waitFor polls cond for up to 10 s.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !cond(); {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (h *host) addConnection(args ...string) recordJSON {
	h.t.Helper()
	var rec recordJSON
	if err := json.Unmarshal([]byte(h.ok("", append([]string{"connection", "add"}, args...)...)), &rec); err != nil {
		h.t.Fatal(err)
	}
	return rec
}

func (h *host) fails(want string, stdin string, args ...string) {
	h.t.Helper()
	_, errs, code := h.cmd(stdin, args...)
	if code == 0 || !strings.Contains(errs, want) {
		h.t.Fatalf("kelso-broker %s: exit %d, stderr %q; want an error with %q", strings.Join(args, " "), code, errs, want)
	}
}

// `ceiling apply` with files: read lists the file hosts it accepts and the read ops downloads need; files on a
// connection with concurrency below 2 are refused; `ceiling show` round-trips the file fields.
func TestCeilingApplyFiles(t *testing.T) {
	h, _ := newFilesHost(t, grant.FileProtocol)
	con := h.addConnection("--connector", "filesvc").ID

	h.fails("concurrency of at least 2",
		`{"access":"read","ops":["filesvc.*"],"raw":"deny","mcp":"deny","rate":{"rps":5,"burst":20,"concurrency":1},"files":"read"}`,
		"ceiling", "apply", "--connection", con)

	out := h.ok(`{"access":"read","ops":["filesvc.file.*","filesvc.blob.download"],"raw":"deny","mcp":"deny",
		"rate":{"rps":5,"burst":20,"concurrency":4},"files":"read","max_file_bytes":1048576,
		"file_hosts":[{"scheme":"https","host":"cdn.mirror.test","path_prefix":"/"}]}`,
		"ceiling", "apply", "--connection", con)
	var got ceilingAppliedJSON
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got.Files != "read" || got.MaxFileBytes == nil || *got.MaxFileBytes != 1<<20 || len(got.FileHosts) != 1 {
		t.Fatalf("ceiling %+v", got.ceilingJSON)
	}
	want := map[string]fileHostJSON{
		"https://media.filesvc.test/": {ID: "media", Credential: true, Source: "manifest", FirstHop: true},
		"https://blob.storage.test/":  {ID: "store", Source: "manifest"},
		"https://cdn.mirror.test/":    {Source: "local"},
	}
	if len(got.FileHostsAccepted) != len(want) {
		t.Fatalf("accepted %+v", got.FileHostsAccepted)
	}
	for _, f := range got.FileHostsAccepted {
		w, ok := want[f.URL]
		if !ok || f.ID != w.ID || f.Credential != w.Credential || f.Source != w.Source || f.FirstHop != w.FirstHop {
			t.Errorf("accepted %+v", f)
		}
	}
	for _, s := range []string{"filesvc.meta.get", "a minor version may add hosts that receive no credential"} {
		if !strings.Contains(got.Notice, s) {
			t.Errorf("notice %q lacks %q", got.Notice, s)
		}
	}

	var shown ceilingJSON
	if err := json.Unmarshal([]byte(h.ok("", "ceiling", "show", "--connection", con)), &shown); err != nil {
		t.Fatal(err)
	}
	if shown.Files != "read" || shown.MaxFileBytes == nil || len(shown.FileHosts) != 1 || shown.FileHosts[0].Host != "cdn.mirror.test" {
		t.Fatalf("show %+v", shown)
	}

	// `status` lists the file hosts in force on the connections that allow downloads.
	var st statusJSON
	if err := json.Unmarshal([]byte(h.ok("", "status")), &st); err != nil {
		t.Fatal(err)
	}
	if len(st.Files) != 1 || st.Files[0].Connection != con || st.Files[0].Manifest != "1.0.0" || len(st.Files[0].FileHosts) != 3 {
		t.Fatalf("status files %+v", st.Files)
	}

	// files: read without max_file_bytes keeps it absent (the manifest's limit) and says that is wider than the cap.
	out = h.ok(`{"access":"read","ops":["filesvc.*"],"raw":"deny","mcp":"deny","rate":{"rps":5,"burst":20,"concurrency":4},"files":"read"}`,
		"ceiling", "apply", "--connection", con)
	got = ceilingAppliedJSON{}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got.MaxFileBytes != nil || !strings.Contains(got.Notice, "wider than the creation cap's") {
		t.Fatalf("max_file_bytes absent: %+v %q", got.MaxFileBytes, got.Notice)
	}

	// With files off the answer is the plain ceiling.
	out = h.ok(`{"access":"read","ops":["filesvc.*"],"raw":"deny","mcp":"deny","rate":{"rps":5,"burst":20,"concurrency":1},"files":"deny"}`,
		"ceiling", "apply", "--connection", con)
	if strings.Contains(out, "file_hosts_accepted") || strings.Contains(out, "notice") {
		t.Fatalf("files off: %s", out)
	}
	// Without files (read) and a concurrency of 1 the ceiling is stored, and the answer says downloads need 2.
	out = h.ok(`{"access":"read","ops":["filesvc.*"],"raw":"deny","mcp":"deny","rate":{"rps":5,"burst":20,"concurrency":1}}`,
		"ceiling", "apply", "--connection", con)
	if !strings.Contains(out, "rate.concurrency of at least 2") {
		t.Fatalf("files absent, concurrency 1: %s", out)
	}
	// Without files and a concurrency of 4 downloads are on: the answer lists the hosts it accepts.
	out = h.ok(`{"access":"read","ops":["filesvc.*"],"raw":"deny","mcp":"deny","rate":{"rps":5,"burst":20,"concurrency":4}}`,
		"ceiling", "apply", "--connection", con)
	if !strings.Contains(out, "file_hosts_accepted") {
		t.Fatalf("files absent: %s", out)
	}
}

// `connection set --file-host` sets the record's extra file hosts, "-" clears them, and a bad URL is refused.
func TestConnectionSetFileHost(t *testing.T) {
	h, _ := newFilesHost(t, grant.FileProtocol)
	con := h.addConnection("--connector", "filesvc").ID
	set := func(args ...string) recordJSON {
		t.Helper()
		var rec recordJSON
		if err := json.Unmarshal([]byte(h.ok("", append([]string{"connection", "set", con}, args...)...)), &rec); err != nil {
			t.Fatal(err)
		}
		return rec
	}
	rec := set("--file-host", "https://objects.corp.test/bucket/", "--file-host", "https://cdn.corp.test:8443/")
	fh := rec.Ceiling.FileHosts
	if len(fh) != 2 || fh[0].Host != "objects.corp.test" || fh[0].PathPrefix != "/bucket/" || fh[1].Port == nil || *fh[1].Port != 8443 {
		t.Fatalf("file hosts %+v", fh)
	}
	if rec = set("--file-host", "-"); len(rec.Ceiling.FileHosts) != 0 {
		t.Fatalf("not cleared: %+v", rec.Ceiling.FileHosts)
	}
	// A bad --file-host is refused before anything is saved.
	h.fails("--file-host", "", "connection", "set", con, "--status", "disabled", "--file-host", "http://objects.corp.test/")
	if rec = set(); rec.Status != "active" {
		t.Fatalf("status saved with a refused --file-host: %s", rec.Status)
	}
	for _, bad := range []string{"http://objects.corp.test/", "https://objects.corp.test/x", "https://u:p@objects.corp.test/",
		"https://objects.corp.test/?a=b", "objects.corp.test"} {
		h.fails("--file-host", "", "connection", "set", con, "--file-host", bad)
	}
	many := []string{"connection", "set", con}
	for i := range 17 {
		many = append(many, "--file-host", "https://h"+strings.Repeat("x", i+1)+".corp.test/")
	}
	h.fails("at most", "", many...)
}

// `connection add` refuses a self-hosted connector whose inject file host, filled from config, is on another
// registrable domain than the fence (lint can't check placeholders).
func TestConnectionAddInjectDomain(t *testing.T) {
	h, _ := newFilesHost(t, grant.FileProtocol)
	h.fails("files_inject_domain", "", "connection", "add", "--connector", "selfhost",
		"--config", "host=chat.corp.example", "--config", "files=files.attacker.example")
	rec := h.addConnection("--connector", "selfhost", "--config", "host=chat.corp.example", "--config", "files=files.corp.example")
	if rec.Connector != "selfhost" {
		t.Fatalf("record %+v", rec)
	}
	// `connection set --config` reruns the check: the file host can't move to a foreign domain afterwards.
	h.fails("files_inject_domain", "", "connection", "set", rec.ID,
		"--config", "host=chat.corp.example", "--config", "files=files.attacker.example")
	var got recordJSON
	if err := json.Unmarshal([]byte(h.ok("", "connection", "set", rec.ID,
		"--config", "host=chat.corp.example", "--config", "files=media.corp.example")), &got); err != nil {
		t.Fatal(err)
	}
	if got.Config["files"] != "media.corp.example" {
		t.Fatalf("config %v", got.Config)
	}
}

// A broker set up with file support writes the join cap's file fields (files: read, 25 MiB) into its creation cap at
// the first Welcome with file_protocol 1, and only then.
func TestJoinCapFilesAfterWelcome(t *testing.T) {
	h, a := newFilesHost(t, grant.FileProtocol)
	waitFor(t, "the join cap's file fields", func() bool {
		st, err := a.state.Settings()
		return err == nil && st.CreationCap.Files == brokerlocal.TierRead && st.CreationCap.MaxFileBytes != nil &&
			*st.CreationCap.MaxFileBytes == 25<<20
	})
	waitFor(t, "the config to drop files_cap_pending", func() bool {
		cfg, err := loadConfig(h.dir)
		return err == nil && !cfg.FilesCapPending
	})
	var st statusJSON
	if err := json.Unmarshal([]byte(h.ok("", "status")), &st); err != nil || st.GatewayFileProtocol != grant.FileProtocol {
		t.Fatalf("status %+v %v", st, err)
	}
}

// join --allow-changes opens uploads too, at the first Welcome: file fields can't be written before. That holds for a
// host whose cap has some already, and not for a cap that its operator has changed since the join.
func TestJoinAllowChangesOpensUploads(t *testing.T) {
	h := joinedFilesHost(t, grant.FileProtocol)
	capOnceRunning := func(t *testing.T) (c brokerlocal.Ceiling) { // the end of t stops the broker
		h.t = t
		dir := h.dir
		t.Cleanup(func() { // after the broker has stopped
			waitFor(t, "the control socket to close", func() bool {
				_, err := callControl(context.Background(), dir, controlRequest{Cmd: "status", Args: json.RawMessage("{}")})
				return errors.Is(err, errNoDaemon)
			})
		})
		a := h.runFiles(grant.FileProtocol)
		waitFor(t, "the join's choice to be settled", func() bool {
			cfg, err := loadConfig(h.dir)
			return err == nil && !cfg.FilesCapPending && cfg.AllowChangesCap == ""
		})
		st, err := a.state.Settings()
		if err != nil {
			t.Fatal(err)
		}
		return st.CreationCap
	}
	open := func(c brokerlocal.Ceiling) bool {
		return c.Access == brokerlocal.AccessReadWrite && c.Raw == brokerlocal.TierAllow && c.MCP == brokerlocal.TierAllow &&
			c.Files == brokerlocal.TierAllow && c.MaxFileBytes != nil && *c.MaxFileBytes == 25<<20
	}
	const narrow = `{"creation_cap":{"access":"read","ops":["*"],"raw":"deny","mcp":"deny","files":"read","max_file_bytes":26214400,` +
		`"rate":{"rps":5,"burst":20,"concurrency":4}},"max_inflight":7}`
	for _, step := range []struct {
		name string
		do   func()
		open bool
	}{
		{"never joined with it", func() {}, false},
		{"joined again with it", func() { h.rejoin("--allow-changes") }, true},
		{"narrowed", func() { h.ok(narrow, "settings", "apply") }, false},
		{"joined with it, then the settings shown applied again", func() {
			h.rejoin("--allow-changes")
			if out := h.ok(h.ok("", "settings", "show"), "settings", "apply"); !strings.Contains(out, "--allow-changes") {
				t.Errorf("nothing says that the join's choice is off: %s", out)
			}
		}, false},
		{"joined with it, then settings that are refused", func() {
			h.rejoin("--allow-changes")
			h.fails("", strings.Replace(narrow, `"access":"read"`, `"access":"none"`, 1), "settings", "apply")
		}, true},
		{"narrowed again", func() { h.ok(narrow, "settings", "apply") }, false},
		{"limits without files, then joined with it", func() {
			t.Run("taking the file limits away", func(t *testing.T) { // which only a broker with its gateway does
				capOnceRunning(t)
				h.ok(strings.Replace(narrow, `"files":"read","max_file_bytes":26214400,`, "", 1), "settings", "apply")
			})
			h.t = t
			h.rejoin("--allow-changes")
		}, true},
		{"joined with it, then without", func() { h.rejoin("--allow-changes"); h.rejoin() }, true},
	} {
		h.t = t
		step.do()
		t.Run(step.name, func(t *testing.T) {
			if c := capOnceRunning(t); open(c) != step.open {
				t.Fatalf("the cap: %+v", c)
			}
		})
	}
	for name, again := range map[string]func(){
		"once":             func() {},
		"twice":            func() { h.rejoin("--allow-changes") },
		"again without it": func() { h.rejoin() },
		"limits without files": func() {
			h.ok(`{"creation_cap":{"access":"read","ops":["*"],"raw":"deny","mcp":"deny","rate":{"rps":5,"burst":20,"concurrency":4}},"max_inflight":7}`,
				"settings", "apply")
			h.rejoin("--allow-changes")
		},
	} {
		h = newHost(t)
		h.gw.FileProtocol = grant.FileProtocol
		h.join("--allow-changes")
		again()
		t.Run("a new host joined "+name, func(t *testing.T) {
			if c := capOnceRunning(t); !open(c) {
				t.Fatalf("the cap: %+v", c)
			}
		})
	}
}

// Settings applied while another join waits for its approval, or by a command that waited for that join's end, take back
// what join --allow-changes left for the first Welcome: neither writes back what it had read before.
func TestSettingsWhileAnotherJoinRuns(t *testing.T) {
	h := newHost(t)
	h.join("--allow-changes")
	mark := func() string {
		t.Helper()
		cfg, err := loadConfig(h.dir)
		if err != nil || !cfg.FilesCapPending {
			t.Fatalf("config %+v %v", cfg, err)
		}
		return cfg.AllowChangesCap
	}
	left, shown := mark(), h.ok("", "settings", "show")
	if left == "" {
		t.Fatal("the join left nothing for the first Welcome")
	}

	registered, _, _ := h.gw.Counts()
	h.gw.SetPending(1 << 20)
	_, joined := h.background(context.Background(), nil, "join", "--gateway", h.gw.URL, "--token", tunneltest.JoinToken,
		"--gateway-identity", gatewayid.Fingerprint(h.gw.GID),
		"--trust-bundle-hash", base64.RawURLEncoding.EncodeToString(h.gw.TrustBundleHash), "--rejoin")
	waitFor(t, "the second join to register", func() bool { n, _, _ := h.gw.Counts(); return n > registered })
	h.ok(shown, "settings", "apply")
	h.gw.SetPending(0)
	if r := recv(t, "the second join to end", joined); r.code != 0 {
		t.Fatalf("the second join: %+v", r)
	}
	if mark() != "" {
		t.Error("the join that ended brought back what the settings took back")
	}

	holder, err := openApp(context.Background(), h.dir, h.opts) // a join that ends: it has the store and writes the config
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(file, []byte(shown), 0o600); err != nil {
		t.Fatal(err)
	}
	waiting, applied := h.background(context.Background(), nil, "settings", "apply", "--file", file)
	recv(t, "the settings to wait for the store", waiting)
	holder.cfg.AllowChangesCap = left
	if err := errors.Join(holder.cfg.save(h.dir), holder.st.Close()); err != nil {
		t.Fatal(err)
	}
	if r := recv(t, "the settings to be applied", applied); r.code != 0 || !strings.Contains(r.out, "--allow-changes") {
		t.Fatalf("the settings: %+v", r)
	}
	if mark() != "" {
		t.Error("the settings didn't see what the join had left")
	}
}

// A broker joined twice before it met its gateway still gets the join cap's file fields.
func TestJoinCapFilesAfterASecondJoin(t *testing.T) {
	h := newHost(t)
	h.gw.FileProtocol = grant.FileProtocol
	h.join()
	h.rejoin()
	a := h.runFiles(grant.FileProtocol)
	waitFor(t, "the join cap's file fields", func() bool {
		st, err := a.state.Settings()
		return err == nil && st.CreationCap.Files == brokerlocal.TierRead && st.CreationCap.MaxFileBytes != nil &&
			*st.CreationCap.MaxFileBytes == 25<<20
	})
}

// Behind a gateway before file support the cap keeps no file fields, the config keeps them pending, and a local change
// that would put file fields in a record is refused, saying to upgrade the gateway first.
func TestFilesBehindPreFilesGateway(t *testing.T) {
	h, a := newFilesHost(t, 0)
	time.Sleep(100 * time.Millisecond) // the Welcome is handled; nothing may follow
	if st, err := a.state.Settings(); err != nil || brokerlocal.HasFileFields(st.CreationCap) {
		t.Fatalf("creation cap %+v %v", st.CreationCap, err)
	}
	if cfg, err := loadConfig(h.dir); err != nil || !cfg.FilesCapPending {
		t.Fatalf("files_cap_pending dropped behind a gateway before file support: %v", err)
	}
	var st statusJSON
	if err := json.Unmarshal([]byte(h.ok("", "status")), &st); err != nil || st.GatewayFileProtocol != 0 {
		t.Fatalf("status %+v %v", st, err)
	}
	con := h.addConnection("--connector", "filesvc").ID
	h.fails("upgrade every gateway instance first",
		`{"access":"read","ops":["filesvc.*"],"raw":"deny","mcp":"deny","rate":{"rps":5,"burst":20,"concurrency":4},"files":"read"}`,
		"ceiling", "apply", "--connection", con)
	h.fails("gateway_upgrade_needed", "", "connection", "set", con, "--file-host", "https://objects.corp.test/")
}

// slowLog is a log that takes its time over one line.
type slowLog struct {
	slog.Handler
	line        string
	begun, goOn chan struct{}
}

func (l slowLog) Enabled(context.Context, slog.Level) bool { return true }
func (l slowLog) WithAttrs([]slog.Attr) slog.Handler       { return l }
func (l slowLog) WithGroup(string) slog.Handler            { return l }
func (l slowLog) Handle(_ context.Context, r slog.Record) error {
	if strings.HasPrefix(r.Message, l.line) {
		close(l.begun)
		<-l.goOn
	}
	return nil
}

// What a broker settles after the first Welcome is written before it has ended: its host may copy or move the folder next.
func TestABrokerEndsAfterItsLastWrite(t *testing.T) {
	h := joinedFilesHost(t, grant.FileProtocol)
	cfg, err := loadConfig(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg.AllowChangesCap = "the digest of other settings" // so that settling it has something to log, in the middle of its work
	if err := cfg.save(h.dir); err != nil {
		t.Fatal(err)
	}
	l := slowLog{line: "the settings changed since join", begun: make(chan struct{}), goOn: make(chan struct{})}
	opts := h.opts
	opts.log = slog.New(l)
	ctx, stop := context.WithCancel(t.Context())
	ended := make(chan int, 1)
	go func() {
		ended <- cli(ctx, []string{"--state-dir", h.dir, "run"}, &env{stdin: strings.NewReader(""), stdout: io.Discard, stderr: io.Discard, opts: opts})
	}()
	select {
	case <-l.begun:
	case <-time.After(20 * time.Second):
		t.Fatal("the join's choice isn't settled")
	}
	stop()
	select {
	case <-ended:
		t.Error("the broker ended before its last write")
		close(l.goOn)
		time.Sleep(100 * time.Millisecond) // or it comes while the folder goes
		return
	case <-time.After(300 * time.Millisecond):
	}
	close(l.goOn)
	if code := <-ended; code != 0 {
		t.Errorf("run exited %d", code)
	}
	if cfg, err := loadConfig(h.dir); err != nil || cfg.FilesCapPending || cfg.AllowChangesCap != "" {
		t.Errorf("the config is from before the last write: %+v %v", cfg, err)
	}
}

// While the broker is stopped, its host can still take from a connection with file limits, and not give to it.
func TestNarrowingOnAStoppedBroker(t *testing.T) {
	h := joinedFilesHost(t, grant.FileProtocol)
	ceiling := func(raw string) string {
		return `{"access":"read","ops":["filesvc.*"],"raw":"` + raw + `","mcp":"deny","rate":{"rps":5,"burst":20,"concurrency":4},"files":"read"}`
	}
	var con string
	t.Run("running", func(t *testing.T) { // its end stops the broker
		h.t = t
		h.runFiles(grant.FileProtocol)
		con = h.addConnection("--connector", "filesvc").ID
		h.ok(ceiling("read"), "ceiling", "apply", "--connection", con)
	})
	h.t = t
	if con == "" {
		t.FailNow()
	}
	h.fails("gateway_upgrade_needed", ceiling("allow"), "ceiling", "apply", "--connection", con)
	h.ok(ceiling("deny"), "ceiling", "apply", "--connection", con)
	h.ok("", "connection", "set", con, "--status", "disabled")
	h.fails("gateway_upgrade_needed", "", "connection", "set", con, "--status", "active")
	h.ok("", "connection", "delete", "--connection", con)
}

// `ceiling apply --allow-changes` works as the admin page shows it, with nothing on standard input: it opens the connection
// for changes and uploads, and leaves its actions, rates, people and file size as they were.
func TestCeilingApplyAllowChanges(t *testing.T) {
	h, _ := newFilesHost(t, grant.FileProtocol)
	con := h.addConnection("--connector", "filesvc").ID
	set := func(ceiling string) ceilingJSON {
		t.Helper()
		var c ceilingJSON
		if err := json.Unmarshal([]byte(h.ok(ceiling, "ceiling", "apply", "--connection", con)), &c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	open := func() ceilingAppliedJSON {
		t.Helper()
		var c ceilingAppliedJSON
		if err := json.Unmarshal([]byte(h.ok("", "ceiling", "apply", "--connection", con, "--allow-changes")), &c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	want := set(`{"access":"read","ops":["filesvc.file.*"],"raw":"deny","mcp":"deny","rate":{"rps":2,"burst":3,"concurrency":2},
		"root_principals":["usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"],"files":"read","max_file_bytes":1048576}`)
	want.Access, want.Raw, want.MCP, want.Files = "read_write", "allow", "allow", "allow"
	got := open()
	if !reflect.DeepEqual(got.ceilingJSON, want) {
		t.Fatalf("opened: %+v\nwant %+v", got.ceilingJSON, want)
	}
	// It has no account yet, so it can't be signed in in the browser any more: the answer says so and what to run.
	if !strings.Contains(got.Notice, "no account is connected yet") || !strings.Contains(got.Notice, "credential set --connection "+con) {
		t.Fatalf("no account yet: %q", got.Notice)
	}

	// While files are off the gateway can store any size: the one of this host's cap counts then.
	var s settingsJSON
	if err := json.Unmarshal([]byte(h.ok("", "settings", "show")), &s); err != nil {
		t.Fatal(err)
	}
	limit := uint64(2 << 20)
	h.ok(fmt.Sprintf(`{"creation_cap":{"access":"read","ops":["*"],"raw":"deny","mcp":"deny","rate":{"rps":5,"burst":20,"concurrency":4},
		"files":"read","max_file_bytes":%d},"max_inflight":%d}`, limit, s.MaxInflight), "settings", "apply")
	set(`{"access":"read","ops":["*"],"raw":"deny","mcp":"deny","rate":{"rps":2,"burst":3,"concurrency":2},"files":"deny","max_file_bytes":9000000}`)
	if got := open(); got.Files != "allow" || got.MaxFileBytes == nil || *got.MaxFileBytes != limit {
		t.Fatalf("files were off: %+v", got)
	}

	// No second slot, no uploads: the rest opens, and the answer says so.
	set(`{"access":"read","ops":["*"],"raw":"deny","mcp":"deny","rate":{"rps":2,"burst":3,"concurrency":1}}`)
	if got := open(); got.Access != "read_write" || got.Files != "" || !strings.Contains(got.Notice, "uploads stay off") {
		t.Fatalf("concurrency 1: %+v", got)
	}

	// A lock holds here too, and a ceiling can't be given beside the flag.
	set(`{"access":"read","ops":["*"],"raw":"deny","mcp":"deny","rate":{"rps":2,"burst":3,"concurrency":2}}`)
	h.ok("", "lock", "set", con, "--access", "read")
	h.fails("lock clear "+con, "", "ceiling", "apply", "--connection", con, "--allow-changes")
	h.fails("takes no --file", "", "ceiling", "apply", "--connection", con, "--allow-changes", "--file", "c.json")
	var c ceilingJSON
	if err := json.Unmarshal([]byte(h.ok("", "ceiling", "show", "--connection", con)), &c); err != nil || c.Access != "read" {
		t.Fatalf("a refused change: %+v %v", c, err)
	}
}

// Turning files on takes max_file_bytes from the operator's input, never a value the gateway staged while files
// were off.
func TestCeilingApplyIgnoresStagedMaxFileBytes(t *testing.T) {
	h, a := newFilesHost(t, grant.FileProtocol)
	con := h.addConnection("--connector", "filesvc").ID
	rec, ok, err := a.state.Record(con)
	if err != nil || !ok {
		t.Fatal(err)
	}
	staged := uint64(1 << 20)
	rec.Ceiling.MaxFileBytes = &staged // files are off: any value narrows
	obj, _ := brokerlocal.Marshal(rec)
	if o := a.state.Apply(context.Background(), &brokerv1.ChangeProposal{ChangeId: "chg_stage_max", Kind: state.KindNarrow,
		ConnectionId: con, Object: obj}); o.GetStatus() != brokerlocal.OutcomeApplied {
		t.Fatalf("staging: %s/%s", o.GetStatus(), o.GetCode())
	}
	var got ceilingAppliedJSON
	if err := json.Unmarshal([]byte(h.ok(`{"access":"read","ops":["filesvc.*"],"raw":"deny","mcp":"deny",
		"rate":{"rps":5,"burst":20,"concurrency":4},"files":"read"}`, "ceiling", "apply", "--connection", con)), &got); err != nil {
		t.Fatal(err)
	}
	if got.MaxFileBytes != nil {
		t.Fatalf("the staged max_file_bytes %d came back", *got.MaxFileBytes)
	}
	if rec, _, _ := a.state.Record(con); rec.Ceiling.MaxFileBytes != nil {
		t.Fatal("the stored ceiling kept the staged max_file_bytes")
	}
}

// A statement that was made by mistake can be taken back: a setting with an empty value is left out, with what it opened.
func TestConnectionSettingIsTakenBack(t *testing.T) {
	h := newHost(t)
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	h.opts.manifests = ms
	h.join()
	h.run()
	con := h.addConnection("--connector", "google")
	set := func(value string) (rec recordJSON) {
		t.Helper()
		if err := json.Unmarshal([]byte(h.ok("", "connection", "set", con.ID, "--config", "one_app="+value)), &rec); err != nil {
			t.Fatal(err)
		}
		return rec
	}
	if rec := set("yes"); rec.Config["one_app"] != "yes" || reflect.DeepEqual(rec.Fence, con.Fence) {
		t.Fatalf("stated: %v, %v", rec.Config, rec.Fence)
	}
	if rec := set(""); len(rec.Config) != 0 || !reflect.DeepEqual(rec.Fence, con.Fence) {
		t.Errorf("taken back: %v, %v", rec.Config, rec.Fence)
	}
}
