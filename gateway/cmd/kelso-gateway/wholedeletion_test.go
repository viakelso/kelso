package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/gen/kelso/broker/v1/brokerv1connect"
	browserhostv1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/gen/kelso/browserhost/v1/browserhostv1connect"
	poolcases "viakelso.com/kelso/conformance/pool"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/brokerpools"
	"viakelso.com/kelso/gateway/internal/browsers"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/removal"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
)

// listen serves what brokers and browser workers connect to.
func (s *side) listen() (url string, roots *x509.CertPool) {
	s.t.Helper()
	if err := s.hub.Prepare(s.t.Context(), s.cfg.Workspace); err != nil {
		s.t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(s.handler)
	srv.EnableHTTP2 = true
	// httptest adds its certificate to a copy of the config, which VerifyClients would miss.
	own := httptest.NewTLSServer(nil)
	own.Close()
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"}, Certificates: own.TLS.Certificates}
	s.hub.VerifyClients(srv.TLS)
	srv.StartTLS()
	s.t.Cleanup(srv.Close)
	s.t.Cleanup(srv.CloseClientConnections) // before Close, which waits for streams
	roots = x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	return srv.URL, roots
}

// pool pairs a broker pool with the gateway.
func (s *side) pool(app string) *poolcases.FakePool {
	s.t.Helper()
	url, roots := s.listen()
	tok, err := s.hub.NewPoolToken(s.t.Context(), s.cfg.Workspace, time.Hour)
	if err != nil {
		s.t.Fatal(err)
	}
	return poolcases.StartPool(s.t, poolcases.PoolGateway{URL: url, RootCAs: roots, Token: tok.Token, Identity: s.identity.GID(), TrustBundleHash: tok.TrustBundleHash, App: app,
		Approve: func(t testing.TB, id string) {
			t.Helper()
			pools := brokerpools.New(s.idn)
			p, err := pools.Get(s.t.Context(), core.BrokerID(id))
			if err != nil || p == nil || p.Sas == nil {
				t.Fatalf("the pool %s: %v, %v", id, p, err)
			}
			if err := pools.Approve(s.t.Context(), core.BrokerID(id), *p.Sas, time.Now()); err != nil {
				t.Fatal(err)
			}
		}})
}

// worker is a browser worker of the workspace with one profile.
type worker struct {
	profile  core.ConnectionID
	broken   atomic.Bool // it can't delete the files
	deletion atomic.Uint64
}

func (s *side) worker() *worker {
	t := s.t
	t.Helper()
	url, roots := s.listen()
	k := poolcases.NewKeys(t)
	tok, err := s.hub.NewHostToken(t.Context(), s.cfg.Workspace, core.PrincipalID(s.ownerID), tunnelhub.HostToken{Name: "den", Local: "den", Key: core.BrokerID(k.ID)}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	conf := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: conf, ForceAttemptHTTP2: true}}
	t.Cleanup(client.CloseIdleConnections)
	r, err := brokerv1connect.NewTunnelClient(client, url).Register(t.Context(), connect.NewRequest(&brokerv1.RegisterRequest{JoinToken: tok.Token,
		IdentityPub: k.Identity.Public().(ed25519.PublicKey), Csr: k.CSR, Version: "1.0.0", BrowserHost: true}))
	if err != nil || r.Msg.GetStatus() != brokerv1.RegisterResult_STATUS_ACTIVE {
		t.Fatalf("the worker isn't let in: %v, %v", r, err)
	}
	w := &worker{}
	w.broken.Store(true)
	if w.profile, err = s.browsers.CreateProfile(t.Context(), core.Principal{Workspace: s.cfg.Workspace, ID: core.PrincipalID(s.ownerID), Kind: ids.KindUser,
		Level: core.LevelStandard, Roles: []string{"owner"}, Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(s.ownerID)}}},
		browsers.Profile{Label: "shop", Host: r.Msg.GetBrowserHostId(), Hosts: []string{"shop.example"}}); err != nil {
		t.Fatal(err)
	}
	with := conf.Clone()
	with.Certificates = []tls.Certificate{{Certificate: [][]byte{r.Msg.GetCertificate()}, PrivateKey: k.Identity}}
	linked := &http.Client{Transport: &http.Transport{TLSClientConfig: with, ForceAttemptHTTP2: true}}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			w.serve(ctx, browserhostv1connect.NewLinkClient(linked, url))
			time.Sleep(10 * time.Millisecond)
		}
	}()
	t.Cleanup(func() { stop(); <-done; linked.CloseIdleConnections() })
	return w
}

// serve answers the order to delete, on one connection.
func (w *worker) serve(ctx context.Context, link browserhostv1connect.LinkClient) {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	c := link.Connect(ctx)
	context.AfterFunc(ctx, func() { _ = c.CloseRequest(); _ = c.CloseResponse() })
	if c.Send(&browserhostv1.HostFrame{Frame: &browserhostv1.HostFrame_Hello{Hello: &browserhostv1.Hello{Version: "1.0.0", FreeSlots: 1,
		Profiles: []*browserhostv1.ProfileState{{ProfileId: string(w.profile), Presence: browserhostv1.Presence_PRESENCE_NONE}}}}}) != nil {
		return
	}
	for {
		f, err := c.Receive()
		if err != nil {
			return
		}
		o := f.GetDeleteProfiles()
		if o == nil {
			continue
		}
		answer := &browserhostv1.ProfilesDeleted{RequestId: o.GetRequestId(), WorkspaceId: o.GetWorkspaceId(), Deletion: o.GetDeletion(), Profiles: 1}
		if w.broken.Load() {
			answer.Failed = []browserhostv1.ProfilesDeleted_Part{browserhostv1.ProfilesDeleted_PART_DATA}
		}
		w.deletion.Store(o.GetDeletion())
		if c.Send(&browserhostv1.HostFrame{Frame: &browserhostv1.HostFrame_ProfilesDeleted{ProfilesDeleted: answer}}) != nil {
			return
		}
	}
}

// A managed workspace is deleted to the end, from its app's order to the record that stays, by the gateway as it is assembled: with a
// broker pool that holds a credential, a browser worker on another gateway process that holds a profile, and the gateway's own
// background work. Nothing is sealed or removed before both have said that what they had is gone.
func TestAWorkspaceIsDeletedToTheEnd(t *testing.T) {
	for _, unsigned := range []bool{false, true} {
		for _, settled := range []bool{false, true} {
			log, former := "signed", "confirmed"
			if unsigned {
				log = "unsigned"
			}
			if settled {
				former = "settled"
			}
			t.Run(log+"/"+former, func(t *testing.T) {
				workspaceDeletedToTheEnd(t, unsigned, settled, false)
			})
		}
	}
	t.Run("interrupted_at_each_step", func(t *testing.T) { workspaceDeletedToTheEnd(t, false, false, true) })
}

func workspaceDeletedToTheEnd(t *testing.T, unsigned, settled, restart bool) {
	days := 30
	var dir string
	home, other, _ := newSides(t, func(f *serveFlags) { f.backupDays, dir = &days, f.dir })
	ctx, fix, p := t.Context(), team.New(t, home.db), newProduct(t, home)

	wsp, app, tok := string(other.cfg.Workspace), string(p.app.ID), p.token("m1")
	storetest.Manage(t, home.db, wsp, app)
	fix.Exec(`UPDATE `+fix.Ident("managing_apps")+` SET without_grace = true WHERE id = $1`, app)
	for _, s := range []*side{home, other} {
		go func() { _ = s.st.Listen(ctx, browsers.CutChannel, s.browsers.Heard) }()
	}

	pool, w := home.pool(app), other.worker()
	paired, err := brokerpools.New(home.idn).List(ctx)
	if err != nil || len(paired) != 1 {
		t.Fatalf("the pools: %v, %v", paired, err)
	}
	if err := home.hub.WantStore(ctx, other.cfg.Workspace, core.BrokerID(*paired[0].ID)); err != nil {
		t.Fatal(err)
	}
	until(t, "the workspace's store", func() bool { return pool.InUse(wsp) })
	former, past := pool, ids.New(ids.PrefixConnection)
	former.SignIn(t, wsp, past, "default")
	pools, poolID := brokerpools.New(home.idn), core.BrokerID(*paired[0].ID)
	if settled {
		former.Stop(t)
		if err := pools.Revoke(ctx, poolID, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if err := home.hub.EndStore(ctx, other.cfg.Workspace); err != nil {
		t.Fatal(err)
	}
	if settled {
		if err := pools.Settle(ctx, other.cfg.Workspace, time.Now()); err != nil {
			t.Fatal(err)
		}
		pool = home.pool(app)
		paired, err = pools.List(ctx)
		if err != nil || len(paired) != 2 {
			t.Fatalf("the replacement pool: %v, %v", paired, err)
		}
		for _, p := range paired {
			if p.Status == brokerpools.Active {
				poolID = core.BrokerID(*p.ID)
			}
		}
	} else {
		until(t, "the former store's confirmation", func() bool {
			at, err := home.hub.StoreEnded(ctx, other.cfg.Workspace)
			if err != nil {
				t.Fatal(err)
			}
			return at != nil
		})
	}
	if err := home.hub.WantStore(ctx, other.cfg.Workspace, poolID); err != nil {
		t.Fatal(err)
	}
	until(t, "the replacement store", func() bool { return pool.InUse(wsp) })
	state := "removed"
	if settled {
		state = "active"
	}
	if n := fix.Count(`SELECT count(*) FROM `+fix.Ident("former_pool_stores")+` WHERE workspace_id = $1 AND state = $2`, wsp, state); n != 1 {
		t.Fatalf("%d former stores in state %s", n, state)
	}
	con := ids.New(ids.PrefixConnection)
	fix.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, scope, status, origin, broker_group_id, broker_id)
		SELECT b.workspace_id, $2, 'work', 'github', 1, 'shared', 'active', 'tunnel', b.group_id, b.id FROM brokers b
		JOIN `+fix.Ident("pool_stores")+` s ON s.workspace_id = b.workspace_id AND s.broker_id = b.id WHERE b.workspace_id = $1`, wsp, con)
	pool.SignIn(t, wsp, con, "default")

	// Every round of the gateway's background work and its audit outbox, without the time it leaves between them.
	jobber := home.gateway
	newJobber := func() *gateway {
		t.Helper()
		g, err := assemble(ctx, serveFlags{dir: dir, listen: "127.0.0.1:0", unboundSessions: true,
			auditRetentionDays: 400, backupDays: &days}, home.log)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	type interruption struct{ at, stop, resume string }
	var interruptions []interruption
	stopped := 0
	if restart {
		// The serving gateway keeps the pool's tunnel; another runs the deletion and is stopped at each durable boundary.
		jobber = newJobber()
		t.Cleanup(func() { jobber.close() })
		record, refuse := fix.Ident("workspace_removals"), fix.Ident("interrupt_deletion")
		fix.Exec(`CREATE FUNCTION ` + refuse + `() RETURNS trigger LANGUAGE plpgsql AS $body$
			BEGIN RAISE EXCEPTION 'simulated gateway stop: %', TG_ARGV[0]; END; $body$`)
		for _, at := range []struct {
			what     string
			function bool
		}{
			{"kelso_close", true}, {"stopped_in", false}, {"final_at", false}, {"settled_in", false}, {"drafts_in", false},
			{"kelso_outside_done", true}, {"outside_at", false}, {"sealed_at", false}, {"kelso_seal", true},
			{"log_kept_at", false}, {"kelso_end_keys", true}, {"keys_destroyed_at", false}, {"kelso_remove_rows", true},
			{"kelso_clear_workspace", true}, {"rows_removed_at", false}, {"log_removed_at", false},
		} {
			var stop, resume, match string
			if at.function {
				stop = `REVOKE EXECUTE ON FUNCTION ` + at.what + ` FROM kelso_app`
				resume = `GRANT EXECUTE ON FUNCTION ` + at.what + ` TO kelso_app`
				match = "permission denied for function " + at.what
			} else {
				stop = `CREATE TRIGGER interrupt_deletion BEFORE UPDATE ON ` + record + ` FOR EACH ROW
					WHEN (NEW.` + at.what + ` IS NOT NULL AND OLD.` + at.what + ` IS NULL) EXECUTE FUNCTION ` + refuse + `('` + at.what + `')`
				resume = `DROP TRIGGER interrupt_deletion ON ` + record
				match = "simulated gateway stop: " + at.what
			}
			interruptions = append(interruptions, interruption{match, stop, resume})
		}
		fix.Exec(interruptions[0].stop)
	}
	all := jobber.backgroundJobs(jobber.audit)
	var last error // what the deletion said
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("last deletion error: %v", last)
		}
	})
	rounds := func() {
		if err := jobber.authn.DeliverAudit(ctx); err != nil && (!unsigned || !errors.Is(err, audit.ErrNotAdopted)) {
			t.Errorf("the audit outbox: %v", err)
		}
		for _, j := range all {
			_, err := j.Run(ctx, home.cfg.Workspace)
			if j.Name == deletionJob {
				last = err
				if stopped < len(interruptions) && err != nil && strings.Contains(err.Error(), interruptions[stopped].at) {
					t.Logf("gateway stopped at %s", interruptions[stopped].at)
					fix.Exec(interruptions[stopped].resume)
					jobber.close()
					jobber = newJobber()
					all = jobber.backgroundJobs(jobber.audit)
					stopped++
					if stopped < len(interruptions) {
						fix.Exec(interruptions[stopped].stop)
					}
					return
				}
			}
			if !j.Home {
				served, err := jobber.idn.Workspaces(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if !slices.Contains(served, other.cfg.Workspace) {
					continue
				}
				if _, err := j.Run(ctx, other.cfg.Workspace); err != nil && (!unsigned || j.Name != logJob || !errors.Is(err, audit.ErrNotAdopted)) {
					t.Errorf("%s in the workspace: %v", j.Name, err)
				}
			}
		}
	}
	record := func(what string) bool {
		t.Helper()
		return fix.Count(`SELECT count(*) FROM `+fix.Ident("workspace_removals")+` WHERE workspace_id = $1 AND `+what, wsp) == 1
	}
	// A durable step or an interruption met is progress; one that stalls still gets only the usual bounded wait.
	progress := func() any {
		return fix.Scalar(`SELECT ROW(stopped_in, final_at, settled_in, drafts_in, outside_at, sealed_at,
			log_kept_at, keys_destroyed_at, rows_removed_at, log_removed_at)::text FROM `+fix.Ident("workspace_removals")+` WHERE workspace_id = $1`, wsp)
	}
	finish := func(what string, done func() bool) {
		t.Helper()
		for !done() {
			before, mark := stopped, progress()
			until(t, what, func() bool { rounds(); return stopped != before || progress() != mark || done() })
		}
	}
	untouched := func(when string) {
		t.Helper()
		if !record(`final_at IS NOT NULL AND num_nonnulls(outside_at, sealed_at, log_kept_at, keys_destroyed_at, rows_removed_at, log_removed_at) = 0`) {
			t.Errorf("%s: the deletion went on, or isn't final", when)
		}
		if n := fix.Count(`SELECT count(*) FROM users WHERE workspace_id = $1`, wsp); n == 0 {
			t.Errorf("%s: its people are gone", when)
		}
	}
	type workspace struct {
		State       string           `json:"state"`
		External    string           `json:"external_id"`
		Removed     *time.Time       `json:"rows_removed_at"`
		Credentials string           `json:"credentials"`
		Gone        *time.Time       `json:"credentials_destroyed_at"`
		BackupDays  *int             `json:"backup_days"`
		Until       *time.Time       `json:"backups_until"`
		Left        *json.RawMessage `json:"scheduled_left"`
	}
	send := func(method, query string, code int) (is workspace) {
		t.Helper()
		a := p.send(tok, method, "/v1/managed-workspaces/"+wsp+query, "")
		if err := json.Unmarshal(a.body, &is); err != nil || a.code != code {
			t.Fatalf("%s: %d %s", method, a.code, a.body)
		}
		return is
	}

	if err := home.authn.DeliverAudit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := home.audit.Finish(ctx, other.cfg.Workspace); err != nil {
		t.Fatal(err)
	}
	if unsigned {
		if err := os.Remove(filepath.Join(dir, "audit-pins", wsp+".pin")); err != nil {
			t.Fatal(err)
		}
	}
	pool.Stop(t)
	if is := send(http.MethodDelete, "?grace=none", http.StatusAccepted); is.State != "deleting" {
		t.Fatalf("ordered: %+v", is)
	}
	if unsigned {
		rounds()
		if !errors.Is(last, audit.ErrNotAdopted) || !record(`final_at IS NULL AND outside_at IS NULL AND sealed_at IS NULL`) || w.deletion.Load() != 0 {
			t.Fatalf("a log that can't be signed didn't stop deletion: %v", last)
		}
		cli(t, "admin", "audit-pin", "--workspace", wsp, "--go-on-without", "--by", "Olive Operator")
	}
	until(t, "the order to the worker", func() bool { rounds(); return w.deletion.Load() != 0 })
	if last == nil || !strings.Contains(last.Error(), "browser workers") {
		t.Errorf("with a worker that can't delete: %v", last)
	}
	untouched("a worker couldn't delete")
	if is := send(http.MethodGet, "", http.StatusOK); is.Credentials != "" || is.Gone != nil || is.Removed != nil || is.Until != nil || is.Left != nil {
		t.Errorf("the app got a premature outcome: %+v", is)
	}
	w.broken.Store(false)
	until(t, "the worker's word", func() bool {
		rounds()
		return fix.Count(`SELECT count(*) FROM browser_hosts WHERE workspace_id = $1 AND profiles_deleted_at IS NOT NULL`, wsp) == 1
	})
	rounds()
	untouched("the pool is away")
	if !pool.Holds(t, wsp, con, "default") {
		t.Error("a pool that is off has lost the credential")
	}
	pool.Start(t)
	finish("the rows to go", func() bool { return record("rows_removed_at IS NOT NULL") })
	if !pool.Gone(t, wsp) || pool.Holds(t, wsp, con, "default") {
		t.Error("the pool still has something of the workspace")
	}
	if is := send(http.MethodGet, "", http.StatusOK); is.State != "deleted" || is.External != "" || is.Removed == nil {
		t.Errorf("what the app reads: %+v", is)
	}
	is := send(http.MethodGet, "", http.StatusOK)
	word := "destroyed"
	if settled {
		word = "not_confirmed"
	}
	logAfter, _ := fix.Scalar(`SELECT log_after FROM `+fix.Ident("workspace_removals")+` WHERE workspace_id = $1`, wsp).(time.Time)
	if is.Credentials != word || (is.Gone == nil) != settled || (is.BackupDays == nil) != settled || is.BackupDays != nil && *is.BackupDays != days ||
		is.Until == nil || !is.Until.Equal(logAfter.Add(30*24*time.Hour)) || is.Left != nil {
		t.Errorf("the app's deletion outcome: %+v", is)
	}
	if former.Holds(t, wsp, past, "default") != settled {
		t.Error("the former store's credential doesn't match what its pool confirmed")
	}
	if n := fix.Count(`SELECT count(*) FROM audit_entries WHERE workspace_id = $1`, wsp); n == 0 {
		t.Error("the log went before its time")
	}

	for _, table := range []string{"workspace_fences", fix.Ident("workspace_removals")} { // a week later
		fix.Exec(`UPDATE `+table+` SET log_after = now() WHERE workspace_id = $1`, wsp)
	}
	finish("the log to go", func() bool { return record("log_removed_at IS NOT NULL") })
	if last != nil {
		t.Errorf("the last round of the deletion: %v", last)
	}
	if stopped != len(interruptions) {
		t.Errorf("restarted after %d steps, want %d", stopped, len(interruptions))
	}
	left, err := home.st.WorkspaceTablesLeft(ctx, other.cfg.Workspace)
	if err != nil || !slices.Equal(left, []string{"workspace_fences"}) {
		t.Errorf("rows left in %v, %v", left, err)
	}
	if !record(`state = 'sealed' AND keys_destroyed_at IS NOT NULL`) {
		t.Error("the record lacks the seal or destroyed keys")
	}
	if unsigned {
		if !record(`log_checkpoint = '' AND log_keys = '[]' AND unsigned_by = 'Olive Operator' AND unsigned_why = 'pin_lost' AND unsigned_at IS NOT NULL AND unsigned_from = 1`) {
			t.Error("the record doesn't say that the log was given up")
		}
	} else if !record(`log_checkpoint <> '' AND jsonb_array_length(log_keys) > 0 AND unsigned_in IS NULL`) {
		t.Error("the record lacks the signed end of the log")
	}
	if _, err := os.Stat(filepath.Join(dir, "audit-pins", wsp+".pin")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the pin of its log: %v", err)
	}

	// The gateway's own workspace is as it was, and its log says what happened.
	rounds()
	said := storetest.Column(t, home.db, `SELECT entry->>'event' FROM audit_entries WHERE workspace_id = $1 AND entry->>'event' LIKE 'workspace.%' ORDER BY seq`, string(home.cfg.Workspace))
	want := []string{removal.EventBegun, removal.EventCredentials, removal.EventSealed, removal.EventRemoved, removal.EventLogRemoved}
	if unsigned {
		want = slices.Insert(want, 1, removal.EventLogGivenUp)
	}
	if !slices.Equal(said, want) {
		t.Errorf("the log says %v, want %v", said, want)
	}
	if rep, err := home.audit.Verify(ctx, home.cfg.Workspace, 0, 0); err != nil || !rep.OK {
		t.Errorf("the log of the gateway's workspace: %+v, %v", rep, err)
	}
	if n := fix.Count(`SELECT count(*) FROM users WHERE workspace_id = $1`, string(home.cfg.Workspace)); n != 1 {
		t.Error(fmt.Sprint(n, " people in the gateway's workspace"))
	}
}
