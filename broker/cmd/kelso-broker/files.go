package main

// File downloads at the broker host (docs/design/25-files.md#broker-local-state-downloads-are-reads).
//
//   - The ceiling's file fields (files, max_file_bytes, file_hosts) in `ceiling show`, `ceiling apply` and the
//     creation cap of `settings apply`.
//   - `ceiling apply` that enables files says what the operator accepts: the manifest's file hosts for the
//     connection's major (with whether each receives the credential), the record's extra hosts, and the read ops
//     the download ops' metadata steps need that the ceiling's ops don't allow. It refuses files on a connection
//     whose concurrency is below 2: a download holds its slot for minutes, and one slot must remain for calls.
//   - `connection set --file-host URL` (repeatable; "-" clears them) sets the record's extra file hosts: cred: none
//     redirect targets, such as a self-hosted server's object store, never a first hop.
//   - `connection add` of a connector whose file hosts or fence take config checks that every inject file host
//     shares a registrable domain with its slot's fence (files_inject_domain), which lint can't check.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

// filesIn sets the file fields of out from the operator's JSON.
func (c ceilingJSON) filesIn(out *brokerlocal.Ceiling) {
	out.Files = c.Files
	if c.MaxFileBytes != nil {
		n := *c.MaxFileBytes
		out.MaxFileBytes = &n
	}
	for _, f := range c.FileHosts {
		out.FileHosts = append(out.FileHosts, brokerlocal.FenceEntry{Scheme: f.Scheme, Host: f.Host, Port: f.Port,
			PathPrefix: f.PathPrefix})
	}
}

// filesOut sets the file fields of the operator's JSON from c.
func filesOut(c brokerlocal.Ceiling, out *ceilingJSON) {
	out.Files = c.Files
	if c.MaxFileBytes != nil {
		n := *c.MaxFileBytes
		out.MaxFileBytes = &n
	}
	for _, e := range c.FileHosts {
		out.FileHosts = append(out.FileHosts, fenceJSON{Scheme: e.Scheme, Host: e.Host, Port: e.Port, PathPrefix: e.PathPrefix})
	}
}

// errFilesConcurrency: files need a second slot.
var errFilesConcurrency = errors.New("files: read needs a concurrency of at least 2: a download holds its slot for " +
	"minutes, and one slot always remains for calls; raise rate.concurrency or leave files off")

// checkFilesCeiling refuses a ceiling that sets files on (read or allow) with a concurrency below
// ceiling.MinFileConcurrency. A ceiling without files (read by default) stays valid: its downloads are refused at
// the file step (ceiling_denied) until rate.concurrency is raised, and its calls run as before.
func checkFilesCeiling(c *brokerlocal.Ceiling) error {
	if c != nil && c.Files != "" && brokerlocal.FilesAllowRead(*c) && c.Rate.Concurrency < ceiling.MinFileConcurrency {
		return errFilesConcurrency
	}
	return nil
}

// fileHostJSON is a file host the operator accepts with files.
type fileHostJSON struct {
	ID         string `json:"id,omitempty"`
	URL        string `json:"url"`
	Credential bool   `json:"credential"`          // the connection's credential goes there
	Source     string `json:"source"`              // "manifest" or "local"
	Note       string `json:"note,omitempty"`      // the manifest's reason for an inject host
	FirstHop   bool   `json:"first_hop,omitempty"` // a download route starts there
}

// ceilingAppliedJSON is `ceiling apply`'s answer: the ceiling, and when it allows files what that accepts.
type ceilingAppliedJSON struct {
	ceilingJSON
	FileHostsAccepted []fileHostJSON `json:"file_hosts_accepted,omitempty"`
	Notice            string         `json:"notice,omitempty"`
}

func entryURL(e brokerlocal.FenceEntry) string {
	h := e.Host
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	if e.Port != nil && *e.Port != 443 {
		h += ":" + strconv.Itoa(int(*e.Port))
	}
	return "https://" + h + e.PathPrefix
}

// prepareFilesCeiling checks a ceiling `ceiling apply` is about to store. The ceiling is the operator's input as
// a whole: turning files on takes max_file_bytes from it (absent: the manifest's files.max_bytes), never a value the
// gateway staged while files were off (25 Narrowing). It reports whether files are on without
// max_file_bytes while the creation cap sets one, so the answer can say the connection is wider than the cap.
func prepareFilesCeiling(a *app, c *brokerlocal.Ceiling) (bool, error) {
	if err := checkFilesCeiling(c); err != nil {
		return false, err
	}
	if !brokerlocal.FilesAllowRead(*c) || c.MaxFileBytes != nil {
		return false, nil
	}
	st, err := a.state.Settings()
	if err != nil {
		return false, err
	}
	return st.CreationCap.MaxFileBytes != nil, nil
}

// ceilingApplied describes what a ceiling with files accepts for rec; noMax: files are on without max_file_bytes
// while the creation cap sets one.
func ceilingApplied(a *app, rec brokerlocal.ConnectionRecord, noMax bool) ceilingAppliedJSON {
	out := ceilingAppliedJSON{ceilingJSON: ceilingOut(rec.Ceiling)}
	if !brokerlocal.FilesAllowRead(rec.Ceiling) {
		return out
	}
	if rec.Ceiling.Rate.Concurrency < ceiling.MinFileConcurrency { // files absent: read, but no slot for a stream
		out.Notice = "files is absent, so downloads are allowed (read), but they need a rate.concurrency of at least 2: " +
			"until it is raised every download is refused (ceiling_denied); set files: deny to say they are off"
		return out
	}
	hosts, notes := fileHostsOf(a, rec)
	if noMax {
		note := "max_file_bytes is absent, so the manifest's files.max_bytes applies; that is wider than the creation cap's"
		if !a.state.Store().TakesOrders() {
			note += ", and the gateway can't put a credential to this connection over the tunnel " +
				"(widening_requires_local) until max_file_bytes is set at most to the cap's"
		}
		notes = append(notes, note)
	}
	out.FileHostsAccepted, out.Notice = hosts, strings.Join(notes, ". ")
	return out
}

// signInNote says that the present sign-in only reads, where the ceiling of rec (State.RecordForAnySignIn) allows more.
func signInNote(a *app, rec brokerlocal.ConnectionRecord) string {
	now, ok, err := a.state.Record(rec.ID)
	if err != nil || !ok || now.Ceiling.Access == rec.Ceiling.Access {
		return ""
	}
	return "the person signed in only to read, so this connection only reads now, whatever its ceiling allows, until they sign in " +
		"again in a way that writes"
}

// changesAllowed is the answer of `ceiling apply --allow-changes`: as ceilingApplied, and that uploads stay off where the
// ceiling leaves no second slot for them. A connection without an account that is wider than the creation cap gets its first
// one on this host only (06), so the answer says that before a sign-in in the browser fails. In a managing app's store the sign-in
// goes through and cuts the connection to the cap (37), also one that was disconnected.
func changesAllowed(a *app, rec brokerlocal.ConnectionRecord) ceilingAppliedJSON {
	st, err := a.state.Settings()
	out := ceilingApplied(a, rec, err == nil && rec.Ceiling.MaxFileBytes == nil && st.CreationCap.MaxFileBytes != nil)
	if !brokerlocal.FilesAllowUpload(rec.Ceiling) {
		out.Notice = "file uploads stay off: they need a rate.concurrency of at least 2"
	}
	note := func(s string) {
		if out.Notice != "" {
			s = out.Notice + ". " + s
		}
		out.Notice = s
	}
	if used, ok, uerr := a.state.RecordForAnySignIn(rec.ID); uerr == nil && ok {
		if within, _ := brokerlocal.CeilingNarrowing(used.Ceiling, rec.Ceiling); !within {
			note("the account of this connection has limits of its own, which hold for all its connections and stay as they were, " +
				"so this connection may do less than its ceiling says")
		}
		if s := signInNote(a, used); s != "" {
			note(s)
		}
	}
	most := uint64(brokerlocal.MaxFileBytes)
	if m, ok := a.state.Manifests().Get(rec.Connector, rec.Major); ok {
		most = m.Manifest.FileMaxBytes()
	}
	managed := a.state.Store().TakesOrders()
	signsIn := rec.Account == ""
	if managed {
		if cut, cerr := a.state.CutAtSignIn(rec.ID); cerr == nil {
			signsIn = cut
		}
	}
	if err == nil && signsIn && brokerlocal.WiderThanCap(st.CreationCap, rec.Ceiling, most) {
		notes := []string{"no account is connected now, and this connection may do more than a new one here. The next sign-in cuts it to the " +
			"creation cap. To open it, run this again once the account is connected: kelso-broker ceiling apply --connection " + rec.ID + " --allow-changes"}
		if !managed {
			notes = []string{"no account is connected yet, and this connection may now do more than a new one here, so the browser can't " +
				"connect its first account. Connect it on this host: kelso-broker credential set --connection " + rec.ID +
				" --slot default, or kelso-broker oauth start --connection " + rec.ID + ". Or make it read only again in the browser"}
		}
		if out.Notice != "" {
			notes = append(notes, out.Notice)
		}
		out.Notice = strings.Join(notes, ". ")
	}
	return out
}

// fileHostsOf lists the file hosts in force for rec (the manifest's for its major, filled with its config, then the
// record's own) and notes for the operator.
func fileHostsOf(a *app, rec brokerlocal.ConnectionRecord) ([]fileHostJSON, []string) {
	var out []fileHostJSON
	var notes []string
	m, ok := a.state.Manifests().Get(rec.Connector, rec.Major)
	if ok && m.Manifest.Files != nil {
		first := map[string]bool{}
		var reads []string
		for _, op := range m.Manifest.Ops {
			if !manifest.IsDownload(op) {
				continue
			}
			if rt, ok := manifest.FileRoute(op); ok && rt.Host != "" {
				first[rt.Host] = true
			}
			for _, r := range op.Reads {
				if !brokerlocal.OpsAllow(rec.Ceiling.Ops, r) && !slices.Contains(reads, r) {
					reads = append(reads, r)
				}
			}
		}
		if bound, err := m.Router.Bind(rec.Config); err == nil {
			es, hs, err := bound.FileHostEntries()
			if err != nil {
				notes = append(notes, "the manifest's file hosts do not resolve with this connection's config; downloads fail")
			}
			for i, h := range hs {
				out = append(out, fileHostJSON{ID: h.ID, URL: entryURL(es[i]), Credential: h.Inject(), Source: "manifest",
					Note: h.Note, FirstHop: first[h.ID]})
			}
		}
		sort.Strings(reads)
		if len(reads) > 0 {
			notes = append(notes, "downloads read their file's metadata first, with ops this ceiling's ops don't allow: "+
				strings.Join(reads, ", ")+"; add them to ops, or downloads of those files are refused")
		}
		notes = append(notes, fmt.Sprintf("files are accepted for the file hosts above as manifest %s %s (major %d) "+
			"declares them; a minor version may add hosts that receive no credential (kelso-broker status lists the "+
			"hosts in force)", m.Manifest.ID, m.Manifest.Version, rec.Major))
	} else {
		notes = append(notes, "this connector declares no file downloads")
	}
	for _, e := range rec.Ceiling.FileHosts {
		out = append(out, fileHostJSON{URL: entryURL(e), Source: "local"})
	}
	return out, notes
}

// connFilesJSON is a connection that allows downloads, in `kelso-broker status`.
type connFilesJSON struct {
	Connection string         `json:"connection"`
	Connector  string         `json:"connector"`
	Manifest   string         `json:"manifest"` // the version in force, e.g. "1.4.0"
	FileHosts  []fileHostJSON `json:"file_hosts"`
}

// statusFiles lists the file hosts in force on every connection that allows downloads: a minor manifest version
// may add cred: none hosts after the operator accepted files, and this is where they show.
func statusFiles(a *app) []connFilesJSON {
	recs, err := a.state.Records()
	if err != nil {
		return nil
	}
	var out []connFilesJSON
	for _, rec := range recs {
		if !brokerlocal.FilesAllowRead(rec.Ceiling) {
			continue
		}
		c := connFilesJSON{Connection: rec.ID, Connector: rec.Connector}
		if m, ok := a.state.Manifests().Get(rec.Connector, rec.Major); ok {
			c.Manifest = m.Manifest.Version
		}
		c.FileHosts, _ = fileHostsOf(a, rec)
		if c.FileHosts == nil {
			c.FileHosts = []fileHostJSON{}
		}
		out = append(out, c)
	}
	return out
}

// fileHostEntries parses `--file-host` values: https URLs with an optional port and a path prefix ending in "/".
// "-" alone clears them.
func fileHostEntries(vals []string) ([]brokerlocal.FenceEntry, error) {
	if len(vals) == 1 && vals[0] == "-" {
		return nil, nil
	}
	var out []brokerlocal.FenceEntry
	for _, v := range vals {
		t, err := netguard.ParseURL(v)
		if err != nil || t.RawQuery != "" || !strings.HasSuffix(t.Path, "/") {
			return nil, fmt.Errorf("--file-host %q: an https URL ending in /, without a query", v)
		}
		e := brokerlocal.FenceEntry{Scheme: "https", Host: t.Host, PathPrefix: t.Path}
		if t.Port != 0 && t.Port != 443 {
			p := t.Port
			e.Port = &p
		}
		if brokerlocal.ValidateFenceEntry(e) != nil {
			return nil, fmt.Errorf("--file-host %q is not a valid host entry", v)
		}
		out = append(out, e)
	}
	if len(out) > brokerlocal.MaxFileHosts {
		return nil, fmt.Errorf("at most %d file hosts", brokerlocal.MaxFileHosts)
	}
	return out, nil
}

// fileEdit adds the file parts of `connection set` to edit, checked before anything is saved: --file-host
// replaces the record's extra file hosts inside the same state transaction (a narrowing that arrives over the
// tunnel meanwhile isn't undone), and a new --config must keep every inject file host on the fence's registrable
// domain (files_inject_domain), as at `connection add`.
func fileEdit(a *app, in connectionSetArgs, edit *state.LocalEdit) error {
	if len(in.FileHosts) > 0 {
		es, err := fileHostEntries(in.FileHosts)
		if err != nil {
			return err
		}
		edit.FileHosts = &es
	}
	if in.Config == nil {
		return nil
	}
	rec, ok, err := a.state.Record(in.ID)
	if err != nil || !ok {
		return err // an unknown connection is refused by the edit itself
	}
	return checkInjectDomains(a, rec.Connector, rec.Major, in.Config)
}

// checkInjectDomains is the check at `connection add` for connectors whose file hosts or fence take config.
func checkInjectDomains(a *app, connector string, major uint, config map[string]string) error {
	m, ok := a.state.Manifests().Get(connector, major)
	if !ok || m.Manifest.Files == nil {
		return nil // an unknown manifest is refused by the add itself
	}
	if err := manifest.CheckInjectDomains(m.Manifest, config); err != nil {
		return fmt.Errorf("%s: an inject file host must share a registrable domain with the connection's fence: %w",
			manifest.LintFilesInjectDomain, err)
	}
	return nil
}

// gatewayFileProtocol is told every Welcome's file_protocol (tunnel.Config.FileProtocol). At the first one with 1, a
// broker first set up with file support (config files_cap_pending) adds the join cap's file fields to its creation cap
// (files: read, 25 MiB; 25 Decisions): only a gateway that speaks the file protocol can decode them. A cap that already
// has file fields, set by the operator since, is kept as it is. A join with --allow-changes raises the cap here too, for
// uploads and for what it couldn't write itself.
func (a *app) gatewayFileProtocol(v uint32) {
	if v < grant.FileProtocol {
		return
	}
	a.mu.Lock()
	pending := a.cfg.FilesCapPending || a.cfg.AllowChangesCap != ""
	a.mu.Unlock()
	if pending {
		a.late.Go(a.writeJoinFilesCap) // off the session's handshake; it reports a local settings change
	}
}

func (a *app) writeJoinFilesCap() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.cfg.FilesCapPending && a.cfg.AllowChangesCap == "" {
		return
	}
	// Read, change and write in one state transaction, so a settings change applied meanwhile isn't undone.
	_, err := a.state.LocalEditSettings(context.Background(), func(st *brokerlocal.BrokerSettings) bool {
		now, derr := settingsDigest(*st)
		changed := false
		if a.cfg.FilesCapPending && !brokerlocal.HasFileFields(st.CreationCap) { // else the operator set them already
			jc := ceiling.JoinCreationCap()
			st.CreationCap.Files, st.CreationCap.MaxFileBytes = jc.Files, jc.MaxFileBytes
			changed = true
		}
		if a.cfg.AllowChangesCap == "" {
			return changed
		}
		if derr != nil || now != a.cfg.AllowChangesCap {
			a.log.Warn("the settings changed since join --allow-changes: new connections keep to them, and nothing more is allowed")
			return changed
		}
		changed = allowChanges(st) || changed || !brokerlocal.FilesAllowUpload(st.CreationCap)
		if !brokerlocal.HasFileFields(st.CreationCap) {
			st.CreationCap.MaxFileBytes = ceiling.JoinCreationCap().MaxFileBytes // without one, each manifest's maximum counts
		}
		st.CreationCap.Files = brokerlocal.TierAllow
		return changed
	})
	if err != nil {
		a.log.Warn("files: writing the join cap's file fields", "err", err)
		return
	}
	next := *a.cfg
	next.FilesCapPending, next.AllowChangesCap = false, ""
	if err := next.save(a.dir); err != nil {
		a.log.Warn("files: saving the config", "err", err)
		return
	}
	a.cfg = &next
	if a.client != nil {
		a.client.Notify()
	}
}
