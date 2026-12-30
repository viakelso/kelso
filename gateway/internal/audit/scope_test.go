package audit_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/tlog"
)

// failingMembership can't look a connection up.
type failingMembership struct{ core.Membership }

func (failingMembership) Personal(context.Context, core.WorkspaceID, core.ConnectionID) (core.UserID, bool, error) {
	return "", false, errors.New("the database is away")
}

// When nothing says whose connection an entry is on, the read fails: neither whole nor marked redacted, which would tell
// the reader (and kelso audit reconcile) that the connection is another member's.
func TestAuditViewFailsWithoutTheOwner(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	apr := ids.ApprovalID(ids.New(ids.PrefixApproval))
	e.append(t, audit.ApprovalDecided(e.wsp, apr, "usr_alice", "approve", []byte{0xa0}, nil, nil, e.clock.Now(),
		map[string]any{"connection": "con_x"}))
	e.settle(t)
	for name, m := range map[string]core.Membership{"no membership": nil, "a failed lookup": failingMembership{}} {
		view := audit.Scoped(e.log, m)
		if pg, err := view.List(ctx, e.wsp, core.AuditQuery{}); err == nil || len(pg.Items) != 0 {
			t.Errorf("%s: list: %+v %v", name, pg, err)
		}
		if ev, err := view.ApprovalEvidence(ctx, e.wsp, apr); err == nil || len(ev.Decisions) != 0 {
			t.Errorf("%s: evidence: %+v %v", name, ev, err)
		}
	}
}

// Without the note, an entry about something that the gateway doesn't know would look like one about something it knows.
func TestAuditViewKeepsTheNoteOfTheUnknown(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	e.append(t, core.AuditEntry{Workspace: e.wsp, Kind: core.AuditConfig, Event: "browser.file_moved", Time: e.clock.Now(),
		Fields: map[string]any{"connection": "con_alice", "unknown": []string{"session"}, "size": 3}})
	e.settle(t)
	pg, err := audit.Scoped(e.log, &fakes.Membership{Owners: map[core.ConnectionID]core.UserID{"con_alice": "usr_alice"}}).List(ctx, e.wsp, core.AuditQuery{})
	if err != nil || len(pg.Items) != 1 {
		t.Fatalf("%+v, %v", pg, err)
	}
	if b := pg.Items[0].Entry; !bytes.Contains(b, []byte(`"unknown":["session"]`)) || bytes.Contains(b, []byte("size")) {
		t.Errorf("shown: %s", b)
	}
}

// The evidence of a decision about a personal connection is its owner's: anyone else, whatever their roles, gets the
// decision's metadata and its place in the log.
func TestApprovalEvidenceOfAPersonalConnection(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	st, ev, cred := []byte{0xa1, 0x61, 0x61, 0x01}, []byte{0xa0}, []byte{7, 7}
	e.append(t, audit.PasskeyRegistered(e.wsp, "usr_alice", cred, []byte{1}, -7, "kelso.test", "https://kelso.test", e.clock.Now()))
	decided := func(con string) core.ApprovalID {
		apr := ids.ApprovalID(ids.New(ids.PrefixApproval))
		e.append(t, audit.ApprovalDecided(e.wsp, apr, "usr_alice", "approve", st, ev, cred, e.clock.Now(),
			map[string]any{"connection": con, "op": "github.issue.comment.create@1", "call": "cal_1"}))
		return apr
	}
	personal, shared := decided("con_alice"), decided("con_team")
	e.settle(t)
	view := audit.Scoped(e.log, &fakes.Membership{Owners: map[core.ConnectionID]core.UserID{"con_alice": "usr_alice"}})
	as := func(chain ...core.PrincipalID) context.Context {
		return core.WithPrincipal(ctx, core.Principal{Workspace: e.wsp, ID: chain[len(chain)-1], Chain: core.Chain{IDs: chain}})
	}
	for _, c := range []struct {
		name  string
		ctx   context.Context
		apr   core.ApprovalID
		whole bool
	}{
		{"the owner", as("usr_alice"), personal, true},
		{"the owner's agent", as("usr_alice", "agt_a"), personal, true},
		{"an auditor", as("usr_bob"), personal, false},
		{"an auditor's agent", as("usr_bob", "agt_b"), personal, false},
		{"nobody", ctx, personal, false},
		{"an auditor, on a shared connection", as("usr_bob"), shared, true},
	} {
		logged, err := e.log.ApprovalEvidence(ctx, e.wsp, c.apr)
		if err != nil {
			t.Fatal(err)
		}
		got, err := view.ApprovalEvidence(c.ctx, e.wsp, c.apr)
		if err != nil || len(got.Decisions) != 1 || got.Checkpoint == nil {
			t.Fatalf("%s: %+v %v", c.name, got, err)
		}
		if c.whole {
			if !reflect.DeepEqual(got, logged) || len(got.Passkeys) != 1 {
				t.Errorf("%s: not as logged: %+v", c.name, got)
			}
			continue
		}
		d, was := got.Decisions[0], logged.Decisions[0]
		if len(d.Statement) != 0 || len(d.Evidence) != 0 || len(d.CredentialID) != 0 || len(got.Passkeys) != 0 || len(got.AppKeys) != 0 {
			t.Errorf("%s: evidence: %+v", c.name, got)
		}
		if !d.Entry.Redacted || d.Entry.Salt != nil || !bytes.Equal(d.Entry.Commit, was.Entry.Commit) || !bytes.Equal(d.Entry.Leaf, was.Entry.Leaf) ||
			d.Inclusion == nil {
			t.Errorf("%s: not marked redacted, or not the log's place: %+v", c.name, d.Entry)
		}
		var m map[string]any
		if err := json.Unmarshal(d.Entry.Entry, &m); err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{"statement", "evidence", "credential_id", "decider"} {
			if _, ok := m[k]; ok {
				t.Errorf("%s: the entry carries %s: %s", c.name, k, d.Entry.Entry)
			}
		}
		if m["op"] != "github.issue.comment.create@1" || m["connection"] != "con_alice" {
			t.Errorf("%s: no metadata: %s", c.name, d.Entry.Entry)
		}
	}
}

// The evidence of a decision confirmed at the identity provider holds the approver's ID token: the view leaves it out
// of the entries the log really holds, says so and withholds the salt. Passkey evidence and a deny are shown whole.
func TestAuditViewDropsTheIDToken(t *testing.T) {
	const token = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJvd25lciJ9.c2lnbmF0dXJl"
	ctx := context.Background()
	e := setup(t)
	up := evidence.EvidenceItem{Upstream: &evidence.UpstreamEvidence{V: evidence.UpstreamVersion, Kind: evidence.KindUpstream,
		ST: []byte{0xa0}, Who: "usr_alice", CID: "cch_1", Iss: "https://idp.test", Sub: "owner", IDT: token}}
	passkey := evidence.EvidenceItem{WebAuthn: &evidence.Evidence{ST: []byte{0xa0}, Who: "usr_alice", Cred: []byte{1},
		WA: evidence.Assertion{AD: []byte{2}, CDJ: []byte("{}"), Sig: []byte{3}}}}
	encode := func(set ...evidence.EvidenceItem) []byte {
		b, err := evidence.DecisionEvidence(set).Encode()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	upstream := encode(up)
	cases := []struct {
		name     string
		evidence []byte
		withheld bool
	}{
		{"identity provider", upstream, true},
		{"identity provider and passkey", encode(up, passkey), true},
		{"not decodable", upstream[:len(upstream)-1], true},
		{"passkey", encode(passkey), false},
		{"deny", nil, false},
	}
	for _, c := range cases {
		e.append(t, audit.ApprovalDecided(e.wsp, ids.ApprovalID(ids.New(ids.PrefixApproval)), "usr_alice", "approve",
			[]byte{0xa0}, c.evidence, nil, e.clock.Now(), map[string]any{"op": "github.issue.comment.create@1"}))
	}
	e.settle(t)
	logged, err := e.log.List(ctx, e.wsp, core.AuditQuery{})
	if err != nil {
		t.Fatal(err)
	}
	shown, err := audit.Scoped(e.log, nil).List(ctx, e.wsp, core.AuditQuery{})
	if err != nil || len(shown.Items) != len(cases) || len(logged.Items) != len(cases) {
		t.Fatalf("%d of %d entries, %v", len(shown.Items), len(logged.Items), err)
	}
	// carries reports whether the entry holds the token, as it is or inside an encoded member.
	carries := func(entry json.RawMessage) bool {
		var m map[string]any
		if err := json.Unmarshal(entry, &m); err != nil {
			t.Fatal(err)
		}
		for _, v := range m {
			s, _ := v.(string)
			b, _ := base64.StdEncoding.DecodeString(s)
			if bytes.Contains(b, []byte(token[:40])) {
				return true
			}
		}
		return bytes.Contains(entry, []byte(token[:40]))
	}
	for i, c := range cases {
		was, r := logged.Items[i], shown.Items[i]
		if c.withheld && !carries(was.Entry) {
			t.Fatalf("%s: the logged entry has no token to leave out", c.name)
		}
		if carries(r.Entry) {
			t.Errorf("%s: the shown entry carries the ID token", c.name)
		}
		if !c.withheld {
			if r.Redacted || len(r.Salt) == 0 || !bytes.Equal(r.Entry, was.Entry) {
				t.Errorf("%s: changed: %+v", c.name, r)
			}
			continue
		}
		if !r.Redacted || r.Salt != nil || !bytes.Equal(r.Commit, was.Commit) || !bytes.Equal(r.Leaf, was.Leaf) {
			t.Errorf("%s: not marked redacted, or not the log's hashes: %+v", c.name, r)
		}
		if tlog.EntryField(r.Entry, "decider") != "usr_alice" || tlog.EntryField(r.Entry, "statement") == "" {
			t.Errorf("%s: more than the evidence is gone: %s", c.name, r.Entry)
		}
	}
}

// oneEntry is an audit reader that holds one record.
type oneEntry struct {
	core.AuditReader
	r core.AuditRecord
}

func (o oneEntry) List(context.Context, core.WorkspaceID, core.AuditQuery) (core.AuditPage, error) {
	return core.AuditPage{Items: []core.AuditRecord{o.r}, Complete: true}, nil
}

// The digest of a file as the broker streamed it is shown to a person who reads the audit log, not to an agent or an
// app, unless it is the digest of what was delivered. The entry then says it is redacted and has no salt.
func TestAuditViewOfAFileDigest(t *testing.T) {
	principal := func(kind core.PrincipalKind, app string, scopes ...string) core.Principal {
		return core.Principal{Workspace: "wsp_x", ID: "p", Kind: kind, App: app, Scopes: scopes}
	}
	readers := []struct {
		name string
		p    core.Principal
		all  bool
	}{
		{"a person", principal(ids.KindUser, "", core.ScopeAuditRead), true},
		{"a person's device", principal(ids.KindDevice, "", core.ScopeAdminAudit), true},
		{"a person without the scope", principal(ids.KindUser, ""), false},
		{"an app acting as a person", principal(ids.KindUser, "app_x", core.ScopeAuditRead), false},
		{"an agent", principal(ids.KindAgent, "", core.ScopeAuditRead, core.ScopeAdminAudit), false},
	}
	for _, file := range []struct {
		name, entry, shown string // shown: the file an agent or app sees; "" when the entry is shown whole
	}{
		{"inline, changed", `{"deliver":"inline","sha256":"bb","sha256_source":"aa","size":9}`, `{"deliver":"inline","size":9}`},
		{"inline, nothing delivered", `{"deliver":"inline","sha256_source":"aa"}`, `{"deliver":"inline"}`},
		{"inline, in the old form", `{"deliver":"inline","sha256":"aa","sha256_source":"aa"}`, `{"deliver":"inline"}`},
		{"inline from JSON, in the old form", `{"deliver":"inline","sha256":"aa","sha256_source":"cc"}`, `{"deliver":"inline"}`},
		{"inline, no digest", `{"deliver":"inline","size":9}`, ""},
		{"handle, changed", `{"deliver":"handle","sha256":"bb","sha256_source":"aa"}`, `{"deliver":"handle","sha256":"bb"}`},
		{"handle, unchanged", `{"deliver":"handle","sha256":"aa","sha256_source":"aa"}`, ""},
	} {
		for _, event := range []string{"", audit.EventFileFetched} {
			entry := []byte(`{"call":"call_1","event":"` + event + `","file":` + file.entry + `}`)
			view := audit.Scoped(oneEntry{r: core.AuditRecord{Seq: 1, Entry: entry, Salt: []byte{1}}}, &fakes.Membership{})
			for _, r := range readers {
				pg, err := view.List(core.WithPrincipal(context.Background(), r.p), "wsp_x", core.AuditQuery{})
				if err != nil {
					t.Fatal(err)
				}
				got := pg.Items[0]
				if r.all || file.shown == "" {
					if got.Redacted || !bytes.Equal(got.Entry, entry) || len(got.Salt) == 0 {
						t.Errorf("%s, %s: %+v %s", r.name, file.name, got, got.Entry)
					}
					continue
				}
				var e struct{ File json.RawMessage }
				if err := json.Unmarshal(got.Entry, &e); err != nil {
					t.Fatal(err)
				}
				if !got.Redacted || got.Salt != nil || string(e.File) != file.shown {
					t.Errorf("%s, %s: %+v %s", r.name, file.name, got, got.Entry)
				}
			}
		}
	}
}
