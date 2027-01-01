package audit_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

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
		view := audit.Scoped(e.log, m, nil)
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
	for _, decides := range []bool{false, true} {
		view := audit.Scoped(e.log, &fakes.Membership{Owners: map[core.ConnectionID]core.UserID{"con_alice": "usr_alice"}},
			func(context.Context, core.Principal, core.ApprovalID) (bool, error) { return decides, nil })
		pg, err := view.List(ctx, e.wsp, core.AuditQuery{})
		if err != nil || len(pg.Items) != 1 {
			t.Fatalf("may decide %v: %+v, %v", decides, pg, err)
		}
		if b := audit.Body(pg.Items[0]); !bytes.Contains(b, []byte(`"unknown":["session"]`)) || bytes.Contains(b, []byte(`"size":`)) {
			t.Errorf("may decide %v: shown: %s", decides, b)
		}
	}
}

// The evidence of a decision about a personal connection is its owner's: anyone else, whatever their roles, gets the
// decision's metadata and its place in the log.
func TestApprovalEvidenceOfAPersonalConnection(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	st, cred := statement(t, "github.issue.comment.create@1", "apr_x", nil), []byte{7, 7}
	ev := passkeyEvidence(t, st, cred)
	e.append(t, audit.PasskeyRegistered(e.wsp, "usr_alice", cred, []byte{1}, -7, "kelso.test", "https://kelso.test", e.clock.Now()))
	decided := func(con string) core.ApprovalID {
		apr := ids.ApprovalID(ids.New(ids.PrefixApproval))
		e.append(t, audit.ApprovalDecided(e.wsp, apr, "usr_alice", "approve", st, ev, cred, e.clock.Now(),
			map[string]any{"connection": con, "op": "github.issue.comment.create@1", "call": "cal_1", "access": "fam_1"}))
		return apr
	}
	personal, shared := decided("con_alice"), decided("con_team")
	e.settle(t)
	view := audit.Scoped(e.log, &fakes.Membership{Owners: map[core.ConnectionID]core.UserID{"con_alice": "usr_alice"}}, nil)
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
		if !d.Entry.Redacted || d.Entry.Salt != nil || d.Entry.ContentSalt != nil || !bytes.Equal(d.Entry.Commit, was.Entry.Commit) || !bytes.Equal(d.Entry.Leaf, was.Entry.Leaf) ||
			d.Inclusion == nil {
			t.Errorf("%s: not marked redacted, or not the log's place: %+v", c.name, d.Entry)
		}
		var m map[string]any
		if err := json.Unmarshal(audit.Body(d.Entry), &m); err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{"statement", "evidence", "credential_id", "decider"} {
			if _, ok := m[k]; ok {
				t.Errorf("%s: the entry carries %s: %s", c.name, k, d.Entry.Entry)
			}
		}
		if m["op"] != "github.issue.comment.create@1" || m["connection"] != "con_alice" || m["access"] != "fam_1" {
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
	st := statement(t, "github.issue.comment.create@1", "apr_x", nil)
	up := evidence.EvidenceItem{Upstream: &evidence.UpstreamEvidence{V: evidence.UpstreamVersion, Kind: evidence.KindUpstream,
		ST: st, Who: "usr_alice", CID: "cch_1", Iss: "https://idp.test", Sub: "owner", IDT: token}}
	passkey := evidence.EvidenceItem{WebAuthn: &evidence.Evidence{ST: st, Who: "usr_alice", Cred: []byte{1},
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
		entry := audit.ApprovalDecided(e.wsp, ids.ApprovalID(ids.New(ids.PrefixApproval)), "usr_alice", "approve",
			st, c.evidence, nil, e.clock.Now(), map[string]any{"op": "github.issue.comment.create@1"})
		if c.name == "not decodable" {
			entry.Fields["statement"] = st // only an old entry can name one that its evidence doesn't give
		}
		e.append(t, entry)
	}
	e.settle(t)
	logged, err := e.log.List(ctx, e.wsp, core.AuditQuery{})
	if err != nil {
		t.Fatal(err)
	}
	shown, err := audit.Scoped(e.log, nil, nil).List(ctx, e.wsp, core.AuditQuery{})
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
		if c.withheld && !carries(audit.Body(was)) {
			t.Fatalf("%s: the logged entry has no token to leave out", c.name)
		}
		if carries(audit.Body(r)) {
			t.Errorf("%s: the shown entry carries the ID token", c.name)
		}
		if !c.withheld {
			if r.Redacted || len(r.Salt) == 0 || !reflect.DeepEqual(r, was) {
				t.Errorf("%s: changed: %+v", c.name, r)
			}
			continue
		}
		if !r.Redacted || r.Salt != nil || r.ContentSalt != nil || !bytes.Equal(r.Commit, was.Commit) || !bytes.Equal(r.Leaf, was.Leaf) {
			t.Errorf("%s: not marked redacted, or not the log's hashes: %+v", c.name, r)
		}
		if tlog.EntryField(r.Entry, "decider") != "usr_alice" || tlog.EntryField(r.Content, "statement") != base64.StdEncoding.EncodeToString(st) {
			t.Errorf("%s: more than the evidence is gone: %s", c.name, audit.Body(r))
		}
	}
}

// oneEntry is an audit reader that holds one record.
type oneEntry struct {
	core.AuditReader
	r  core.AuditRecord
	ev core.ApprovalDecisionEvidence
}

func (o oneEntry) ApprovalEvidence(_ context.Context, _ core.WorkspaceID, apr core.ApprovalID) (core.ApprovalEvidence, error) {
	return core.ApprovalEvidence{Approval: apr, Decisions: []core.ApprovalDecisionEvidence{o.ev}}, nil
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
			for i := range 2 * len(readers) {
				r, rec := readers[i/2], core.AuditRecord{Seq: 1, Entry: entry, Salt: []byte{1}}
				if i%2 == 1 {
					rec = audit.InTwoParts(rec)
				}
				view := audit.Scoped(oneEntry{r: rec}, &fakes.Membership{}, nil)
				pg, err := view.List(core.WithPrincipal(context.Background(), r.p), "wsp_x", core.AuditQuery{})
				if err != nil {
					t.Fatal(err)
				}
				got := pg.Items[0]
				if r.all || file.shown == "" {
					if !reflect.DeepEqual(got, rec) {
						t.Errorf("%s, %s: %+v %s", r.name, file.name, got, got.Entry)
					}
					continue
				}
				var e struct{ File json.RawMessage }
				if err := json.Unmarshal(audit.Body(got), &e); err != nil {
					t.Fatal(err)
				}
				if !got.Redacted || got.Salt != nil || got.ContentSalt != nil || string(e.File) != file.shown {
					t.Errorf("%s, %s: %+v %s", r.name, file.name, got, got.Entry)
				}
			}
		}
	}
}

// statementOf is a decision's statement of approval apr with the given bind.
func statementOf(op string, apr core.ApprovalID, bind map[string]string) evidence.Statement {
	if bind == nil {
		bind = map[string]string{}
	}
	return evidence.Statement{V: evidence.Version, Wsp: "wsp_x", Aid: string(apr), Nonce: make([]byte, 16), Iat: 1, Exp: 2, Brk: "brk_x",
		Con: "con_x", Op: op, Eff: []string{}, Root: "usr_alice", Ch: make([]byte, 32), DH: make([]byte, 32), Bind: bind, N: 1,
		Dec: evidence.DecisionApprove}
}

func statement(t *testing.T, op string, apr core.ApprovalID, bind map[string]string) []byte {
	t.Helper()
	b, err := statementOf(op, apr, bind).Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The statement of a repository file's download binds the service's hash of the file. A person who reads the log and an
// app that may decide the approval get the decision whole; its requester, and an app that only sees it, get it without
// the statement and what is signed over it, marked redacted, from the list and from the approval's evidence, for a batch
// and for an entry of any age.
func TestStatementIsForDeciders(t *testing.T) {
	const blob, mine, other = "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12", core.ApprovalID("apr_mine"), core.ApprovalID("apr_other")
	file := statementOf("github.file.download@1", mine, map[string]string{"owner": "acme", "name": "web", "sha": blob})
	theirs := file
	theirs.Aid = string(other)
	merge := statementOf("github.pull.merge@1", mine, map[string]string{"owner": "acme", "name": "web", "sha": blob}) // a commit
	encode := func(b []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	batch := func(items ...evidence.Statement) []byte {
		for i := range items {
			items[i].Nonce = bytes.Repeat([]byte{byte(i + 1)}, 16)
		}
		return encode(evidence.Batch{V: evidence.Version, Items: items}.Encode())
	}
	old := file
	old.Op = "github.file.download@0" // a version the manifest no longer has
	statements := []struct {
		name          string
		st            []byte
		agent, decide bool // whether the requester, and an app that may decide apr_mine alone, see it
		inBoth        bool // an old entry, which names the statement beside the evidence too
	}{
		{"a file", encode(file.Encode()), false, true, false},
		{"a file, named twice", encode(file.Encode()), false, true, true},
		{"a file, in an old entry", encode(old.Encode()), false, true, true},
		{"a batch with a file", batch(merge, file), false, true, false},
		{"a batch with a file of another approval", batch(merge, theirs), false, false, false},
		{"a merge", encode(merge.Encode()), true, true, false},
		{"a batch of merges", batch(merge, merge), true, true, false},
		{"not readable", []byte{0xa0}, false, false, false},
	}
	person := func(kind core.PrincipalKind, id core.PrincipalID, app string, scopes ...string) core.Principal {
		return core.Principal{Workspace: "wsp_x", ID: id, Kind: kind, App: app, Scopes: scopes, Chain: core.Chain{IDs: []core.PrincipalID{id}}}
	}
	const all = 2
	readers := []struct {
		name string
		p    core.Principal
		sees int // 0: as the requester, 1: as an app that may decide, all: everything
	}{
		{"an auditor", person(ids.KindUser, "usr_audit", "", core.ScopeAuditRead), all},
		{"an admin's device", person(ids.KindDevice, "dev_admin", "", core.ScopeAdminAudit), all},
		{"the requester", person(ids.KindAgent, "agt_req", "", core.ScopeAuditRead), 0},
		{"an app that sees the approval", person(ids.KindUser, "usr_alice", "app_board", core.ScopeAuditRead, core.ScopeAdminAudit), 0},
		{"an app that may decide it", person(ids.KindUser, "usr_alice", "app_decides", core.ScopeAuditRead), 1},
		{"a person without the scope", person(ids.KindUser, "usr_bob", ""), 0},
	}
	mayDecide := func(_ context.Context, p core.Principal, id core.ApprovalID) (bool, error) {
		return p.App == "app_decides" && id == mine, nil
	}
	for _, c := range statements {
		signed := encode(evidence.DecisionEvidence{{WebAuthn: &evidence.Evidence{ST: c.st, Who: "usr_alice", Cred: []byte{1},
			WA: evidence.Assertion{AD: []byte{2}, CDJ: []byte("{}"), Sig: []byte{3}}}}}.Encode())
		fields := audit.ApprovalDecided("wsp_x", mine, "usr_alice", "approve", c.st, signed, []byte{1}, time.Unix(1, 0),
			map[string]any{"op": "x", "client_decision": "a.b.c"}).Fields
		if c.inBoth {
			fields["statement"] = c.st
		}
		entry := encode(json.Marshal(fields))
		for i := range 2 * len(readers) {
			r, rec := readers[i/2], core.AuditRecord{Seq: 1, Entry: entry, Salt: []byte{1}, Commit: []byte{2}}
			if i%2 == 1 {
				rec = audit.InTwoParts(rec)
			}
			view := audit.Scoped(oneEntry{r: rec, ev: core.ApprovalDecisionEvidence{Seq: 1, Statement: c.st, Evidence: signed,
				CredentialID: []byte{1}, Entry: rec}}, &fakes.Membership{}, mayDecide)
			ctx := core.WithPrincipal(context.Background(), r.p)
			pg, err := view.List(ctx, "wsp_x", core.AuditQuery{})
			if err != nil {
				t.Fatal(err)
			}
			ev, err := view.ApprovalEvidence(ctx, "wsp_x", mine)
			if err != nil {
				t.Fatal(err)
			}
			d := ev.Decisions[0]
			if r.sees == all || r.sees == 1 && c.decide || r.sees == 0 && c.agent {
				if !reflect.DeepEqual(pg.Items[0], rec) || !reflect.DeepEqual(d.Entry, rec) || !bytes.Equal(d.Statement, c.st) || !bytes.Equal(d.Evidence, signed) {
					t.Errorf("%s, %s: not whole: %s", r.name, c.name, pg.Items[0].Entry)
				}
				continue
			}
			if d.Statement != nil || d.Evidence != nil {
				t.Errorf("%s, %s: the evidence holds the statement", r.name, c.name)
			}
			for _, got := range []core.AuditRecord{pg.Items[0], d.Entry} {
				var e map[string]any
				if err := json.Unmarshal(audit.Body(got), &e); err != nil {
					t.Fatal(err)
				}
				if e["statement"] != nil || e["evidence"] != nil || e["client_decision"] != nil || e["decider"] != "usr_alice" {
					t.Errorf("%s, %s: %s", r.name, c.name, got.Entry)
				}
				if !got.Redacted || got.Salt != nil || got.ContentSalt != nil || !bytes.Equal(got.Commit, rec.Commit) {
					t.Errorf("%s, %s: not marked redacted: %+v", r.name, c.name, got)
				}
			}
		}
	}
	// Who may decide can't be looked up: the read fails.
	b := encode(json.Marshal(audit.ApprovalDecided("wsp_x", mine, "usr_alice", "approve", encode(file.Encode()), nil, nil, time.Unix(1, 0), nil).Fields))
	view := audit.Scoped(oneEntry{r: core.AuditRecord{Seq: 1, Entry: b}}, &fakes.Membership{},
		func(context.Context, core.Principal, core.ApprovalID) (bool, error) {
			return false, errors.New("the database is away")
		})
	if pg, err := view.List(context.Background(), "wsp_x", core.AuditQuery{}); err == nil {
		t.Errorf("listed %+v", pg)
	}
}
