package audit_test

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/tlog"
)

// logged appends entries to an empty log and returns their records. The log verifies.
func (e *env) logged(t *testing.T, entries ...core.AuditEntry) []core.AuditRecord {
	t.Helper()
	return e.loggedOf(t, len(entries), entries...)
}

// loggedOf is logged for a log that holds n entries afterwards.
func (e *env) loggedOf(t *testing.T, n int, entries ...core.AuditEntry) []core.AuditRecord {
	t.Helper()
	e.append(t, entries...)
	e.settle(t)
	page, err := e.log.List(context.Background(), e.wsp, core.AuditQuery{Limit: audit.MaxListLimit})
	if err != nil || len(page.Items) != n {
		t.Fatalf("%d entries, %v", len(page.Items), err)
	}
	if rep := e.verify(t); !rep.OK() {
		t.Fatalf("the log doesn't verify: %v", codes(rep))
	}
	return page.Items
}

// What stays of an entry of every kind when its content is deleted, and what is content. A member that moves from one to
// the other is either personal data that can't be deleted, or a call that reconciliation can't compare any more.
func TestWhatStaysOfAnEntry(t *testing.T) {
	at := time.Date(2026, 12, 5, 10, 41, 7, 0, time.UTC)
	hash := strings.Repeat("ab", 32)
	type m = map[string]any
	chain := func() m {
		return m{"root": "usr_alice", "leaf": "agt_bot", "ids": []any{"usr_alice", "agt_bot"}, "hash": hash}
	}
	kept, ids := m{"root": "usr_alice", "leaf": "agt_bot", "hash": hash}, m{"ids": []any{"usr_alice", "agt_bot"}}
	entry := func(kind core.AuditKind, event string, f m) core.AuditEntry {
		return core.AuditEntry{Kind: kind, Event: event, Fields: f}
	}
	with := func(e core.AuditEntry, f m) core.AuditEntry {
		for k, v := range f {
			e.Fields[k] = v
		}
		return e
	}
	size := int64(9)
	file := audit.File{Deliver: "handle", Name: &audit.QueryDigest{Len: 9, MAC: hash}, Ext: "pdf", TypeSniffed: "application/pdf", Size: &size,
		SHA256: hash, SHA256Source: hash, Hosts: []string{"files.customer.example"}, Binding: "metadata", Taint: "high"}
	cases := []struct {
		e              core.AuditEntry
		stays, content m
	}{
		{entry(core.AuditCall, "call.completed", m{"call": "call_1", "chain": chain(), "access": "fam_1", "session": "ws_1", "client_id": "https://client.example/meta.json?a=1&b=2",
			"connection": "con_one", "connector": "github", "op": "github.issue.comment.create@1", "tier": "op", "summary": "Comment on acme/api#4",
			"args_hash": hash, "decision": m{"outcome": "ask", "rules": []any{"writes-ask"}, "floor": false}, "approval": "apr_1", "broker": "brk_1",
			"grant": "0a0b", "grants": []any{"0a0a", "0a0b"}, "receipt": hash, "receipts": []any{hash}, "result": m{"status": "ok", "http": 201, "ms": 4,
				"answered": true, "last": "failed"}, "screening": m{"withheld": 1}}),
			m{"call": "call_1", "chain": kept, "access": "fam_1", "session": "ws_1", "client_id": "https://client.example/meta.json?a=1&b=2", "connection": "con_one",
				"connector": "github", "op": "github.issue.comment.create@1", "tier": "op", "decision": m{"outcome": "ask"}, "approval": "apr_1",
				"broker": "brk_1", "grant": "0a0b", "grants": []any{"0a0a", "0a0b"}, "receipt": hash, "receipts": []any{hash},
				"result": m{"status": "ok", "http": 201., "answered": true, "last": "failed"}},
			m{"chain": ids, "summary": "Comment on acme/api#4", "args_hash": hash, "decision": m{"rules": []any{"writes-ask"}, "floor": false},
				"result": m{"ms": 4.}, "screening": m{"withheld": 1.}}},
		{entry(core.AuditCall, "call.completed", m{"acting_user": m{"id": "usr_customer", "external_id": "customer-42", "stated_by": "app_product"}}),
			m{"acting_user": m{"id": "usr_customer", "stated_by": "app_product"}}, m{"acting_user": m{"external_id": "customer-42"}}},
		{entry(core.AuditCall, "call.failed", m{"call": "call_1", "op": "http.raw", "tier": "http", "http": m{"method": "GET", "path": "/customers/ada"},
			"file":   m{"direction": "upload", "unfinished": true, "stage": "stg_1", "hosts": []any{"up.customer.example"}},
			"result": m{"status": "failed", "http": 0}, "refusal": m{"code": "policy_denied", "broker": "host_denied", "step": "execute", "rule": "r"}}),
			m{"call": "call_1", "op": "http.raw", "tier": "http", "file": m{"direction": "upload", "unfinished": true},
				"result": m{"status": "failed", "http": 0.}, "refusal": m{"code": "policy_denied", "broker": "host_denied"}},
			m{"http": m{"method": "GET", "path": "/customers/ada"}, "file": m{"stage": "stg_1", "hosts": []any{"up.customer.example"}},
				"refusal": m{"step": "execute", "rule": "r"}}},
		{entry(core.AuditRefusal, "call.read_refused", m{"call": "call_1", "source": "src_1", "actor": "system", "read": m{"for": "x@1", "purpose": "preview"},
			"refusal": m{"code": "invalid_input", "step": "read"}}),
			m{"call": "call_1", "source": "src_1", "refusal": m{"code": "invalid_input"}},
			m{"actor": "system", "read": m{"for": "x@1", "purpose": "preview"}, "refusal": m{"step": "read"}}},
		{audit.FileFetched("", "call_1", "fh_1", core.FileOutcome("ok"), audit.FileStep{Broker: "brk_1", Op: "chat.file.download@1", Connection: "con_one",
			Grant: []byte{10}, Receipt: []byte{11}, Status: "ok", Consumer: "app_1", Openings: []tlog.Opening{{Receipt: hash, Salt: "0c", RH: hash, RespD: hash}}}, file, at),
			m{"call": "call_1", "consumer": "app_1", "outcome": "ok", "broker": "brk_1", "grant": "0a", "receipt": "0b", "op": "chat.file.download@1", "connection": "con_one",
				"result": m{"status": "ok"}, "file": m{"binding": "metadata"}},
			m{"openings": []any{m{"receipt": hash, "salt": "0c", "rh": hash, "respd": hash}}, "handle": "fh_1", "file": m{"deliver": "handle", "name": m{"len": 9., "mac": hash}, "ext": "pdf", "type_sniffed": "application/pdf",
				"size": 9., "sha256": hash, "sha256_source": hash, "hosts": []any{"files.customer.example"}, "screened": false, "taint": "high"}}},
		{audit.WithCaller(audit.FileRefused("", "call_1", "fh_1", "file_changed", audit.File{Deliver: "handle"}, at),
			core.Principal{Access: "fam_1", Chain: core.Chain{IDs: []core.PrincipalID{"usr_alice"}}}, "con_one", "chat.file.download@1"),
			m{"call": "call_1", "code": "file_changed", "access": "fam_1", "connection": "con_one", "op": "chat.file.download@1", "chain": m{"root": "usr_alice", "leaf": "usr_alice"}},
			m{"handle": "fh_1", "file": m{"deliver": "handle", "screened": false}, "chain": m{"ids": []any{"usr_alice"}}}},
		{audit.StagedEntry(context.Background(), nil, core.Principal{ID: "agt_bot", Access: "fam_1"}, core.StageFacts{ID: "stg_1", ExpiresAt: at}, at),
			m{"access": "fam_1"}, m{"stage": "stg_1", "principal": "agt_bot", "findings": []any{}, "expires_at": "2026-12-05T10:41:07Z",
				"file": m{"deliver": "", "screened": false, "size": 0.}}},
		{with(audit.ApprovalDecided("", "apr_1", "usr_alice", "approve", []byte("st"), []byte{1}, []byte{0xfb, 0xef}, at, nil), m{"connection": "con_one", "comment": "for Ada"}),
			m{"approval": "apr_1", "decider": "usr_alice", "decision": "approve", "credential_id": "--8", "connection": "con_one"},
			m{"evidence": "AQ==", "comment": "for Ada"}},
		{audit.ApprovalDecided("", "apr_1", "usr_alice", "deny", []byte("st"), nil, nil, at, m{"via": "client", "app": "app_1"}),
			m{"approval": "apr_1", "decider": "usr_alice", "decision": "deny", "credential_id": "", "app": "app_1"},
			m{"evidence": nil, "statement": "c3Q=", "via": "client"}},
		{audit.PasskeyRegistered("", "usr_alice", []byte{1}, []byte{2}, -7, "kelso.test", "https://kelso.test", at),
			m{"credential_id": "AQ"},
			m{"user": "usr_alice", "public_key": "Ag==", "alg": -7., "rp_id": "kelso.test", "origin": "https://kelso.test"}},
		{entry(core.AuditCall, core.EventWatchPolls, m{"source": "src_1", "connection": "con_one", "watch_kind": "mail", "broker": "brk_1", "first_receipt": 1,
			"last_receipt": 9, "polls": 9, "stream_dropped": 0, "receipts_hash": hash}),
			m{"source": "src_1", "connection": "con_one", "broker": "brk_1", "first_receipt": 1., "last_receipt": 9., "polls": 9., "receipts_hash": hash},
			m{"watch_kind": "mail", "stream_dropped": 0.}},
		{entry(core.AuditAdmin, core.EventAppKeysSeen, m{"app": "app_1", "source": "jwks", "keys": []any{m{"jkt": "x"}}}),
			m{"app": "app_1"}, m{"source": "jwks", "keys": []any{m{"jkt": "x"}}}},
		{entry(core.AuditAdmin, "broker_pool.approved", m{"pool": "brk_1", "via": "host"}), m{"pool": "brk_1"}, m{"via": "host"}},
		{entry(core.AuditAdmin, "broker_pool.approved", m{"pool": "Ada's pool"}), m{}, m{"pool": "Ada's pool"}},
		{entry(core.AuditAdmin, "connection.ceiling_changed", m{"connection": "con_one", "label": "Ada's mail", "broker": "brk_1",
			"from": m{"file_hosts": []any{"files.customer.example"}}}),
			m{"connection": "con_one", "broker": "brk_1"}, m{"label": "Ada's mail", "from": m{"file_hosts": []any{"files.customer.example"}}}},
		{entry(core.AuditConfig, "policy.activated", m{"version": 3}), m{}, m{"version": 3.}},
		{entry(core.AuditContent, "content.released", m{"connection": "con_one", "reason": "Ada asked"}), m{"connection": "con_one"}, m{"reason": "Ada asked"}},
		{entry(core.AuditStaff, "staff.note", nil), m{}, m{}},
		{entry(core.AuditSystem, "source.failing", m{"source": "src_1", "state": "failing"}), m{"source": "src_1"}, m{"state": "failing"}},
	}
	e := setup(t)
	entries := make([]core.AuditEntry, len(cases))
	for i, c := range cases {
		entries[i] = c.e
		entries[i].Workspace = e.wsp
	}
	records := e.logged(t, entries...)
	for i, c := range cases {
		t.Run(c.e.Event, func(t *testing.T) {
			r := records[i]
			var stays, content, whole, given m
			for part, raw := range map[*m][]byte{&stays: r.Entry, &content: r.Content, &whole: audit.Body(r)} {
				if err := json.Unmarshal(raw, part); err != nil {
					t.Fatal(err)
				}
			}
			if stays["v"] != 2. || stays["event"] != c.e.Event || len(stays[tlog.MemberContentCommit].(string)) != 64 {
				t.Errorf("not an entry of version 2: %s", r.Entry)
			}
			for _, part := range []m{stays, whole} {
				for _, k := range []string{"v", "kind", "event", "time", "tenant", tlog.MemberContentCommit} { //nolint:goconst // the members of every entry
					delete(part, k)
				}
			}
			if !reflect.DeepEqual(stays, c.stays) || !reflect.DeepEqual(content, c.content) {
				t.Errorf("stays   %v\nwant    %v\ncontent %v\nwant    %v", stays, c.stays, content, c.content)
			}
			raw, _ := json.Marshal(c.e.Fields)
			_ = json.Unmarshal(raw, &given)
			if len(given)+len(whole) > 0 && !reflect.DeepEqual(whole, given) {
				t.Errorf("together %v\ngiven    %v", whole, given)
			}
		})
	}
}

// The name of a member that stays doesn't let content stay: free text, a path and an address under it are content.
func TestTextNeverStays(t *testing.T) {
	e := setup(t)
	paths := audit.StayingMembers()
	if len(paths) < 30 || !slices.Contains(paths, "result.status") || !slices.Contains(paths, "decision") {
		t.Fatalf("members: %v", paths)
	}
	texts := []any{"about Zoe", "/customers/zoe", "zoe@customer.example, bob@customer.example",
		"zoe@customer.example", "files.zoe.example", []string{"about Zoe"}, map[string]any{"zoe": 1}}
	var entries []core.AuditEntry
	for _, p := range paths {
		if p == "client_id" { // an OAuth client's id can be a URL
			continue
		}
		for _, v := range texts {
			f := map[string]any{p: v}
			if outer, inner, ok := strings.Cut(p, "."); ok {
				f = map[string]any{outer: map[string]any{inner: v}}
			}
			entries = append(entries, core.AuditEntry{Workspace: e.wsp, Kind: core.AuditCall, Event: "call.completed", Fields: f})
		}
	}
	for i, r := range e.logged(t, entries...) {
		var entry map[string]json.RawMessage
		if err := json.Unmarshal(r.Entry, &entry); err != nil {
			t.Fatal(err)
		}
		// The workspace id is metadata and may contain the needle; all supplied text is checked below.
		if got := string(entry["tenant"]); got != fmt.Sprintf("%q", e.wsp) {
			t.Fatalf("workspace: %s", got)
		}
		delete(entry, "tenant")
		body, err := json.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(string(body)), "zoe") || !strings.Contains(strings.ToLower(string(r.Content)), "zoe") {
			t.Errorf("%v: %s", entries[i].Fields, r.Entry)
		}
	}
}

// A content that is too large is cut, and the log still verifies: a member that lies in both parts is cut inside, since a
// text in place of its object would contradict the part that stays. Openings are never cut.
func TestLargeContentIsCutInside(t *testing.T) {
	e := setup(t)
	hosts := make([]string, 3000)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("host-%d.customer.example", i)
	}
	openings := make([]map[string]any, 50)
	for i := range openings {
		openings[i] = map[string]any{"receipt": fmt.Sprintf("%064x", i), "hosts": hosts[:60]}
	}
	call := func(f map[string]any) core.AuditEntry {
		f["call"], f["result"], f["note"] = "call_1", map[string]any{"status": "ok", "error": strings.Repeat("x", 50<<10)}, "small"
		return core.AuditEntry{Workspace: e.wsp, Kind: core.AuditCall, Event: "call.completed", Fields: f}
	}
	rs := e.logged(t, call(map[string]any{"file": map[string]any{"direction": "upload", "hosts": hosts, "size": 9}}),
		call(map[string]any{"summary": strings.Repeat("s", 100<<10), tlog.MemberOpenings: openings}))
	for i, r := range rs {
		var c struct {
			Note     string
			File     struct{ Hosts any }
			Result   struct{ Error string }
			Openings []map[string]any
		}
		if err := json.Unmarshal(r.Content, &c); err != nil {
			t.Fatal(err)
		}
		cut, _ := c.File.Hosts.(string)
		if c.Note != "small" || !strings.HasPrefix(c.Result.Error, "‹truncated:") || (i == 0) != strings.HasPrefix(cut, "‹truncated:") ||
			i == 1 && (len(c.Openings) != len(openings) || len(c.Openings[49]["hosts"].([]any)) != 60) {
			t.Errorf("entry %d: %.300s", i, r.Content)
		}
	}
	if !strings.Contains(string(rs[0].Entry), `"file":{"direction":"upload"}`) || !strings.Contains(string(rs[0].Entry), `"result":{"status":"ok"}`) {
		t.Errorf("what stays was cut: %s", rs[0].Entry)
	}
}

// An entry from before the split is one body. Reading, verifying, erasing and pruning it goes on.
func TestEntryFromBeforeTheSplit(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	old := func(id, summary string) {
		body, err := tlog.Canonical([]byte(`{"v":1,"kind":"call","event":"call.completed","time":"2026-12-05T10:41:07Z","tenant":"` + string(e.wsp) +
			`","connection":"con_one","summary":"` + summary + `"}`))
		if err != nil {
			t.Fatal(err)
		}
		salt := []byte("0123456789abcdef")
		commit, _ := tlog.Commit(salt, body)
		leaf := tlog.Leaf(commit)
		if err := e.st.WithWorkspace(ctx, e.wsp, func(q *store.Queries) error {
			return q.InsertAuditEntry(ctx, store.InsertAuditEntryParams{WorkspaceID: string(e.wsp), ID: id, Kind: "call", Body: body, Entry: body,
				Salt: salt, CommitHash: commit[:], LeafHash: leaf[:]})
		}); err != nil {
			t.Fatal(err)
		}
	}
	old("aud_old1", "first")
	old("aud_old2", "second")
	r := e.loggedOf(t, 3, e.entry(1))
	if r[0].Content != nil || r[0].ContentSalt != nil || !strings.Contains(string(audit.Body(r[0])), `"summary":"first"`) || r[2].Content == nil {
		t.Fatalf("%+v", r)
	}
	if err := e.log.Erase(ctx, e.wsp, 1, "usr_admin", "asked"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.log.Prune(ctx, e.wsp, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	e.settle(t)
	// The record of a removal says all it says for good.
	page, err := e.log.List(ctx, e.wsp, core.AuditQuery{SinceSeq: 3})
	if err != nil || len(page.Items) < 2 {
		t.Fatalf("%+v %v", page, err)
	}
	for _, r := range page.Items {
		if r.Entry != nil && string(r.Content) != "{}" {
			t.Errorf("%s has a content: %s", r.Entry, r.Content)
		}
	}
	if rep := e.verify(t); !rep.OK() || rep.NErased != 1 || rep.NPruned < 2 {
		t.Fatalf("%v %+v", codes(rep), rep)
	}
}
