package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	contract "viakelso.com/kelso/conformance/managed"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/jobs"
)

func (p *product) send(token, method, path, body string) answer {
	p.t.Helper()
	nonce, err := p.tokens.DPoPNonce(p.t.Context(), p.cfg.Workspace)
	if err != nil {
		p.t.Fatal(err)
	}
	r := httptest.NewRequest(method, gwOrigin+path, strings.NewReader(body))
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	r.Header.Set("Authorization", "DPoP "+token)
	r.Header.Set("DPoP", p.dpop.proof(p.t, method, gwOrigin+r.URL.EscapedPath(), nonce, token))
	return p.serve(r)
}

// An app makes a workspace through the API. It has its own keys, policy and app from the first moment, nobody owns it, and
// nothing in it can be used while it is being created.
func TestManagedWorkspaceIsMade(t *testing.T) {
	const path = "/v1/managed-workspaces"
	home, _, _ := newSides(t)
	p, foreign := newProduct(t, home), newProduct(t, home)
	doc, err := contract.LoadContract()
	if err != nil {
		t.Fatal(err)
	}
	tok := p.token("m1")
	type workspace struct {
		ID       string            `json:"id"`
		External string            `json:"external_id"`
		State    string            `json:"state"`
		Policy   map[string]string `json:"policy"`
		History  string            `json:"history"`
	}
	read := func(a answer, code int) (w workspace) {
		t.Helper()
		if err := json.Unmarshal(a.body, &w); err != nil || a.code != code || w.History == "" {
			t.Fatalf("%d %s", a.code, a.body)
		}
		return w
	}
	w := read(p.send(tok, http.MethodPost, path, `{"external_id":"c-1","policy":{"outward":"deny"}}`), http.StatusAccepted)
	if w.State != "creating" || w.External != "c-1" || w.Policy["outward"] != "deny" || w.Policy["write"] != "ask" {
		t.Fatalf("%+v", w)
	}
	if again := read(p.send(tok, http.MethodPost, path, `{"external_id":"c-1"}`), http.StatusOK); again.ID != w.ID || again.Policy["outward"] != "deny" {
		t.Errorf("a repeat: %+v", again)
	}
	wsp := core.WorkspaceID(w.ID)
	fix := team.New(t, home.db)
	if n := fix.Count(`SELECT count(*) FROM workspace_keys WHERE workspace_id = $1`, w.ID); n == 0 {
		t.Error("it has no keys")
	}
	if n := fix.Count(`SELECT count(*) FROM users WHERE workspace_id = $1`, w.ID); n != 0 {
		t.Errorf("%d people in it", n)
	}
	if may, err := home.live.MayUse(t.Context(), wsp); err != nil || may {
		t.Errorf("may be used while it is being created: %v %v", may, err)
	}
	inForce := func() string {
		t.Helper()
		v, _ := fix.Scalar(`SELECT v.document::text FROM policy_versions v JOIN policy_active a ON a.workspace_id = v.workspace_id AND a.version_id = v.id
			WHERE v.workspace_id = $1`, w.ID).(string)
		return strings.ReplaceAll(v, " ", "")
	}
	if s := inForce(); !strings.Contains(s, `"outward":"deny"`) || !strings.Contains(s, `"write":"ask"`) {
		t.Errorf("in force: %s", s)
	}
	if got := read(p.send(tok, http.MethodPatch, path+"/"+w.ID, `{"policy":{"write":"deny"}}`), http.StatusOK); got.Policy["write"] != "deny" || got.Policy["outward"] != "deny" {
		t.Errorf("changed: %+v", got)
	}
	if s := inForce(); !strings.Contains(s, `"write":"deny"`) {
		t.Errorf("in force after the change: %s", s)
	}
	if got := read(p.send(tok, http.MethodGet, path+"/"+w.ID, ""), http.StatusOK); got.Policy["write"] != "deny" {
		t.Errorf("read: %+v", got)
	}

	refused := func(a answer, code int, problem string) {
		t.Helper()
		a.is(t, problem, code, problem)
		if err := doc.Managed("refusal", a.body); err != nil {
			t.Errorf("%s: %v: %s", problem, err, a.body)
		}
	}
	refused(p.send(tok, http.MethodPatch, path+"/"+w.ID, `{"policy":{"write":"allow"}}`), http.StatusForbidden, "ceiling_denied")
	refused(foreign.send(foreign.token("m1"), http.MethodGet, path+"/"+w.ID, ""), http.StatusNotFound, "workspace_unknown")
	refused(p.send(tok, http.MethodGet, path+"/"+string(home.cfg.Workspace), ""), http.StatusNotFound, "workspace_unknown")
	for _, q := range []string{"?external_id=", "?state=gone", "?cursor=x"} {
		p.send(tok, http.MethodGet, path+q, "").is(t, q, http.StatusBadRequest, "invalid_input")
	}
	p.send(tok, http.MethodPost, path, `{"external_id":"a@example.com"}`).is(t, "an address", http.StatusBadRequest, "invalid_input")

	second := read(p.send(tok, http.MethodPost, path, `{"external_id":"c-2"}`), http.StatusAccepted)
	var page struct {
		Items    []workspace `json:"items"`
		Next     string      `json:"next"`
		Complete bool        `json:"complete"`
		History  string      `json:"history"`
	}
	var seen []string
	for next := ""; ; {
		a := p.send(tok, http.MethodGet, path+"?limit=1"+next, "")
		page.Next = ""
		if err := json.Unmarshal(a.body, &page); err != nil || a.code != http.StatusOK || len(page.Items) != 1 || page.Complete != (page.Next == "") || page.History == "" {
			t.Fatalf("list: %d %s", a.code, a.body)
		}
		seen = append(seen, page.Items[0].ID)
		if page.Complete || len(seen) > 2 {
			break
		}
		next = "&cursor=" + page.Next
	}
	if !slices.Equal(seen, []string{w.ID, second.ID}) {
		t.Errorf("listed %v", seen)
	}

	// The gateway's job finishes one that a request left behind.
	fix.Exec(`UPDATE `+fix.Ident("managed_workspaces")+` SET policy_read = 'ask', policy_seq = policy_seq + 1, unsettled_since = now() - interval '1 minute',
		next_settle = now() - interval '1 second'
		WHERE workspace_id = $1`, w.ID)
	all := home.backgroundJobs(home.audit)
	job := all[slices.IndexFunc(all, func(j jobs.Job) bool { return j.Name == managedJob })]
	found, err := job.Find(t.Context(), nil)
	if err != nil || !slices.Equal(found, []core.WorkspaceID{home.cfg.Workspace}) {
		t.Fatalf("found %v %v", found, err)
	}
	if _, err := job.Run(t.Context(), home.cfg.Workspace); err != nil {
		t.Fatal(err)
	}
	if s := inForce(); !strings.Contains(s, `"read":"ask"`) {
		t.Errorf("in force after the round: %s", s)
	}
	if found, err := job.Find(t.Context(), nil); err != nil || len(found) != 0 {
		t.Errorf("still found: %v %v", found, err)
	}
}
