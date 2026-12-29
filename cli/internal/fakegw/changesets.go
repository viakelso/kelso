package fakegw

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
	kelso "viakelso.com/kelso/sdk/go"
)

// ChangeSets is the fake's change sets and setup mode (30 Agent-driven setup). A proposal is stored as sent, each
// item's diff the request it makes; confirming and undoing need a step-up bound to the request, as the gateway's.
type ChangeSets struct {
	Proposals []gen.ChangeSetProposal // proposals received, in order
	Sets      map[string]*gen.ChangeSet
	Mode      *gen.SetupMode // the open setup mode
	// CoversYou is GET /v1/admin/setup-mode's covers_you while Mode is open. With it true, a request of a caller
	// without the top level that Elevate takes (method, concrete path) runs as the opener: its step-up is covered,
	// as the gateway's setup mode elevates an allowlisted route. Elevated lists those requests.
	CoversYou *bool
	Elevate   func(method, path string) bool
	Elevated  []string
	Undos     []gen.ChangeSetUndo
	// Failure, when set, fails a confirm at its item, as the gateway stops at the first item that fails: that item
	// failed with its problem, the ones before it applied, the ones after it skipped, the set failed.
	Failure  *ItemFailure
	PageSize int // the sets one list page holds when the request sends no limit (50 when 0)
}

// ItemFailure is the item a confirm fails at and why.
type ItemFailure struct {
	Index           int
	Problem, Detail string
}

func (g *Gateway) changeSetsLocked() *ChangeSets {
	if g.Sets.Sets == nil {
		g.Sets.Sets = map[string]*gen.ChangeSet{}
	}
	return &g.Sets
}

func probResp(code string, status int) (gen.Problem, int) { return Prob(code, status, ""), status }

func (g *Gateway) ProposeChangeSet(_ context.Context, req gen.ProposeChangeSetRequestObject) (gen.ProposeChangeSetResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	cs := g.changeSetsLocked()
	p := *req.Body
	cs.Proposals = append(cs.Proposals, p)
	for _, it := range p.Items {
		if strings.HasPrefix(it.Path, "/v1/tokens") || strings.HasPrefix(it.Path, "/v1/agents") {
			b, st := probResp("change_set_not_allowed", http.StatusForbidden)
			return gen.ProposeChangeSetdefaultApplicationProblemPlusJSONResponse{Body: b, StatusCode: st}, nil
		}
	}
	g.n++
	id := "chs_" + base32ID(g.n)
	v := gen.ChangeSet{Id: id, Kind: "proposal", Status: "proposed", Title: p.Title, Notes: p.Notes, Digest: "d" + id,
		Summary: fmt.Sprintf("%d change(s)", len(p.Items)), ProposedBy: gen.ChangeSetActor{Principal: "agt_fake"},
		CreatedAt: g.now(), FollowUps: []gen.ChangeSetFollowUp{}, Items: []gen.ChangeSetItem{}}
	for i, it := range p.Items {
		v.Items = append(v.Items, gen.ChangeSetItem{Index: i, Method: string(it.Method), Path: it.Path, Route: it.Path,
			Body: it.Body, Kind: "other", Status: "pending", Undo: "manual",
			Diff: gen.ChangeSetDiff{Summary: string(it.Method) + " " + it.Path}})
	}
	cs.Sets[id] = &v
	return gen.ProposeChangeSet201JSONResponse(v), nil
}

func (g *Gateway) ListChangeSets(_ context.Context, req gen.ListChangeSetsRequestObject) (gen.ListChangeSetsResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	var all []gen.ChangeSet
	for _, v := range g.changeSetsLocked().Sets {
		if req.Params.Status == nil || *req.Params.Status == v.Status {
			all = append(all, *v)
		}
	}
	slices.SortFunc(all, func(a, b gen.ChangeSet) int { return strings.Compare(b.Id, a.Id) })
	// Paged as the gateway pages it: the cursor is the index of the page's first set here.
	from, limit := 0, 50
	if g.Sets.PageSize > 0 {
		limit = g.Sets.PageSize
	}
	if req.Params.Cursor != nil {
		n, err := strconv.Atoi(*req.Params.Cursor)
		if err != nil || n < 0 || n > len(all) {
			b, st := probResp("cursor_invalid", http.StatusGone)
			return gen.ListChangeSetsdefaultApplicationProblemPlusJSONResponse{Body: b, StatusCode: st}, nil
		}
		from = n
	}
	if req.Params.Limit != nil && *req.Params.Limit > 0 {
		limit = *req.Params.Limit
	}
	to := min(from+limit, len(all))
	out := gen.ChangeSetList{ChangeSets: append([]gen.ChangeSet{}, all[from:to]...), Complete: to == len(all)}
	if !out.Complete {
		next := strconv.Itoa(to)
		out.Next = &next
	}
	return gen.ListChangeSets200JSONResponse(out), nil
}

func (g *Gateway) GetChangeSet(_ context.Context, req gen.GetChangeSetRequestObject) (gen.GetChangeSetResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	v := g.changeSetsLocked().Sets[req.Id]
	if v == nil {
		b, st := probResp("not_found", http.StatusNotFound)
		return gen.GetChangeSetdefaultApplicationProblemPlusJSONResponse{Body: b, StatusCode: st}, nil
	}
	return gen.GetChangeSet200JSONResponse(*v), nil
}

func (g *Gateway) ConfirmChangeSet(_ context.Context, req gen.ConfirmChangeSetRequestObject) (gen.ConfirmChangeSetResponseObject, error) {
	fail := func(code string, status int) (gen.ConfirmChangeSetResponseObject, error) {
		b, st := probResp(code, status)
		return gen.ConfirmChangeSetdefaultApplicationProblemPlusJSONResponse{Body: b, StatusCode: st}, nil
	}
	g.mu.Lock()
	v := g.changeSetsLocked().Sets[req.Id]
	g.mu.Unlock()
	switch {
	case v == nil:
		return fail("not_found", http.StatusNotFound)
	case v.Status != "proposed" || req.Body.Digest != v.Digest:
		return fail("conflict", http.StatusConflict)
	}
	if !g.checkStepUp(req.Params.KelsoStepUp, kelso.StepUpRequest{Method: "POST", Route: "/v1/admin/change-sets/{id}/confirm",
		Params: map[string]string{"id": req.Id}, Body: map[string]any{"digest": req.Body.Digest}}) {
		return fail("step_up_required", http.StatusUnauthorized)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	v.Status = "applied"
	out := gen.ChangeSetApplied{}
	var joins []struct {
		Group *string `json:"group,omitempty"`
		Index int     `json:"index"`
		Token string  `json:"token"`
	}
	for i := range v.Items {
		if f := g.Sets.Failure; f != nil && i >= f.Index {
			v.Status, v.Items[i].Status = "failed", "skipped"
			if i == f.Index {
				code, d := gen.ErrorCode(f.Problem), f.Detail
				v.Items[i].Status, v.Items[i].Problem, v.Items[i].ProblemDetail = "failed", &code, &d
			}
			continue
		}
		v.Items[i].Status = "applied"
		if strings.HasSuffix(v.Items[i].Path, "/join-tokens") {
			joins = append(joins, struct {
				Group *string `json:"group,omitempty"`
				Index int     `json:"index"`
				Token string  `json:"token"`
			}{Index: i, Token: "kj_join-token-shown-once"}) // #nosec G101 -- a test fixture, not a credential
		}
	}
	if joins != nil {
		out.JoinTokens = &joins
	}
	out.ChangeSet = *v
	return gen.ConfirmChangeSet200JSONResponse(out), nil
}

func (g *Gateway) DenyChangeSet(_ context.Context, req gen.DenyChangeSetRequestObject) (gen.DenyChangeSetResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	v := g.changeSetsLocked().Sets[req.Id]
	if v == nil || v.Status != "proposed" {
		b, st := probResp("conflict", http.StatusConflict)
		return gen.DenyChangeSetdefaultApplicationProblemPlusJSONResponse{Body: b, StatusCode: st}, nil
	}
	v.Status = "denied"
	return gen.DenyChangeSet200JSONResponse(*v), nil
}

func (g *Gateway) UndoChangeSet(_ context.Context, req gen.UndoChangeSetRequestObject) (gen.UndoChangeSetResponseObject, error) {
	fail := func(code string, status int) (gen.UndoChangeSetResponseObject, error) {
		b, st := probResp(code, status)
		return gen.UndoChangeSetdefaultApplicationProblemPlusJSONResponse{Body: b, StatusCode: st}, nil
	}
	g.mu.Lock()
	v := g.changeSetsLocked().Sets[req.Id]
	g.mu.Unlock()
	if v == nil || (v.Status != "applied" && v.Status != "ended") {
		return fail("conflict", http.StatusConflict)
	}
	raw, _ := json.Marshal(req.Body)
	var body any
	_ = json.Unmarshal(raw, &body)
	if !g.checkStepUp(req.Params.KelsoStepUp, kelso.StepUpRequest{Method: "POST", Route: "/v1/admin/change-sets/{id}/undo",
		Params: map[string]string{"id": req.Id}, Body: body}) {
		return fail("step_up_required", http.StatusUnauthorized)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.Sets.Undos = append(g.Sets.Undos, *req.Body)
	for i := range v.Items {
		if req.Body.Items == nil || containsInt(*req.Body.Items, i) {
			v.Items[i].Status = "undone"
		}
	}
	v.Status = "undone"
	return gen.UndoChangeSet200JSONResponse(*v), nil
}

// base32ID is n as an id's 26 base32 characters.
func base32ID(n int) string {
	const abc = "abcdefghijklmnopqrstuvwxyz234567"
	b := []byte(strings.Repeat("a", 26))
	for i := 25; i >= 0 && n > 0; i-- {
		b[i] = abc[n%32]
		n /= 32
	}
	return string(b)
}

func containsInt(s []int, n int) bool {
	for _, v := range s {
		if v == n {
			return true
		}
	}
	return false
}

func (g *Gateway) GetSetupMode(context.Context, gen.GetSetupModeRequestObject) (gen.GetSetupModeResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	st := gen.SetupModeState{Mode: g.Sets.Mode}
	if st.Mode != nil {
		covers := g.Sets.CoversYou != nil && *g.Sets.CoversYou
		st.CoversYou = &covers
	}
	return gen.GetSetupMode200JSONResponse(st), nil
}

func (g *Gateway) EndSetupMode(context.Context, gen.EndSetupModeRequestObject) (gen.EndSetupModeResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	m := g.Sets.Mode
	if m == nil {
		b, st := probResp("not_found", http.StatusNotFound)
		return gen.EndSetupModedefaultApplicationProblemPlusJSONResponse{Body: b, StatusCode: st}, nil
	}
	now := g.now()
	reason := gen.SetupModeEndReason("ended")
	m.EndedAt, m.EndReason = &now, &reason
	g.Sets.Mode = nil
	return gen.EndSetupMode200JSONResponse(*m), nil
}

// elevated reports whether the open setup mode runs r as its opener (ChangeSets.CoversYou and Elevate), and records
// it. g.mu is not held.
func (g *Gateway) elevated(r *http.Request) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	m := &g.Sets
	if m.Mode == nil || m.CoversYou == nil || !*m.CoversYou || m.Elevate == nil || !m.Elevate(r.Method, r.URL.Path) {
		return false
	}
	m.Elevated = append(m.Elevated, r.Method+" "+r.URL.Path)
	return true
}
