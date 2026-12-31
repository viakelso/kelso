package admin_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
)

// hostRecords stands in for the hub: it changes the records with the hub's queries and remembers the tokens asked for.
type hostRecords struct {
	w      *world
	tokens []tunnelhub.HostToken
}

func (h *hostRecords) NewHostToken(_ context.Context, _ core.WorkspaceID, _ core.PrincipalID, t tunnelhub.HostToken, _ time.Duration) (tunnelhub.IssuedJoinToken, error) {
	h.tokens = append(h.tokens, t)
	return tunnelhub.IssuedJoinToken{ID: "join_x", Token: "kelso_join_x_test", ExpiresAt: time.Now().Add(time.Minute)}, nil
}

func (h *hostRecords) ApproveHost(context.Context, core.WorkspaceID, string, string, core.PrincipalID) (store.BrowserHost, error) {
	return store.BrowserHost{}, kelso.New(problem.Conflict, "not here")
}

func (h *hostRecords) PauseHost(ctx context.Context, wsp core.WorkspaceID, id string, pause bool, _ core.PrincipalID) (row store.BrowserHost, err error) {
	h.w.q(func(q *store.Queries) error {
		rows, e := q.BrowserHostPause(ctx, pause, string(wsp), id)
		if err = e; len(rows) == 1 {
			row = rows[0]
		}
		return nil
	})
	return row, err
}

func (h *hostRecords) WithdrawHost(ctx context.Context, wsp core.WorkspaceID, id string, by core.PrincipalID) (row store.BrowserHost, err error) {
	h.w.q(func(q *store.Queries) error {
		rows, e := q.BrowserHostWithdraw(ctx, string(by), time.Now(), string(wsp), id)
		if err = e; len(rows) == 1 {
			row = rows[0]
		}
		return nil
	})
	return row, err
}

// hostsWorld is a world whose admin manages browser hosts. cut is what the cut saw of the host's record, below the
// number below which it ended connections.
type hostsWorld struct {
	*world
	hosts *hostRecords
	cut   []store.BrowserHost
	below []int64
}

func newHostsWorld(t *testing.T) *hostsWorld {
	hw := &hostsWorld{}
	hw.world = newWorldWith(t, func(c *admin.Config) {
		c.Hosts = &hostRecords{}
		c.Cut = func(ctx context.Context, host string, below int64) []string {
			hw.below = append(hw.below, below)
			hw.q(func(q *store.Queries) error {
				rows, err := q.BrowserHostGet(ctx, string(hw.wsp), host)
				hw.cut = append(hw.cut, rows...)
				return err
			})
			return []string{"two"}
		}
	})
	hw.hosts = hw.cfg.Hosts.(*hostRecords)
	hw.hosts.w = hw.world
	return hw
}

// addHost records an active host; owner "" makes it shared.
func (w *hostsWorld) addHost(name string, owner core.PrincipalID) string {
	w.t.Helper()
	id, scope, by := ids.New(ids.PrefixBrowserHost), "shared", (*string)(nil)
	if owner != "" {
		scope, by = "personal", ptr(string(owner))
	}
	w.q(func(q *store.Queries) error {
		_, err := q.BrowserHostInsert(w.ctx, store.BrowserHostInsertParams{WorkspaceID: string(w.wsp), ID: id, Name: name, Status: "active",
			Scope: scope, OwnerUserID: by, Sas: "the-code-of-" + name, Now: time.Now()})
		return err
	})
	return id
}

func (w *world) asMember(id core.PrincipalID) context.Context {
	return core.WithPrincipal(w.ctx, core.Principal{Workspace: w.wsp, ID: id, Kind: ids.KindUser, Roles: []string{"member"},
		Scopes: roleScopes("member"), Chain: core.Chain{IDs: []core.PrincipalID{id}}})
}

// An owner or admin manages every browser host; a member enrols and manages only their own personal ones, and learns
// nothing of the others. The code that a waiting host shows is in no answer.
func TestWhoManagesABrowserHost(t *testing.T) {
	w := newHostsWorld(t)
	ann, bob := w.join("ann"), w.join("bob")
	office, den, attic := w.addHost("office", ""), w.addHost("den", ann), w.addHost("attic", bob)
	token := func(ctx context.Context, name string, scope gen.BrowserHostTokenRequestScope) error {
		_, err := w.admin.CreateBrowserHostToken(ctx, gen.CreateBrowserHostTokenRequestObject{Body: &gen.BrowserHostTokenRequest{Name: name, Scope: scope}})
		return err
	}
	if err := token(w.asMember(ann), "lab", gen.BrowserHostTokenRequestScopeShared); kelso.CodeOf(err) != problem.LevelRequired {
		t.Errorf("a member's shared host: %v", err)
	}
	if err := token(w.asMember(ann), "office", gen.BrowserHostTokenRequestScopePersonal); kelso.CodeOf(err) != problem.Conflict {
		t.Errorf("a member's token for the shared host: %v", err)
	}
	if err := token(w.asMember(ann), "den", gen.BrowserHostTokenRequestScopePersonal); err != nil {
		t.Errorf("a member's token for her own host: %v", err)
	}
	if err := token(w.as(), "office", gen.BrowserHostTokenRequestScopeShared); err != nil {
		t.Errorf("the owner's token for the shared host: %v", err)
	}
	machine, key := "laptop", "brk_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	res, err := w.admin.CreateBrowserHostToken(w.asMember(ann), gen.CreateBrowserHostTokenRequestObject{Body: &gen.BrowserHostTokenRequest{
		Name: "study", Scope: gen.BrowserHostTokenRequestScopePersonal, Machine: &machine, Key: &key}})
	if err != nil || !res.(gen.CreateBrowserHostToken201JSONResponse).Local {
		t.Errorf("a member's local token: %v, %v", res, err)
	}
	if got := w.hosts.tokens; len(got) != 3 || got[0].Owner != core.UserID(ann) || got[1].Owner != "" ||
		got[2].Local != machine || got[2].Key != core.BrokerID(key) {
		t.Errorf("tokens %+v", got)
	}

	list := func(ctx context.Context) (names []string) {
		res, err := w.admin.ListBrowserHosts(ctx, gen.ListBrowserHostsRequestObject{})
		if err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(res)
		if strings.Contains(string(body), "the-code-of-") {
			t.Errorf("a code in %s", body)
		}
		for _, h := range res.(gen.ListBrowserHosts200JSONResponse).Items {
			names = append(names, h.Name)
		}
		return names
	}
	if got := list(w.asMember(ann)); !slices.Equal(got, []string{"den"}) {
		t.Errorf("ann sees %v", got)
	}
	if got := list(w.as()); !slices.Equal(got, []string{"attic", "den", "office"}) {
		t.Errorf("the owner sees %v", got)
	}
	for _, id := range []string{office, attic} {
		if _, err := w.admin.WithdrawBrowserHost(w.asMember(ann), gen.WithdrawBrowserHostRequestObject{Host: id}); kelso.CodeOf(err) != problem.NotFound {
			t.Errorf("ann withdraws another's host: %v", err)
		}
		if _, err := w.admin.GetBrowserHost(w.asMember(ann), gen.GetBrowserHostRequestObject{Host: id}); kelso.CodeOf(err) != problem.NotFound {
			t.Errorf("ann looks at another's host: %v", err)
		}
		approve := gen.ApproveBrowserHostRequestObject{Host: id, Body: &gen.ApproveBrowserHostJSONRequestBody{Code: "the-code-of-attic"}}
		if _, err := w.admin.ApproveBrowserHost(w.asMember(ann), approve); kelso.CodeOf(err) != problem.NotFound {
			t.Errorf("ann approves another's host: %v", err)
		}
	}
	if len(w.cut) != 0 {
		t.Errorf("cut after a refusal: %v", w.cut)
	}
	if _, err := w.admin.PauseBrowserHost(w.asMember(ann), gen.PauseBrowserHostRequestObject{Host: den}); err != nil {
		t.Errorf("ann pauses her host: %v", err)
	}
	if _, err := w.admin.WithdrawBrowserHost(w.as(), gen.WithdrawBrowserHostRequestObject{Host: attic}); err != nil {
		t.Errorf("the owner withdraws bob's host: %v", err)
	}
}

// A pause and a withdrawal change the record first, raising the number of the host's connection, and then cut it on every
// gateway process; the answer names those that didn't confirm. Resuming cuts nothing.
func TestAWithdrawalChangesTheRecordFirst(t *testing.T) {
	w := newHostsWorld(t)
	id := w.addHost("office", "")
	res, err := w.admin.PauseBrowserHost(w.as(), gen.PauseBrowserHostRequestObject{Host: id})
	if err != nil {
		t.Fatal(err)
	}
	if c := res.(gen.PauseBrowserHost200JSONResponse); c.Host.Status != gen.BrowserHostStatusPaused || !slices.Equal(c.Unreached, []string{"two"}) {
		t.Errorf("paused: %+v", c)
	}
	if _, err := w.admin.ResumeBrowserHost(w.as(), gen.ResumeBrowserHostRequestObject{Host: id}); err != nil {
		t.Fatal(err)
	}
	wr, err := w.admin.WithdrawBrowserHost(w.as(), gen.WithdrawBrowserHostRequestObject{Host: id})
	if err != nil {
		t.Fatal(err)
	}
	if c := wr.(gen.WithdrawBrowserHost200JSONResponse); c.Host.Status != gen.BrowserHostStatusRemoved || !slices.Equal(c.Unreached, []string{"two"}) {
		t.Errorf("withdrawn: %+v", c)
	}
	if len(w.cut) != 2 || w.cut[0].Status != "paused" || w.cut[0].Connection != 1 || w.cut[1].Status != "removed" || w.cut[1].Connection != 2 {
		t.Errorf("the cuts saw %+v", w.cut)
	}
	if !slices.Equal(w.below, []int64{1, 2}) {
		t.Errorf("the cuts end connections below %v", w.below)
	}
}

// The list leaves out the hosts the caller may not manage before it is cut at 1,000, and says when it was cut. Withdrawn
// hosts are in it only when asked for.
func TestTheListOfBrowserHosts(t *testing.T) {
	w := newHostsWorld(t)
	ann, bob := w.join("ann"), w.join("bob")
	w.q(func(q *store.Queries) error {
		for i := range 1001 {
			if _, err := q.BrowserHostInsert(w.ctx, store.BrowserHostInsertParams{WorkspaceID: string(w.wsp), ID: ids.New(ids.PrefixBrowserHost),
				Name: fmt.Sprintf("a%04d", i), Status: "active", Scope: "personal", OwnerUserID: ptr(string(bob)), Now: time.Now()}); err != nil {
				return err
			}
		}
		return nil
	})
	den, study := w.addHost("den", ann), w.addHost("study", ann)
	if _, err := w.admin.WithdrawBrowserHost(w.asMember(ann), gen.WithdrawBrowserHostRequestObject{Host: study}); err != nil {
		t.Fatal(err)
	}
	list := func(ctx context.Context, removed bool) gen.ListBrowserHosts200JSONResponse {
		t.Helper()
		res, err := w.admin.ListBrowserHosts(ctx, gen.ListBrowserHostsRequestObject{Params: gen.ListBrowserHostsParams{IncludeRemoved: &removed}})
		if err != nil {
			t.Fatal(err)
		}
		return res.(gen.ListBrowserHosts200JSONResponse)
	}
	if got := list(w.asMember(ann), false); len(got.Items) != 1 || got.Items[0].Id != den || !got.Complete {
		t.Errorf("ann sees %+v", got)
	}
	if got := list(w.asMember(ann), true); len(got.Items) != 2 || got.Items[1].Id != study || !got.Complete {
		t.Errorf("ann sees, with the withdrawn ones, %+v", got)
	}
	if got := list(w.as(), false); len(got.Items) != 1000 || got.Complete {
		t.Errorf("the owner sees %d hosts, complete %v", len(got.Items), got.Complete)
	}
	if _, err := w.admin.GetBrowserHost(w.asMember(ann), gen.GetBrowserHostRequestObject{Host: study}); err != nil {
		t.Errorf("ann looks at her withdrawn host: %v", err)
	}
}
