package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/policy"
)

// Somebody keeps the policy as a file with names: it is stored with ids, comes back with names on request, as written, and
// saving the same file again makes no new version. After a rename the file with the new name is the same policy.
func TestPolicyFileWithNames(t *testing.T) {
	c := newCSWorld(t, func(c *csWorld, cfg *httpapi.Config) {
		ps := policy.NewStore(policy.StoreConfig{WithWorkspace: c.st.WithWorkspace, Clock: c.clock, Log: slog.New(slog.DiscardHandler)})
		cfg.PolicyStore, cfg.Names = ps, ps
	})
	fx, group, con := team.New(t, c.db), ids.New(ids.PrefixBrokerGroup), ids.New(ids.PrefixConnection)
	fx.Exec(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, $2, $2)`, string(c.wsp), group)
	fx.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin)
		VALUES ($1, $2, 'work', 'github', 1, $3, 'active', 'local')`, string(c.wsp), con, group)

	const file = "# mine\nversion: 1\nconnections:\n  work: { shortcut: read-only }  # reads\nrules:\n" +
		"  - { id: reads, match: { connection: [work], op: { kind: read } }, outcome: allow }\n"
	save := func(source string) gen.PolicyVersion {
		t.Helper()
		r := c.send(c.web(), http.MethodPost, "/v1/admin/policies", map[string]any{"source": source})
		if r.code >= 300 {
			t.Fatalf("save: %d %s", r.code, r.body)
		}
		var v gen.PolicyVersion
		r.json(&v)
		return v
	}
	show := func(version int, query string) string {
		t.Helper()
		var v gen.PolicyVersion
		r := c.send(c.web(), http.MethodGet, fmt.Sprintf("/v1/admin/policies/%d%s", version, query), nil)
		if r.code != http.StatusOK {
			t.Fatalf("show: %d %s", r.code, r.body)
		}
		r.json(&v)
		return *v.Source
	}

	first := save(file)
	if got, want := show(first.Version, ""), strings.ReplaceAll(strings.Replace(file, "  work:", "  "+con+":", 1), "[work]", "["+con+"]"); got != want {
		t.Fatalf("stored:\n%s\nwant:\n%s", got, want)
	}
	if got := show(first.Version, "?names=true"); got != file {
		t.Fatalf("with names:\n%s\nwant:\n%s", got, file)
	}
	if again := save(file); again.Version != first.Version {
		t.Fatalf("the same file made version %d after %d", again.Version, first.Version)
	}
	fx.Exec(`UPDATE connections SET label = 'home' WHERE id = $1`, con)
	renamed := show(first.Version, "?names=true")
	if want := strings.ReplaceAll(strings.Replace(file, "  work:", "  home:", 1), "[work]", "[home]"); renamed != want {
		t.Fatalf("after the rename:\n%s\nwant:\n%s", renamed, want)
	}
	if again := save(renamed); again.Version != first.Version {
		t.Fatalf("the renamed file made version %d after %d", again.Version, first.Version)
	}
	// The old name leads nowhere now, so the old file is refused, and the error says what to do.
	r := c.send(c.web(), http.MethodPost, "/v1/admin/policies", map[string]any{"source": file})
	if r.code != http.StatusBadRequest || !strings.Contains(string(r.body), "Connections come first") {
		t.Fatalf("a name that leads nowhere: %d %s", r.code, r.body)
	}
}

type upperNames struct{ httpapi.ConnectionNames }

func (upperNames) SourceWithIDs(_ context.Context, _ core.WorkspaceID, source string) (string, error) {
	return strings.ToUpper(source), nil
}

func (upperNames) ShowNames(_ context.Context, _ core.WorkspaceID, lines []string) []string {
	return lines
}

// A draft is explained with names as it would be saved. Without the right to read the policy it is taken as it is: which
// names lead to a connection would otherwise be told to anybody.
func TestExplainADraftWithNames(t *testing.T) {
	w := newWorld(t, func(cfg *httpapi.Config) { cfg.Names = upperNames{} })
	var draft string
	w.policy.Func = func(_ core.Descriptor, dc core.DecisionContext) core.Decision {
		if err := json.Unmarshal(dc.Draft, &draft); err != nil {
			t.Error(err)
		}
		return core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"r"}}
	}
	body := map[string]any{"connection": "work-github", "op": "github.user.get", "source": "work"}
	if r := w.send(w.principal(), http.MethodPost, "/v1/policy/explain", body); r.code != http.StatusOK || draft != "WORK" {
		t.Errorf("with admin:policy: %d, draft %q", r.code, draft)
	}
	if r := w.send(w.principal(core.ScopeOpsRead), http.MethodPost, "/v1/policy/explain", body); r.code != http.StatusOK || draft != "work" {
		t.Errorf("without admin:policy: %d, draft %q", r.code, draft)
	}
}

// Which connections there are is for those who may see them or read the policy. Anybody else gets back the ids that they
// wrote into a draft's reason.
func TestNamesOfHiddenConnectionsStayHidden(t *testing.T) {
	c := newCSWorld(t, func(c *csWorld, cfg *httpapi.Config) {
		ps := policy.NewStore(policy.StoreConfig{WithWorkspace: c.st.WithWorkspace, Clock: c.clock, Log: slog.New(slog.DiscardHandler)})
		cfg.PolicyStore, cfg.Names, cfg.Policy = ps, ps, policy.NewEngine(ps)
	})
	fx, group := team.New(t, c.db), ids.New(ids.PrefixBrokerGroup)
	bob := fx.ManagedUser(string(c.wsp), "bob")
	seen, hidden := string(c.conns.list[0].Ref.ID), ids.New(ids.PrefixConnection)
	fx.Exec(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, $2, $2)`, string(c.wsp), group)
	fx.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin)
		VALUES ($1, $2, 'work-github', 'github', 1, $3, 'active', 'local')`, string(c.wsp), seen, group)
	fx.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin, scope, owner_user_id)
		VALUES ($1, $2, 'bobs-own', 'github', 1, $3, 'active', 'local', 'personal', $4)`, string(c.wsp), hidden, group, bob)
	own := c.conns.list[0]
	own.Ref.ID, own.Ref.Label, own.Ref.Scope, own.Ref.Owner = core.ConnectionID(hidden), "bobs-own", "personal", core.UserID(bob)
	c.conns.list = append(c.conns.list, own)

	explain := func(p core.Principal) string {
		t.Helper()
		r := c.send(p, http.MethodPost, "/v1/policy/explain", map[string]any{"connection": seen, "op": "github.user.get",
			"source": "version: 1\nrules:\n  - { id: no, match: { op: { kind: read } }, outcome: deny, reason: 'use " + seen + ", not " + hidden + "' }\n"})
		if r.code != http.StatusOK {
			t.Fatalf("explain: %d %s", r.code, r.body)
		}
		return string(r.body)
	}
	if got, want := explain(c.agentP(c.agent, core.ScopeOpsRead)), "use github@work-github, not "+hidden; !strings.Contains(got, want) || strings.Contains(got, "bobs-own") {
		t.Errorf("without the right to read the policy: %s\nwant: %s", got, want)
	}
	if got, want := explain(c.web()), "use github@work-github, not github@bobs-own"; !strings.Contains(got, want) {
		t.Errorf("a reader of the policy: %s\nwant: %s", got, want)
	}
}
