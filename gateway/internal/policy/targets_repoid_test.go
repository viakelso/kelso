package policy

import (
	"encoding/json"
	"slices"
	"testing"

	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
)

// repoLookupCtx answers the declared read of github.repo.get that a GitHub write's repo_id canonicaliser sends: the
// repository under the asked owner/name, with the id ids names for it (1296269 by default), as GitHub would answer for
// a repository under its current name.
type repoLookupCtx struct {
	offlineCtx
	ids map[string]int
}

var _ kit.Reader = repoLookupCtx{}

func (c repoLookupCtx) Read(readOp string, req *kit.Request) (*kit.Response, error) {
	if readOp != github.RepoGet.ID || req.Method != "GET" || req.PathTemplate != "/repos/{owner}/{name}" {
		return nil, errOffline
	}
	full := req.PathParams["owner"] + "/" + req.PathParams["name"]
	id, ok := c.ids[full]
	if !ok {
		id = 1296269
	}
	b, _ := json.Marshal(map[string]any{"id": id, "full_name": full})
	return &kit.Response{Status: 200, Header: map[string][]string{"Content-Type": {"application/json"}}, Body: b}, nil
}

// repo_id is a target next to repo, owner and name, not in place of them: a rule naming the repository by owner/name
// matches, and a rule on repo_id matches the repository under its old and its new name.
func TestRepoIDRulesHoldAcrossARename(t *testing.T) {
	ids := map[string]int{"acme/api": 42, "acme/platform": 42, "acme/web": 7}
	call := func(name string) core.Descriptor {
		in := `{"owner":"acme","name":"` + name + `","number":7,"body":"hi"}`
		d, err := github.IssueCommentCreate.Describe(repoLookupCtx{ids: ids}, json.RawMessage(in))
		if err != nil {
			t.Fatalf("describe %s: %v", name, err)
		}
		return desc(op(github.IssueCommentCreate.ID, "write", 2), func(x *core.Descriptor) { x.Targets, x.Args = d.Targets, d.Args })
	}
	api, renamed, web := call("api"), call("platform"), call("web")
	if !slices.Equal(api.Targets["repo"], []string{"acme/api"}) || !slices.Equal(api.Targets["repo_id"], []string{"42"}) {
		t.Fatalf("targets: %v", api.Targets)
	}
	base := "version: 1\nrules:\n  - {id: base, match: {op: {kind: write}}, outcome: allow}\n"
	byName := canonPolicy(t, base+`  - {id: r, match: {targets: {repo: ["Acme/API"]}}, outcome: deny}`+"\n")
	byID := canonPolicy(t, base+`  - {id: r, match: {op: {kind: write}, targets: {repo_id: ["42"]}}, outcome: deny}`+"\n")
	for _, c := range []struct {
		name string
		p    *Policy
		d    core.Descriptor
		want core.Outcome
	}{
		{"name rule, same name", byName, api, core.OutcomeDeny},
		{"name rule, new name", byName, renamed, core.OutcomeAllow},
		{"name rule, other repository", byName, web, core.OutcomeAllow},
		{"id rule, old name", byID, api, core.OutcomeDeny},
		{"id rule, new name", byID, renamed, core.OutcomeDeny},
		{"id rule, other repository", byID, web, core.OutcomeAllow},
	} {
		if got := decide(c.p, c.d); got.Outcome != c.want {
			t.Errorf("%s: %s %v, want %s", c.name, got.Outcome, got.Rules, c.want)
		}
	}
	// A repo_id rule value must be an id: a name has no offline form.
	if _, _, err := parseNamed([]byte(base+`  - {id: r, match: {targets: {repo_id: ["acme/api"]}}, outcome: deny}`+"\n"), WithTargetCanon(connectorTargets)); err == nil {
		t.Fatal("a repo_id rule naming a repository by name compiled")
	}
}

// Pinned on purpose: GitHub reads carry no repo_id (a read op can't declare the lookup), and a missing target counts as
// every value, so a repo_id deny without an op scope denies every GitHub read, the writes' own repo_id lookup
// (github.repo.get) included, and so every GitHub write of the scope. Scoped to writes (op.kind: write) it denies only
// the writes to that repository. docs/design/07 Matchers says to scope it.
func TestUnscopedRepoIDDenyBlocksReads(t *testing.T) {
	base := "version: 1\nrules:\n  - {id: base, match: {connection: {connector: [github]}}, outcome: allow}\n"
	unscoped := canonPolicy(t, base+`  - {id: r, match: {targets: {repo_id: ["42"]}}, outcome: deny}`+"\n")
	scoped := canonPolicy(t, base+`  - {id: r, match: {op: {kind: write}, targets: {repo_id: ["42"]}}, outcome: deny}`+"\n")
	read := desc(op(github.RepoGet.ID, "read", 0), func(x *core.Descriptor) {
		x.Targets = map[string][]string{"repo": {"acme/web"}, "owner": {"acme"}}
	})
	if got := decide(unscoped, read); got.Outcome != core.OutcomeDeny {
		t.Fatalf("unscoped repo_id deny on a read of another repository: %s, want deny (missing target = all values)", got.Outcome)
	}
	if got := decide(scoped, read); got.Outcome != core.OutcomeAllow {
		t.Fatalf("write-scoped repo_id deny on a read: %s, want allow", got.Outcome)
	}
}
