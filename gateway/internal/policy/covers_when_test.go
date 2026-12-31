package policy

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/atlassian"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/gitlab"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/linear"
	"viakelso.com/kelso/connectors/slack"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
)

// describing is the op code's view of a call that is only described; its one declared read finds a repository's id.
type describing struct{ kit.Ctx }

func (describing) Connection() kit.Connection                                { return kit.Connection{Label: "svc"} }
func (describing) Request(string, string, ...kit.RequestOption) *kit.Request { return &kit.Request{} }
func (describing) Read(string, *kit.Request) (*kit.Response, error) {
	return &kit.Response{Status: 200, Body: []byte(`{"id": 1296269, "full_name": "acme/widgets"}`)}, nil
}

// whenCases gives, for every op that covers others for some calls, the start of a valid input and, for each part, the
// covered ops with values that reach them and values that don't.
var whenCases = []struct {
	op, input string // input: %s is the part
	parts     []whenPart
}{
	{"github.issue.update", `{"owner":"acme","name":"widgets","number":7,"if_updated_at":"2026-01-02T03:04:05Z","fields":{"title":"t"%s}}`, []whenPart{
		{"github.issue.close", []string{`,"state":"closed"`, `,"state":"Open"`, `,"state":null`, `,"state":["open"]`}, []string{``, `,"state":"open"`, `,"labels":["a"]`}},
		{"github.issue.reopen", []string{`,"state":"open"`, `,"state":7`}, []string{``, `,"state":"closed"`}},
		{"github.issue.label.add", []string{`,"labels":["a"]`, `,"labels":[]`, `,"labels":null`}, []string{``, `,"assignees":["a"]`}},
		{"github.issue.label.remove", []string{`,"labels":["a"]`, `,"labels":[]`, `,"labels":null`}, []string{``, `,"assignees":["a"]`}},
		{"github.issue.assignee.add", []string{`,"assignees":["a"]`, `,"assignees":null`}, []string{``, `,"labels":["a"]`}},
		{"github.issue.assignee.remove", []string{`,"assignees":["a"]`, `,"assignees":[]`}, []string{``, `,"labels":["a"]`}},
	}},
	{"gitlab.issue.update", `{"project":42,"iid":7,"if_updated_at":"2026-01-02T03:04:05Z","fields":{"title":"t"%s}}`, []whenPart{
		{"gitlab.issue.close", []string{`,"state_event":"close"`, `,"state_event":null`}, []string{``, `,"state_event":"reopen"`}},
		{"gitlab.issue.reopen", []string{`,"state_event":"reopen"`, `,"state_event":""`}, []string{``, `,"state_event":"close"`}},
		{"gitlab.issue.labels.update", []string{`,"labels":["a"]`, `,"labels":null`}, []string{``, `,"assignee_ids":[1]`}},
		{"gitlab.issue.assignees.update", []string{`,"assignee_ids":[1]`, `,"assignee_ids":[]`}, []string{``, `,"labels":["a"]`}},
	}},
	{"linear.issue.update", `{"issue":"ENG-7","if_updated_at":"2026-01-02T03:04:05Z","fields":{"title":"t"%s}}`, []whenPart{
		{"linear.issue.state.update", []string{`,"stateId":"11111111-1111-4111-8111-111111111111"`, `,"stateId":null`}, []string{``, `,"labelIds":["11111111-1111-4111-8111-111111111111"]`}},
		{"linear.issue.assignee.update", []string{`,"assigneeId":"11111111-1111-4111-8111-111111111111"`, `,"assigneeId":null`}, []string{``, `,"stateId":"11111111-1111-4111-8111-111111111111"`}},
		{"linear.issue.labels.update", []string{`,"labelIds":["11111111-1111-4111-8111-111111111111"]`, `,"labelIds":[]`}, []string{``, `,"stateId":"11111111-1111-4111-8111-111111111111"`}},
	}},
	{"atlassian.jira.issue.update", `{"project":"10000","issue":"10001","if_updated_at":"2026-01-02","fields":{"summary":"t"%s}}`, []whenPart{
		{"atlassian.jira.issue.labels.update", []string{`,"labels":["a"]`, `,"labels":null`, `,"Labels":["a"]`}, []string{``, `,"assignee":null`}},
		{"atlassian.jira.issue.assign", []string{`,"assignee":{"accountId":"a"}`, `,"assignee":null`, `,"ASSIGNEE":null`}, []string{``, `,"labels":["a"]`}},
	}},
	{"google.calendar.event.update", `{"calendar":"team@example.com","event":"abc123","summary":"t"%s}`, []whenPart{
		{"google.calendar.event.get", []string{`,"attendees":["new@example.com"]`, `,"attendees":[]`}, []string{``, `,"location":"Room 1"`, `,"send_updates":"none"`}},
	}},
	{"slack.file.upload", `{"channel":"C0123456","file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}%s}`, []whenPart{
		{"slack.message.post", []string{`,"comment":"hi"`, `,"comment":"  "`, `,"comment":"\n"`}, []string{``, `,"comment":""`, `,"title":"t"`}},
	}},
	{"slack.files.upload", `{"channel":"C0123456","files":[{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}]%s}`, []whenPart{
		{"slack.message.post", []string{`,"comment":"hi"`, `,"comment":" "`}, []string{``, `,"comment":""`}},
	}},
	{"github.pull.approve", `{"owner":"acme","name":"widgets","number":7,"commit_id":"0123456789abcdef0123456789abcdef01234567"%s}`, []whenPart{
		{"github.pull.review.create", []string{`,"body":"hi"`, `,"body":" "`}, []string{``, `,"body":""`}},
	}},
	{"linear.file.upload", `{"issue":"ENG-7","file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}%s}`, []whenPart{
		{"linear.comment.create", []string{`,"comment":"hi"`, `,"comment":" "`}, []string{``, `,"comment":""`, `,"title":"t"`}},
	}},
	{"gitlab.upload.create", `{"project":42,"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}%s}`, []whenPart{
		{"gitlab.issue.note.create", []string{`,"on":"issue","iid":7`}, []string{``, `,"on":"merge_request","iid":7`}},
		{"gitlab.mr.note.create", []string{`,"on":"merge_request","iid":7`}, []string{``, `,"on":"issue","iid":7`}},
	}},
}

type whenPart struct {
	covered         string
	reaching, other []string
}

// described is the call of op with input, its arguments as the gateway takes them from the op's own code.
func described(t *testing.T, connector string, op manifest.Op, input string) core.Descriptor {
	t.Helper()
	for _, c := range []kit.Connector{github.Connector(), gitlab.Connector(), linear.Connector(), atlassian.Connector(), slack.Connector(), google.Connector()} {
		for _, o := range c.Ops {
			if o.Definition().ID != op.ID {
				continue
			}
			got, err := o.Describe(describing{}, json.RawMessage(input))
			if err != nil {
				t.Fatalf("%s: describe %s: %v", op.ID, input, err)
			}
			d := callOf(connector, coveredRef(op))
			d.Args, d.Targets = got.Args, got.Targets
			return d
		}
	}
	t.Fatalf("no op %s", op.ID)
	return core.Descriptor{}
}

// TestCoversWhenEveryPair: for every op a shipped connector covers for some calls, a rule on it refuses a call that uses
// the part and leaves one that doesn't, with the arguments the op's own code gives; the same after they were stored.
// It catches a pair whose input path names nothing the op takes.
func TestCoversWhenEveryPair(t *testing.T) {
	ix := NewCoverIndex(catalogManifests(t)...)
	declared := map[string]bool{}
	ops := map[string]manifest.Op{}
	connectorOf := map[string]string{}
	for _, m := range catalogManifests(t) {
		for _, op := range m.Ops {
			ops[op.ID], connectorOf[op.ID] = op, m.ID
			for _, c := range op.CoversWhen {
				declared[op.ID+" "+c.Op] = true
			}
		}
	}
	for _, c := range whenCases {
		for _, part := range c.parts {
			if !declared[c.op+" "+part.covered] {
				t.Errorf("%s doesn't declare %s", c.op, part.covered)
			}
			delete(declared, c.op+" "+part.covered)
			p := coversPolicy(t, ix, "version: 1\nconnections: { svc: {} }\npermissions: { shortcut: full-access }\n"+
				"rules: [ { id: r, match: { op: { id: ["+part.covered+"] } }, outcome: deny } ]\n")
			check := func(value string, want core.Outcome) {
				d := described(t, connectorOf[c.op], ops[c.op], strings.Replace(c.input, "%s", value, 1))
				var stored map[string]any
				b, err := json.Marshal(d.Args)
				if err != nil || json.Unmarshal(b, &stored) != nil {
					t.Fatal("arguments don't survive storing")
				}
				for name, args := range map[string]map[string]any{"called": d.Args, "stored": stored} {
					d.Args = args
					got := decide(p, d)
					if got.Outcome != want || want == core.OutcomeDeny && !slices.Equal(got.DecidedAs, []string{part.covered}) {
						t.Errorf("%s with %q, a deny of %s, %s: %+v", c.op, value, part.covered, name, got)
					}
				}
			}
			for _, v := range part.reaching {
				check(v, core.OutcomeDeny)
			}
			for _, v := range part.other {
				check(v, core.OutcomeAllow)
			}
		}
	}
	for left := range declared {
		t.Errorf("no case for %s", left)
	}
}

func updateOp(when ...manifest.CoversWhen) manifest.Op {
	op := demoOp("github.a.update", "write", 2)
	op.CoversWhen = when
	return op
}

// TestCoversWhenUnclear: when the call doesn't show that the part is unused, the rule on the covered op holds.
func TestCoversWhenUnclear(t *testing.T) {
	ix := NewCoverIndex(demo(updateOp(manifest.CoversWhen{Op: "github.b.close", Input: "fields.state", Not: []string{"open"}}),
		demoOp("github.b.close", "write", 2)))
	p := coversPolicy(t, ix, "version: 1\nconnections: { github-org: {} }\npermissions: { shortcut: full-access }\nrules: [ { id: r, match: { op: { id: [github.b.close] } }, outcome: deny } ]\n")
	call := func(args map[string]any) core.Descriptor {
		d := desc(op("github.a.update", "write", 2))
		d.Args = args
		return d
	}
	fields := func(kv map[string]any) map[string]any { return map[string]any{"number": 1, "fields": kv} }
	for name, c := range map[string]struct {
		args map[string]any
		want core.Outcome
	}{
		"field left out":              {fields(map[string]any{"title": "t"}), core.OutcomeAllow},
		"value in not":                {fields(map[string]any{"state": "open"}), core.OutcomeAllow},
		"object left out":             {map[string]any{"number": 1}, core.OutcomeAllow},
		"another value":               {fields(map[string]any{"state": "closed"}), core.OutcomeDeny},
		"null":                        {fields(map[string]any{"state": nil}), core.OutcomeDeny},
		"another type":                {fields(map[string]any{"state": true}), core.OutcomeDeny},
		"another case":                {fields(map[string]any{"State": "open"}), core.OutcomeDeny},
		"another case beside it":      {fields(map[string]any{"state": "open", "STATE": "closed"}), core.OutcomeDeny},
		"another case on the way":     {map[string]any{"fields": map[string]any{}, "Fields": map[string]any{}}, core.OutcomeDeny},
		"no object on the way":        {map[string]any{"fields": "state=closed"}, core.OutcomeDeny},
		"null on the way":             {map[string]any{"fields": nil}, core.OutcomeDeny},
		"no arguments":                {map[string]any{}, core.OutcomeDeny},
		"arguments no longer present": {nil, core.OutcomeDeny},
	} {
		if got := decide(p, call(c.args)); got.Outcome != c.want {
			t.Errorf("%s: %+v", name, got)
		}
	}
	for _, args := range []map[string]any{{}, fields(map[string]any{"title": "t"})} {
		raw := call(args)
		raw.Tier, raw.Op.ClassifiedBy = core.TierHTTP, manifest.ByOp
		raw.HTTP = &core.HTTPRef{Method: "PATCH", Path: "/repos/acme/api/issues/1"}
		if got := decide(p, raw); got.Outcome != core.OutcomeDeny || !slices.Equal(got.DecidedAs, []string{"github.b.close"}) {
			t.Errorf("raw request: %+v", got)
		}
	}
}

// TestCoversWhenSeveral: any of several conditions for one op is enough, and a cover for every call beats them.
func TestCoversWhenSeveral(t *testing.T) {
	when := []manifest.CoversWhen{{Op: "github.b.close", Input: "state"}, {Op: "github.b.close", Input: "closed", Not: []string{"no"}}}
	always := updateOp(when...)
	always.Covers = []string{"github.c.set"}
	const src = "version: 1\nconnections: { github-org: {} }\npermissions: { shortcut: full-access }\nrules: [ { id: r, match: { op: { id: [github.b.close] } }, outcome: deny } ]\n"
	some := coversPolicy(t, NewCoverIndex(demo(updateOp(when...), demoOp("github.b.close", "write", 2))), src)
	every := coversPolicy(t, NewCoverIndex(demo(always, demoOp("github.b.close", "write", 2), demoOp("github.c.set", "write", 2, "github.b.close"))), src)
	for _, c := range []struct {
		args core.Descriptor
		want core.Outcome
	}{
		{desc(op("github.a.update", "write", 2), args("title", "t", "closed", "no")), core.OutcomeAllow},
		{desc(op("github.a.update", "write", 2), args("title", "t", "state", "x")), core.OutcomeDeny},
		{desc(op("github.a.update", "write", 2), args("title", "t", "closed", "yes")), core.OutcomeDeny},
	} {
		if got := decide(some, c.args); got.Outcome != c.want {
			t.Errorf("%v: %+v", c.args.Args, got)
		}
		if got := decide(every, c.args); got.Outcome != core.OutcomeDeny {
			t.Errorf("%v with a cover for every call: %+v", c.args.Args, got)
		}
	}
}

// TestCoversWhenSteps: in a chain the first step depends on the call's input, for all that follows it. A later step
// depends on an input the call doesn't have, so it counts as taken.
func TestCoversWhenSteps(t *testing.T) {
	first := NewCoverIndex(demo(updateOp(manifest.CoversWhen{Op: "github.b.set", Input: "state"}),
		demoOp("github.b.set", "write", 2, "github.c.close"), demoOp("github.c.close", "write", 2)))
	b := demoOp("github.b.set", "write", 2)
	b.CoversWhen = []manifest.CoversWhen{{Op: "github.c.close", Input: "state"}}
	second := NewCoverIndex(demo(demoOp("github.a.update", "write", 2, "github.b.set"), b, demoOp("github.c.close", "write", 2)))
	const src = "version: 1\nconnections: { github-org: {} }\npermissions: { shortcut: full-access }\nrules: [ { id: r, match: { op: { id: [github.c.close] } }, outcome: deny } ]\n"
	with, without := desc(op("github.a.update", "write", 2), args("state", "x")), desc(op("github.a.update", "write", 2), args("title", "t"))
	for _, c := range []struct {
		name string
		ix   *CoverIndex
		d    core.Descriptor
		want core.Outcome
	}{
		{"first step, used", first, with, core.OutcomeDeny}, {"first step, not used", first, without, core.OutcomeAllow},
		{"second step, used", second, with, core.OutcomeDeny}, {"second step, not in the call's input", second, without, core.OutcomeDeny},
	} {
		if got := decide(coversPolicy(t, c.ix, src), c.d); got.Outcome != c.want {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
}

// TestCoversWhenBeforeACall: before a call's input is known, the op stays in the list with its own outcome, and its
// coverage and the permission settings say that some calls are decided otherwise.
func TestCoversWhenBeforeACall(t *testing.T) {
	ix := NewCoverIndex(catalogManifests(t)...)
	d := desc(op("github.issue.update", "write", 3, "outward"))
	defs := []core.OpDef{{Op: *d.Op, Title: "update"}}
	for name, src := range map[string]string{
		"rule":     "permissions: { shortcut: full-access }\nrules: [ { id: r, match: { op: { id: [github.issue.close] } }, outcome: deny } ]\n",
		"override": "permissions: { shortcut: full-access, services: { github-org: { ops: { github.issue.close: deny } } } }\n",
	} {
		p := coversPolicy(t, ix, "version: 1\nconnections: { github-org: {} }\n"+src)
		if got := Evaluate(p, d, core.DecisionContext{DryRun: true, Listing: true}).Decision; got.Outcome != core.OutcomeAllow {
			t.Errorf("%s: listed as %+v", name, got)
		}
		cov := p.Coverage(d.Connection, *d.Op)
		if cov.Status != core.CoverageConditional || !slices.Equal(cov.DecidedAs, []string{"github.issue.close"}) ||
			!slices.ContainsFunc(cov.Rules, func(r core.RuleCoverage) bool {
				return r.Outcome == core.OutcomeDeny && slices.Equal(r.Conditions, []string{condArgs})
			}) {
			t.Errorf("%s: coverage %+v", name, cov)
		}
		if got := connectionActions(p, d.Connection, defs, "en"); len(got) != 1 || got[0].Permission != core.OutcomeAllow ||
			got[0].Effective != "" || got[0].Coverage != core.CoverageConditional {
			t.Errorf("%s: settings %+v", name, got)
		}
	}
}
