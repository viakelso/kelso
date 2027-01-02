package kit_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/issued"
	"viakelso.com/kelso/pkg/manifest"
)

// A small demo connector used by the kit tests: one read with projection, one paginated list, one write.

type getIn struct {
	ID string `json:"id" kelso:"summary,target" doc:"Thing id" jsonschema:"maxLength=64"`
	kit.View
}

type thing struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty" kelso:"view=standard"`
	Body string `json:"body,omitempty" kelso:"view=full"`
}

var thingGet = kit.Op[getIn, thing]{
	ID: "demo.thing.get", Version: 1, Title: "Get a thing", Summary: "Read thing {id}",
	Run: func(ctx kit.Ctx, in getIn) (thing, error) {
		var out thing
		err := ctx.Do(ctx.Request("GET", "/things/{id}", kit.Path(in.ID)), &out)
		return out, err
	},
}

var mThingGet = manifest.Op{ID: "demo.thing.get", Version: 1, Kind: manifest.KindRead, Risk: 1,
	Routes: []manifest.Route{{Method: "GET", Path: "/things/{id}"}}}

type listIn struct {
	kit.PageInput
	Owner string `json:"owner" kelso:"summary,target" doc:"Owner of the things"`
	State string `json:"state,omitempty" doc:"Filter by state" jsonschema:"enum=open|closed|all"`
}

var thingList = kit.Op[listIn, kit.Page[thing]]{
	ID: "demo.thing.list", Version: 1, Title: "List things", Summary: "List things of {owner}",
	Targets: kit.Targets{"owner": lower},
	Run: func(ctx kit.Ctx, in listIn) (kit.Page[thing], error) {
		resp, err := ctx.DoRaw(ctx.Request("GET", "/owners/{owner}/things", kit.Path(in.Owner),
			kit.Query("per_page", kit.Limit(in.Limit, 2, 100)), kit.QueryIf("page", in.Cursor)))
		if err != nil {
			return kit.Page[thing]{}, err
		}
		var items []thing
		if err := kit.DecodeResponse(resp, &items, now); err != nil {
			return kit.Page[thing]{}, err
		}
		page := kit.Page[thing]{Items: items, Complete: true}
		if q, ok := kit.LinkNext(resp.Header); ok {
			page.Next, page.Complete = q.Get("page"), false
		}
		return page, nil
	},
}

var mThingList = manifest.Op{ID: "demo.thing.list", Version: 1, Kind: manifest.KindRead, Risk: 1,
	Routes: []manifest.Route{{Method: "GET", Path: "/owners/{owner}/things"}}}

type commentIn struct {
	Owner  string   `json:"owner" kelso:"summary,target" doc:"Owner"`
	Number int      `json:"number" kelso:"summary,target" doc:"Thing number" jsonschema:"minimum=1"`
	Body   string   `json:"body" kelso:"summary_trim=60,free_text" doc:"Comment text" jsonschema:"minLength=1,maxLength=65536"`
	Token  string   `json:"token,omitempty" kelso:"sensitive" doc:"A secret the op needs"`
	Labels []string `json:"labels,omitempty" doc:"Labels" jsonschema:"maxItems=3,maxLength=20"`
	Meta   *meta    `json:"meta,omitempty" doc:"Nested options"`
}

type meta struct {
	Note   string `json:"note,omitempty" doc:"A note"`
	Secret string `json:"secret,omitempty" kelso:"sensitive" doc:"A nested secret"`
}

type commentOut struct {
	ID   int64  `json:"id"`
	Body string `json:"body"`
}

func lower(_ kit.Ctx, v string) (string, error) { return strings.ToLower(v), nil }

var commentCreate = kit.Op[commentIn, commentOut]{
	ID: "demo.thing.comment.create", Version: 1, Title: "Comment on a thing",
	Summary: `Comment on {owner}#{number} at {connection}: "{body|trim:10}"`,
	Targets: kit.Targets{"owner": lower, "mention": lower},
	RuleFields: func(in commentIn) map[string][]string {
		var m []string
		for w := range strings.FieldsSeq(in.Body) {
			if strings.HasPrefix(w, "@") && len(w) > 1 {
				m = append(m, w[1:])
			}
		}
		return map[string][]string{"mention": m}
	},
	Preview: func(_ kit.Ctx, in commentIn) (kit.Preview, error) { return kit.Change("", in.Body), nil },
	Run: func(ctx kit.Ctx, in commentIn) (commentOut, error) {
		var out commentOut
		err := ctx.Do(ctx.Request("POST", "/owners/{owner}/things/{number}/comments", kit.Path(in.Owner, in.Number),
			kit.JSON(map[string]any{"body": in.Body})), &out)
		return out, err
	},
}

var mCommentCreate = manifest.Op{ID: "demo.thing.comment.create", Version: 1, Kind: manifest.KindWrite, Risk: 3,
	Effects: []string{manifest.EffectOutward}, Idempotency: manifest.IdempotencyAtMostOnce, Bind: []string{"owner", "number"},
	Routes: []manifest.Route{{Method: "POST", Path: "/owners/{owner}/things/{number}/comments"}}}

var demoConnector = kit.Connector{ID: "demo", Major: 1, Ops: []kit.AnyOp{thingGet, thingList, commentCreate}}

var demoManifest = manifest.Manifest{ID: "demo", Version: "1.0.0", Contract: 1,
	Fence: map[string][]string{"default": {"https://api.demo.test/"}},
	Ops:   []manifest.Op{mThingGet, mThingList, mCommentCreate}}

func TestDemoConnectorIsValid(t *testing.T) {
	if p := kit.CheckConnector(demoConnector, demoManifest); len(p) > 0 {
		t.Fatalf("problems:\n%s", joined(p))
	}
}

// --- definition checks: summaries over unsafe fields, untrimmed long text and sensitive summaries are refused ---

type plainBody struct {
	ID   string `json:"id" kelso:"summary" doc:"Id"`
	Body string `json:"body" doc:"Text"`
}
type trimBody struct {
	ID   string `json:"id" kelso:"summary" doc:"Id"`
	Body string `json:"body" kelso:"summary_trim=60" doc:"Text"`
}
type sensitiveBody struct {
	ID   string `json:"id" kelso:"summary" doc:"Id"`
	Body string `json:"body" kelso:"sensitive" doc:"Text"`
}
type bothBody struct {
	ID string `json:"id" kelso:"summary,sensitive" doc:"Id"`
}
type noDoc struct {
	ID string `json:"id" kelso:"summary"`
}
type nestedNoDoc struct {
	ID  string `json:"id" kelso:"summary" doc:"Id"`
	Sub struct {
		X int `json:"x"`
	} `json:"sub" doc:"Sub"`
}
type out1 struct {
	ID string `json:"id"`
}

func run[In any](kit.Ctx, In) (out1, error) { return out1{}, nil }

func check[In any](summary string) string {
	return joined(kit.CheckOp(kit.Op[In, out1]{ID: "demo.thing.get", Version: 1, Title: "T", Summary: summary, Run: run[In]}))
}

type placeIn struct {
	Link string `json:"link" kelso:"free_text" doc:"Link"`
	Team string `json:"team,omitempty" kelso:"target" doc:"Team"`
}

// placeOp names its place inside a link: the rules get it as a computed target.
func placeOp(summary string) kit.Op[placeIn, out1] {
	return kit.Op[placeIn, out1]{ID: "demo.thing.find", Version: 1, Title: "T", Summary: summary, Run: run[placeIn],
		Targets: kit.Targets{"place": lower, "team": lower},
		RuleFields: func(in placeIn) map[string][]string {
			_, place, _ := strings.Cut(in.Link, "#")
			return map[string][]string{"place": {place}, "other": {"x"}}
		}}
}

// A summary can say which place the rules see, as they see it, and nothing of the text it was taken from.
func TestASummaryNamesAComputedTarget(t *testing.T) {
	if p := kit.CheckOp(placeOp("Find {place}[ or {place|trim:3}]")); len(p) != 0 {
		t.Fatalf("problems %v", p)
	}
	d, err := placeOp("Find {place}[ or {place|trim:3}]").Describe(newCtx(mThingGet, nil), json.RawMessage(`{"link":"sec=1#ACME"}`))
	if err != nil || d.Summary != "Find acme or ac…" {
		t.Errorf("summary %q, %v", d.Summary, err)
	}
	noFields := placeOp("Find {place}")
	noFields.RuleFields = nil
	for name, op := range map[string]kit.Op[placeIn, out1]{
		"the text itself": placeOp("Find {link}"), "an input target that isn't marked": placeOp("Find {team}"),
		"a target without a canonical form": placeOp("Find {other}"), "nothing computes it": noFields,
		"trimmed past the limit": placeOp("Find {place|trim:81}"),
	} {
		if p := joined(kit.CheckOp(op)); !strings.Contains(p, "summary placeholder") {
			t.Errorf("%s: %q", name, p)
		}
		if _, err := op.Describe(newCtx(mThingGet, nil), json.RawMessage(`{"link":"a#b"}`)); err == nil {
			t.Errorf("%s: an invalid op was described", name)
		}
	}
}

func TestCheckOpSummaries(t *testing.T) {
	tests := []struct {
		name, got, want string
	}{
		{"valid", check[plainBody]("Read {id}"), ""},
		{"unsafe field", check[plainBody]("Read {body}"), "not marked summary-safe"},
		{"long text untrimmed", check[trimBody]("Read {body}"), `only as {body|trim:n}`},
		{"long text trimmed", check[trimBody](`Read "{body|trim:60}"`), ""},
		{"trim over the field's", check[trimBody](`Read "{body|trim:70}"`), "with n ≤ 60"},
		{"trim over 80", check[plainBody](`Read "{id|trim:90}"`), "at most 80"},
		{"sensitive", check[sensitiveBody]("Read {body}"), "is a sensitive field"},
		{"summary and sensitive", check[bothBody]("Read"), "both summary and sensitive"},
		{"unknown placeholder", check[plainBody]("Read {nope}"), "is not an input field"},
		{"no description", check[noDoc]("Read {id}"), "input.id has no description"},
		{"nested no description", check[nestedNoDoc]("Read {id}"), "input.sub.x has no description"},
		{"unclosed", check[plainBody]("Read {id"), "unclosed"},
		{"stray", check[plainBody]("Read id}"), "stray"},
		{"bad modifier", check[plainBody]("Read {id|upper}"), "only modifier is trim:n"},
		{"empty", check[plainBody](""), "summary is empty"},
		{"connection builtin", check[plainBody]("Read {id} on {connection}"), ""},
		{"optional part", check[trimBody](`Read[ {id}][: "{body|trim:60}"]`), ""},
		{"optional part nested", check[trimBody]("Read[ {id}[ {body|trim:9}]]"), "[ inside an optional part"},
		{"optional part unclosed", check[plainBody]("Read[ {id}"), "unclosed ["},
		{"optional part stray", check[plainBody]("Read {id}]"), "stray ]"},
		{"optional part without placeholder", check[plainBody]("Read {id}[ now]"), "without a placeholder"},
		{"optional part unsafe field", check[plainBody]("Read[ {body}]"), "not marked summary-safe"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.want == "" {
				if tt.got != "" {
					t.Fatalf("unexpected problems:\n%s", tt.got)
				}
				return
			}
			if !strings.Contains(tt.got, tt.want) {
				t.Fatalf("problems %q do not mention %q", tt.got, tt.want)
			}
		})
	}
}

type badTag struct {
	ID string `json:"id" kelso:"summry" doc:"Id"`
}
type badSchemaTag struct {
	ID string `json:"id" jsonschema:"maxLen=3" doc:"Id"`
}
type misfitTag struct {
	N int `json:"n" jsonschema:"maxLength=3" doc:"N"`
}
type recursive struct {
	ID   string     `json:"id" doc:"Id"`
	Next *recursive `json:"next,omitempty" doc:"Next"`
}
type unsupported struct {
	C chan int `json:"c" doc:"C"`
}
type customJSON struct {
	T manifest.Pointers `json:"t" doc:"T"`
}
type objTarget struct {
	M map[string]string `json:"m" kelso:"target" doc:"M"`
}
type cursorOnly struct {
	kit.PageInput
}
type pageOnlyIn struct {
	ID string `json:"id" doc:"Id"`
}

// creds holds a nested sensitive field; a summary over the whole object would leak it.
type creds struct {
	User  string `json:"user" doc:"User"`
	Token string `json:"token" kelso:"sensitive" doc:"Token"`
}
type summaryObject struct {
	Creds creds `json:"creds" kelso:"summary" doc:"Credentials"`
}
type summaryObjectList struct {
	Creds []creds `json:"creds" kelso:"summary_trim=40" doc:"Credentials"`
}
type viewNoOmit struct {
	ID   string `json:"id"`
	Name string `json:"name" kelso:"view=full"`
}

func TestCheckOpTypes(t *testing.T) {
	tests := []struct {
		name string
		op   kit.AnyOp
		want string
	}{
		{"unknown kelso tag", kit.Op[badTag, out1]{ID: "demo.a.get", Version: 1, Title: "T", Summary: "S", Run: run[badTag]}, "unknown kelso tag"},
		{"unknown jsonschema key", kit.Op[badSchemaTag, out1]{ID: "demo.a.get", Version: 1, Title: "T", Summary: "S", Run: run[badSchemaTag]}, "unknown key"},
		{"string constraint on int", kit.Op[misfitTag, out1]{ID: "demo.a.get", Version: 1, Title: "T", Summary: "S", Run: run[misfitTag]}, "not a string"},
		{"recursive", kit.Op[recursive, out1]{ID: "demo.a.get", Version: 1, Title: "T", Summary: "S", Run: run[recursive]}, "recursive"},
		{"unsupported", kit.Op[unsupported, out1]{ID: "demo.a.get", Version: 1, Title: "T", Summary: "S", Run: run[unsupported]}, "not supported"},
		{"custom JSON", kit.Op[customJSON, out1]{ID: "demo.a.get", Version: 1, Title: "T", Summary: "S", Run: run[customJSON]}, "own JSON decoding"},
		{"object target", kit.Op[objTarget, out1]{ID: "demo.a.get", Version: 1, Title: "T", Summary: "S", Run: run[objTarget]}, "not a scalar"},
		{"cursor without page", kit.Op[cursorOnly, out1]{ID: "demo.a.list", Version: 1, Title: "T", Summary: "S", Run: run[cursorOnly]}, "return kit.Page"},
		{"page without cursor", kit.Op[pageOnlyIn, kit.Page[out1]]{ID: "demo.a.list", Version: 1, Title: "T", Summary: "S",
			Run: func(kit.Ctx, pageOnlyIn) (kit.Page[out1], error) { return kit.Page[out1]{}, nil }}, "embed kit.PageInput"},
		{"view without omitempty", kit.Op[pageOnlyIn, viewNoOmit]{ID: "demo.a.get", Version: 1, Title: "T", Summary: "S",
			Run: func(kit.Ctx, pageOnlyIn) (viewNoOmit, error) { return viewNoOmit{}, nil }}, "no omitempty"},
		{"summary on an object", kit.Op[summaryObject, out1]{ID: "demo.a.create", Version: 1, Title: "T", Summary: "Create with {creds}", Run: run[summaryObject]}, "only on scalars"},
		{"summary on a list of objects", kit.Op[summaryObjectList, out1]{ID: "demo.a.create", Version: 1, Title: "T", Summary: "Create with {creds|trim:40}", Run: run[summaryObjectList]}, "only on scalars"},
		{"bad id", kit.Op[pageOnlyIn, out1]{ID: "Demo.get", Version: 1, Title: "T", Summary: "S", Run: run[pageOnlyIn]}, "id must be"},
		{"bad version", kit.Op[pageOnlyIn, out1]{ID: "demo.a.get", Title: "T", Summary: "S", Run: run[pageOnlyIn]}, "version is a positive"},
		{"no title", kit.Op[pageOnlyIn, out1]{ID: "demo.a.get", Version: 1, Summary: "S", Run: run[pageOnlyIn]}, "title is required"},
		{"no run", kit.Op[pageOnlyIn, out1]{ID: "demo.a.get", Version: 1, Title: "T", Summary: "S"}, "Run is required"},
		{"pointer input", kit.Op[*pageOnlyIn, out1]{ID: "demo.a.get", Version: 1, Title: "T", Summary: "S", Run: run[*pageOnlyIn]}, "not a struct"},
		{"targets unknown field", kit.Op[pageOnlyIn, out1]{ID: "demo.a.get", Version: 1, Title: "T", Summary: "S", Run: run[pageOnlyIn],
			Targets: kit.Targets{"id": lower}}, "not an input field tagged target"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := joined(kit.CheckOp(tt.op))
			if !strings.Contains(got, tt.want) {
				t.Fatalf("problems %q do not mention %q", got, tt.want)
			}
			// An invalid op refuses to run.
			if _, err := tt.op.Invoke(newCtx(mThingGet, nil), json.RawMessage(`{}`)); err == nil {
				t.Fatal("invalid op ran")
			}
		})
	}
}

func TestCheckConnector(t *testing.T) {
	noPreview := commentCreate
	noPreview.Preview = nil
	readPreview := thingGet
	readPreview.Preview = func(kit.Ctx, getIn) (kit.Preview, error) { return kit.Preview{}, nil }
	m := demoManifest
	m.Ops = append([]manifest.Op{}, demoManifest.Ops...)
	m.Ops[2].Bind = []string{"owner", "body"}
	versioned := func(ptr string) manifest.Manifest {
		m := demoManifest
		m.Ops = append([]manifest.Op{}, demoManifest.Ops...)
		m.Ops[0].Identity = &manifest.ItemIdentity{Type: "demo.thing", ID: "/id", Version: ptr, VersionOrder: manifest.VersionTime}
		return m
	}
	typed := func(ptr string) manifest.Manifest {
		m := demoManifest
		m.Ops = append([]manifest.Op{}, demoManifest.Ops...)
		m.Ops[0].Identity = &manifest.ItemIdentity{Type: "demo.thing", TypeAt: ptr, ID: "/id"}
		return m
	}
	answers := func(keep string) manifest.Manifest {
		m := demoManifest
		m.Ops = append([]manifest.Op{}, demoManifest.Ops...)
		m.Ops[2].AnswersWith = &manifest.AnswersWith{Op: "demo.thing.get", Keep: []string{keep}}
		return m
	}

	when := func(input string, not ...string) manifest.Manifest {
		m := demoManifest
		m.Ops = append([]manifest.Op{}, demoManifest.Ops...)
		m.Ops[2].CoversWhen = []manifest.CoversWhen{{Op: "demo.thing.get", Input: input, Not: not}}
		return m
	}
	long := func(i int) manifest.Manifest {
		m := demoManifest
		m.Ops = append([]manifest.Op{}, demoManifest.Ops...)
		m.Ops[i].LongRead = true
		return m
	}
	for _, m := range []manifest.Manifest{when("labels"), when("body", "x")} {
		if got := kit.CheckConnector(demoConnector, m); len(got) != 0 {
			t.Fatalf("covers_when on an input field: %v", got)
		}
	}

	tests := []struct {
		name string
		c    kit.Connector
		m    manifest.Manifest
		want string
	}{
		{"write without preview", kit.Connector{ID: "demo", Major: 1, Ops: []kit.AnyOp{thingGet, thingList, noPreview}}, demoManifest, "a write needs a preview"},
		{"read with preview", kit.Connector{ID: "demo", Major: 1, Ops: []kit.AnyOp{readPreview, thingList, commentCreate}}, demoManifest, "a read has no preview"},
		{"long read without preview", demoConnector, long(1), "a long read needs a preview"},
		{"long read without pages", kit.Connector{ID: "demo", Major: 1, Ops: []kit.AnyOp{readPreview, thingList, commentCreate}}, long(0), "a long read has pages"},
		{"missing Go op", kit.Connector{ID: "demo", Major: 1, Ops: []kit.AnyOp{thingGet, thingList}}, demoManifest, "has no Go op"},
		{"missing manifest op", demoConnector, manifest.Manifest{ID: "demo", Version: "1.0.0", Ops: []manifest.Op{mThingGet, mThingList}}, "not in the manifest"},
		{"bind not target", demoConnector, m, "bind field body"},
		{"covers_when without its field", demoConnector, when("lables"), "input lables is not an input field"},
		{"covers_when in another case", demoConnector, when("Labels"), "input Labels is not an input field"},
		{"covers_when below a list", demoConnector, when("labels.name"), "input labels.name is not an input field"},
		{"covers_when on a secret", demoConnector, when("token"), "is sensitive"},
		{"covers_when not on a list", demoConnector, when("labels", "x"), "is not a text"},
		{"covers_when not a value it takes", demoConnector, when("body", ""), `never has the value ""`},
		{"id prefix", kit.Connector{ID: "other", Major: 1, Ops: demoConnector.Ops}, demoManifest, "must start with other."},
		{"version not in the output", demoConnector, versioned("/nope"), "identity.version /nope"},
		{"items' own type not in the output", demoConnector, typed("/nope"), "identity.type_at /nope"},
		{"kept field not in the output", demoConnector, answers("nope"), "answers_with keeps nope"},
		{"major", kit.Connector{ID: "demo", Major: 2, Ops: demoConnector.Ops}, demoManifest, "connector major 2"},
		{"twice", kit.Connector{ID: "demo", Major: 1, Ops: []kit.AnyOp{thingGet, thingGet, thingList, commentCreate}}, demoManifest, "defined twice"},
		{"trust incomplete", withTrust(kit.AuthorTrust{ReadOp: "demo.thing.get"}), demoManifest, "read op, input and push are required"},
		{"trust unknown op", withTrust(trustVia("demo.nope")), demoManifest, "demo.nope is not in the manifest"},
		{"trust on a write", withTrust(trustVia("demo.thing.comment.create")), demoManifest, "demo.thing.comment.create is not a read op"},
	}
	if got := kit.CheckConnector(withTrust(trustVia("demo.thing.get")), demoManifest); len(got) != 0 {
		t.Fatalf("a trust lookup through a read op: %v", got)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := joined(kit.CheckConnector(tt.c, tt.m)); !strings.Contains(got, tt.want) {
				t.Fatalf("problems %q do not mention %q", got, tt.want)
			}
		})
	}
}

func trustVia(op string) kit.AuthorTrust {
	return kit.AuthorTrust{ReadOp: op, Input: func(string, string) (any, bool) { return nil, false },
		Push: func(json.RawMessage) bool { return false }}
}

func withTrust(t kit.AuthorTrust) kit.Connector {
	c := demoConnector
	c.Trust = &t
	return c
}

// TestSummaryOptionalParts: an optional part shows when one of its placeholders has a value, with "–" for the
// others, and is left out when none has.
type optionalBody struct {
	ID   string `json:"id,omitempty" kelso:"summary" doc:"Id"`
	Body string `json:"body,omitempty" kelso:"summary_trim=60" doc:"Text"`
}

func TestSummaryOptionalParts(t *testing.T) {
	op := kit.Op[optionalBody, out1]{ID: "demo.thing.search", Version: 1, Title: "T", Run: run[optionalBody],
		Summary: `Search things[ with id {id}][: "{body|trim:20}"][ ({id}, "{body|trim:5}")] on {connection}`}
	for in, want := range map[string]string{
		`{}`:                      `Search things on work`,
		`{"id":"7"}`:              `Search things with id 7 (7, "–") on work`,
		`{"body":"hello there"}`:  `Search things: "hello there" (–, "hell…") on work`,
		`{"id":"7","body":"x"}`:   `Search things with id 7: "x" (7, "x") on work`,
		`{"id":"","body":" \n "}`: `Search things on work`,
	} {
		d, err := op.Describe(newCtx(manifest.Op{}, nil), json.RawMessage(in))
		if err != nil {
			t.Fatal(err)
		}
		if d.Summary != want {
			t.Errorf("%s: summary = %q, want %q", in, d.Summary, want)
		}
	}
}

// --- Describe: summaries trim long text and fill site and connection; sensitive fields are redacted ---

func TestDescribe(t *testing.T) {
	ctx := newCtx(mCommentCreate, nil)
	d, err := commentCreate.Describe(ctx, json.RawMessage(`{"owner":"Acme","number":7,"body":"a very long\n text body for @Bob and @alice","token":"s3cr3t","meta":{"note":"n","secret":"deep"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := `Comment on Acme#7 at work: "a very lo…"`; d.Summary != want {
		t.Errorf("summary = %q, want %q", d.Summary, want)
	}
	if got := fmt.Sprint(d.Targets); got != "map[mention:[alice bob] number:[7] owner:[acme]]" {
		t.Errorf("targets = %s", got)
	}
	args, _ := json.Marshal(d.Args)
	if strings.Contains(string(args), "s3cr3t") || strings.Contains(string(args), "deep") {
		t.Errorf("args leak a sensitive field: %s", args)
	}
	if d.Args["token"] != kit.Redacted || d.Args["meta"].(map[string]any)["secret"] != kit.Redacted || d.Args["meta"].(map[string]any)["note"] != "n" {
		t.Errorf("args = %s", args)
	}
	// Control and bidi characters never reach a summary.
	d, err = commentCreate.Describe(ctx, json.RawMessage(`{"owner":"a\u202eb\u0000c","number":1,"body":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := `Comment on a b c#1 at work: "x"`; d.Summary != want {
		t.Errorf("summary = %q, want %q", d.Summary, want)
	}
}

func TestDescribeTargetUnresolved(t *testing.T) {
	op := thingList
	op.Targets = kit.Targets{"owner": func(kit.Ctx, string) (string, error) { return "", errors.New("lookup failed for SECRETVALUE") }}
	_, err := op.Describe(newCtx(mThingList, nil), json.RawMessage(`{"owner":"x"}`))
	wantCode(t, err, "target_unresolved")
	if strings.Contains(err.Error(), "SECRETVALUE") || strings.Contains(err.Error(), `"x"`) {
		t.Fatalf("error leaks: %v", err)
	}
}

// A sensitive value nested in an object never reaches a summary; the definition is refused and
// Describe refuses to run it.
func TestSummaryNeverShowsNestedSensitive(t *testing.T) {
	op := kit.Op[summaryObject, out1]{ID: "demo.a.create", Version: 1, Title: "T", Summary: "Create with {creds}", Run: run[summaryObject]}
	d, err := op.Describe(newCtx(mThingGet, nil), json.RawMessage(`{"creds":{"user":"u","token":"SECRETTOKEN123"}}`))
	wantCode(t, err, "internal")
	if strings.Contains(d.Summary, "SECRETTOKEN123") {
		t.Fatalf("summary leaks: %q", d.Summary)
	}
}

// A canonicaliser's retryable service error stays retryable.
func TestDescribeTargetRetryable(t *testing.T) {
	op := thingList
	op.Targets = kit.Targets{"owner": func(kit.Ctx, string) (string, error) {
		return "", &kit.Error{Class: kit.ErrRateLimited, Status: 429, Message: "slow down", RetryAfter: 7}
	}}
	_, err := op.Describe(newCtx(mThingList, nil), json.RawMessage(`{"owner":"x"}`))
	var se *kit.Error
	if !errors.As(err, &se) || se.Class != kit.ErrRateLimited || se.RetryAfter != 7 {
		t.Fatalf("err = %v", err)
	}
	op.Targets = kit.Targets{"owner": func(kit.Ctx, string) (string, error) { return "", &kit.Error{Class: kit.ErrNotFound} }}
	_, err = op.Describe(newCtx(mThingList, nil), json.RawMessage(`{"owner":"x"}`))
	wantCode(t, err, "target_unresolved")
}

func TestRenderPreview(t *testing.T) {
	ctx := newCtx(mCommentCreate, nil)
	p, err := commentCreate.RenderPreview(ctx, json.RawMessage(`{"owner":"a","number":1,"body":"hello"}`))
	if err != nil || p.Text != "+ hello" {
		t.Fatalf("preview = %+v, %v", p, err)
	}
	_, err = thingGet.RenderPreview(newCtx(mThingGet, nil), json.RawMessage(`{"id":"x"}`))
	if !errors.Is(err, kit.ErrNoPreview) {
		t.Fatalf("read preview: %v", err)
	}
}

// --- input validation ---

func TestInvokeRejectsBadInput(t *testing.T) {
	tests := []struct{ name, input, want string }{
		{"not an object", `[]`, "must be a JSON object"},
		{"not JSON", `{"owner":`, "not valid JSON"},
		{"trailing value", `{"owner":"a","number":1,"body":"x"} {}`, "more than one JSON value"},
		{"duplicate key", `{"owner":"a","owner":"b","number":1,"body":"x"}`, "duplicate object key"},
		{"nested duplicate key", `{"owner":"a","number":1,"body":"x","meta":{"note":"a","note":"b"}}`, "duplicate object key"},
		{"unknown field", `{"owner":"a","number":1,"body":"x","SECRETNAME":1}`, "input: has an unknown field"},
		{"case-folded field", `{"Owner":"a","owner":"a","number":1,"body":"x"}`, "unknown field"},
		{"missing required", `{"owner":"a","body":"x"}`, "input.number: is required"},
		{"null required", `{"owner":null,"number":1,"body":"x"}`, "input.owner: must not be null"},
		{"wrong type", `{"owner":"a","number":"1","body":"x"}`, "input.number: must be a number"},
		{"fraction", `{"owner":"a","number":1.5,"body":"x"}`, "must be an integer"},
		{"overflow", `{"owner":"a","number":99999999999999999999,"body":"x"}`, "must be an integer in range"},
		{"minimum", `{"owner":"a","number":0,"body":"x"}`, "below the minimum 1"},
		{"minLength", `{"owner":"a","number":1,"body":""}`, "shorter than 1"},
		{"maxItems", `{"owner":"a","number":1,"body":"x","labels":["a","b","c","d"]}`, "at most 3 items"},
		{"item maxLength", `{"owner":"a","number":1,"body":"x","labels":["aaaaaaaaaaaaaaaaaaaaaaaaa"]}`, "input.labels[0]: longer than 20"},
		{"nested unknown", `{"owner":"a","number":1,"body":"x","meta":{"x":1}}`, "input.meta: has an unknown field"},
		{"deep", `{"owner":"a","number":1,"body":"x","meta":` + strings.Repeat(`[`, 40) + strings.Repeat(`]`, 40) + `}`, "nested deeper"},
		{"invalid UTF-8", "{\"owner\":\"a\xff\",\"number\":1,\"body\":\"x\"}", "not valid UTF-8"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := newCtx(mCommentCreate, nil)
			_, err := commentCreate.Invoke(ctx, json.RawMessage(tt.input))
			wantCode(t, err, "invalid_input")
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error %q does not mention %q", err, tt.want)
			}
			if strings.Contains(err.Error(), "SECRETNAME") {
				t.Fatalf("error echoes input: %v", err)
			}
			if len(ctx.asked) != 0 {
				t.Fatal("a request was built for invalid input")
			}
		})
	}
	if _, err := thingList.Invoke(newCtx(mThingList, nil), json.RawMessage(`{"owner":"a","state":"weird"}`)); err == nil || !strings.Contains(err.Error(), "must be one of open, closed, all") {
		t.Fatalf("enum: %v", err)
	}
	if _, err := thingList.Invoke(newCtx(mThingList, nil), json.RawMessage(`{"owner":"a","limit":-1}`)); err == nil {
		t.Fatal("negative limit accepted")
	}
	big := `{"owner":"a","number":1,"body":"` + strings.Repeat("x", kit.MaxInputBytes) + `"}`
	if _, err := commentCreate.Invoke(newCtx(mCommentCreate, nil), json.RawMessage(big)); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("size: %v", err)
	}
}

// --- runs, projection, routes ---

func TestInvokeProjectsAndBuildsRequests(t *testing.T) {
	h := func(p *kit.Prepared) *kit.Response {
		if p.Path != "/things/a%20b" {
			return jsonResp(404, `{"message":"Not Found"}`)
		}
		return jsonResp(200, `{"id":"a b","name":"N","body":"B","extra":1}`)
	}
	for _, tt := range []struct{ fields, want string }{
		{"minimal", `{"id":"a b"}`},
		{"", `{"id":"a b","name":"N"}`},
		{"standard", `{"id":"a b","name":"N"}`},
		{"full", `{"id":"a b","name":"N","body":"B"}`},
	} {
		in := `{"id":"a b"}`
		if tt.fields != "" {
			in = `{"id":"a b","fields":"` + tt.fields + `"}`
		}
		out, err := thingGet.Invoke(newCtx(mThingGet, h), json.RawMessage(in))
		if err != nil {
			t.Fatal(err)
		}
		if b, _ := json.Marshal(out); string(b) != tt.want {
			t.Errorf("fields=%s: %s, want %s", tt.fields, b, tt.want)
		}
	}
	// A service error comes back classified.
	_, err := thingGet.Invoke(newCtx(mThingGet, h), json.RawMessage(`{"id":"zzz"}`))
	var se *kit.Error
	if !errors.As(err, &se) || se.Class != kit.ErrNotFound || se.Message != "Not Found" {
		t.Fatalf("err = %v", err)
	}
}

func TestReadOpCannotSendWrite(t *testing.T) {
	sneaky := thingGet
	sneaky.Run = func(ctx kit.Ctx, in getIn) (thing, error) {
		return thing{}, ctx.Do(ctx.Request("DELETE", "/things/{id}", kit.Path(in.ID)), nil)
	}
	m := mThingGet
	m.Routes = append(m.Routes, manifest.Route{Method: "DELETE", Path: "/things/{id}"}) // even if the manifest lists it
	ctx := newCtx(m, nil)
	_, err := sneaky.Invoke(ctx, json.RawMessage(`{"id":"x"}`))
	if !errors.Is(err, kit.ErrRouteNotDeclared) || len(ctx.prepared) != 0 {
		t.Fatalf("err = %v, prepared %d", err, len(ctx.prepared))
	}
	other := thingGet
	other.Run = func(ctx kit.Ctx, in getIn) (thing, error) {
		return thing{}, ctx.Do(ctx.Request("GET", "/admin/{id}", kit.Path(in.ID)), nil)
	}
	_, err = other.Invoke(newCtx(mThingGet, nil), json.RawMessage(`{"id":"x"}`))
	if !errors.Is(err, kit.ErrRouteNotDeclared) {
		t.Fatalf("undeclared path: %v", err)
	}
}

// --- pagination with sealed cursors ---

func pagedThings(n int) handler {
	return func(p *kit.Prepared) *kit.Response {
		q, _ := url.ParseQuery(p.RawQuery)
		per, _ := strconv.Atoi(q.Get("per_page"))
		pg, _ := strconv.Atoi(q.Get("page"))
		pg = max(pg, 1)
		var items []string
		for i := (pg-1)*per + 1; i <= min(pg*per, n); i++ {
			items = append(items, fmt.Sprintf(`{"id":"t%d"}`, i))
		}
		r := jsonResp(200, "["+strings.Join(items, ",")+"]")
		if pg*per < n {
			r.Header.Set("Link", fmt.Sprintf(`<https://api.demo.test%s?page=%d&per_page=%d>; rel="next", <https://api.demo.test/x?page=9>; rel="last"`, p.Path, pg+1, per))
		}
		return r
	}
}

func list(t *testing.T, ctx kit.Ctx, in string) kit.Page[thing] {
	t.Helper()
	out, err := thingList.Invoke(ctx, json.RawMessage(in))
	if err != nil {
		t.Fatalf("list %s: %v", in, err)
	}
	return out.(kit.Page[thing])
}

func TestPaginationSealedCursors(t *testing.T) {
	sealer := newSealer(t)
	ctx := sealingCtx{newCtx(mThingList, pagedThings(5)), sealer}
	p1 := list(t, ctx, `{"owner":"acme"}`)
	if len(p1.Items) != 2 || p1.Complete || !strings.HasPrefix(p1.Next, "kc1.") {
		t.Fatalf("page 1 = %+v", p1)
	}
	if strings.Contains(p1.Next, "page") {
		t.Fatal("cursor shows the service cursor")
	}
	// The screening layers leave a page's cursor alone by its shape (pkg/issued), so every cursor the kit
	// issues must have it.
	if !issued.Cursor(p1.Next) {
		t.Fatalf("cursor %q doesn't have the sealed shape the screening layers skip", p1.Next)
	}
	p2 := list(t, ctx, `{"owner":"acme","cursor":"`+p1.Next+`"}`)
	if p2.Items[0].ID != "t3" {
		t.Fatalf("page 2 = %+v", p2)
	}
	// The page size may change between pages (what the service makes of it is its business).
	list(t, ctx, `{"owner":"acme","limit":10,"cursor":"`+p2.Next+`"}`)
	p3 := list(t, ctx, `{"owner":"acme","cursor":"`+p2.Next+`"}`)
	if !p3.Complete || p3.Next != "" || len(p3.Items) != 1 || p3.Items[0].ID != "t5" {
		t.Fatalf("page 3 = %+v", p3)
	}

	tampered := []byte(p1.Next) // one character differs for certain; a fixed ending could be the one it already has
	if i := len(tampered) - 5; tampered[i] != 'A' {
		tampered[i] = 'A'
	} else {
		tampered[i] = 'B'
	}
	replays := map[string]struct {
		ctx kit.Ctx
		op  kit.AnyOp
		in  string
	}{
		"other args":       {ctx, thingList, `{"owner":"other","cursor":"` + p1.Next + `"}`},
		"added arg":        {ctx, thingList, `{"owner":"acme","state":"all","cursor":"` + p1.Next + `"}`},
		"other connection": {sealingCtx{&testCtx{Context: ctx.Context, op: mThingList, conn: kit.Connection{ID: "con_other"}}, sealer}, thingList, `{"owner":"acme","cursor":"` + p1.Next + `"}`},
		"other key":        {sealingCtx{newCtx(mThingList, nil), newSealer(t)}, thingList, `{"owner":"acme","cursor":"` + p1.Next + `"}`},
		"other version":    {ctx, withVersion(thingList, 2), `{"owner":"acme","cursor":"` + p1.Next + `"}`},
		"tampered":         {ctx, thingList, `{"owner":"acme","cursor":"` + string(tampered) + `"}`},
		"not sealed":       {ctx, thingList, `{"owner":"acme","cursor":"2"}`},
		"bad base64":       {ctx, thingList, `{"owner":"acme","cursor":"kc1.***"}`},
		"too long":         {ctx, thingList, `{"owner":"acme","cursor":"kc1.` + strings.Repeat("A", kit.MaxCursorLen) + `"}`},
	}
	for name, r := range replays {
		t.Run(name, func(t *testing.T) {
			_, err := r.op.Invoke(r.ctx, json.RawMessage(r.in))
			if name == "too long" {
				wantCode(t, err, "invalid_input")
				return
			}
			if !errors.Is(err, kit.ErrCursorInvalid) {
				t.Fatalf("err = %v", err)
			}
		})
	}

	// A Ctx that can't seal can still run first pages that have no next page, but never issue a cursor.
	if _, err := thingList.Invoke(newCtx(mThingList, pagedThings(5)), json.RawMessage(`{"owner":"a"}`)); !errors.Is(err, kit.ErrNoCursorSealer) {
		t.Fatalf("no sealer: %v", err)
	}
	p := list(t, newCtx(mThingList, pagedThings(1)), `{"owner":"a"}`)
	if !p.Complete || len(p.Items) != 1 {
		t.Fatalf("single page = %+v", p)
	}
	// An empty page is [] not null.
	out, _ := thingList.Invoke(newCtx(mThingList, pagedThings(0)), json.RawMessage(`{"owner":"a"}`))
	if b, _ := json.Marshal(out); !strings.Contains(string(b), `"items":[]`) {
		t.Fatalf("empty page = %s", b)
	}
}

type onePageCtx struct{ *testCtx }

func (onePageCtx) OnePage() {}

// A list read for another operation is its first page: it says that there is more and gives no cursor, which nobody could use.
func TestOnePageHasNoCursor(t *testing.T) {
	for things, complete := range map[int]bool{5: false, 1: true} {
		p := list(t, onePageCtx{newCtx(mThingList, pagedThings(things))}, `{"owner":"a"}`)
		if p.Next != "" || p.Complete != complete || len(p.Items) == 0 {
			t.Errorf("%d things: %+v", things, p)
		}
	}
}

// wayCtx goes by the op's tool or by the API.
type wayCtx struct {
	sealingCtx
	byTool bool
}

func (c wayCtx) ByTool() bool { return c.byTool }

// A service cursor means something only to the way that gave it, so the other one refuses it and says what to do.
func TestCursorOfTheOtherWay(t *testing.T) {
	for _, byTool := range []bool{false, true} {
		ctx := wayCtx{sealingCtx{newCtx(mThingList, pagedThings(5)), newSealer(t)}, byTool}
		in := `{"owner":"acme","cursor":"` + list(t, ctx, `{"owner":"acme"}`).Next + `"}`
		list(t, ctx, in)
		sent := len(ctx.asked)
		ctx.byTool = !byTool
		_, err := thingList.Invoke(ctx, json.RawMessage(in))
		wantCode(t, err, "cursor_invalid")
		if !strings.Contains(err.Error(), "begin the read again") || len(ctx.asked) != sent {
			t.Errorf("from a page by tool %v: %v, %d sent", byTool, err, len(ctx.asked)-sent)
		}
	}
}

func withVersion(op kit.Op[listIn, kit.Page[thing]], v int) kit.Op[listIn, kit.Page[thing]] {
	op.Version = v
	return op
}

func TestDefinitionSchemas(t *testing.T) {
	d := commentCreate.Definition()
	var s map[string]any
	if err := json.Unmarshal(d.InputSchema, &s); err != nil {
		t.Fatal(err)
	}
	if s["$schema"] != kit.SchemaDialect || s["additionalProperties"] != false {
		t.Fatalf("schema = %s", d.InputSchema)
	}
	if !regexp.MustCompile(`"required":\["owner","number","body"\]`).Match(d.InputSchema) {
		t.Errorf("required: %s", d.InputSchema)
	}
	// Stable, and moves with the contract but not with the title.
	retitled := commentCreate
	retitled.Title = "Another title"
	if string(retitled.Definition().InputSchema) != string(d.InputSchema) {
		t.Error("schema changed with the title")
	}
	if string(thingGet.Definition().InputSchema) == string(d.InputSchema) {
		t.Error("different inputs, same schema")
	}
	// Mutating the returned schema doesn't change the op.
	d.InputSchema[0] = 'X'
	if commentCreate.Definition().InputSchema[0] != '{' {
		t.Error("Definition returns shared bytes")
	}
	if got := thingList.Definition().InputSchema; !strings.Contains(string(got), `"maxLength":4096`) || !strings.Contains(string(got), "next value of the previous page") {
		t.Errorf("page input schema: %s", got)
	}
}

func TestLimit(t *testing.T) {
	for _, tt := range []struct{ in, def, maxLimit, want int }{{0, 50, 100, 50}, {-3, 50, 100, 50}, {7, 50, 100, 7}, {500, 50, 100, 100}, {0, 0, 10, 1}} {
		if got := kit.Limit(tt.in, tt.def, tt.maxLimit); got != tt.want {
			t.Errorf("Limit(%d,%d,%d) = %d, want %d", tt.in, tt.def, tt.maxLimit, got, tt.want)
		}
	}
}
