package openapi

import (
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"viakelso.com/kelso/api/problem"
)

type doc struct {
	OpenAPI    string                    `yaml:"openapi"`
	Paths      map[string]map[string]any `yaml:"paths"`
	Components struct {
		Schemas map[string]struct {
			Enum []string `yaml:"enum"`
		} `yaml:"schemas"`
	} `yaml:"components"`
}

func load(t *testing.T) doc {
	t.Helper()
	var d doc
	if err := yaml.Unmarshal(Spec, &d); err != nil {
		t.Fatalf("parse spec: %v", err)
	}
	return d
}

// The ErrorCode enum is the api/problem registry, exactly.
func TestErrorCodesMatchRegistry(t *testing.T) {
	d := load(t)
	got := slices.Clone(d.Components.Schemas["ErrorCode"].Enum)
	var want []string
	for _, c := range problem.Codes() {
		want = append(want, string(c))
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("ErrorCode enum differs from api/problem\n spec: %v\n  reg: %v", got, want)
	}
}

// Every operation has an operationId and a stability marker; design :verb routes are spelled /verb.
func TestOperations(t *testing.T) {
	d := load(t)
	if d.OpenAPI != "3.1.0" {
		t.Fatalf("openapi = %q", d.OpenAPI)
	}
	ids := map[string]string{}
	for path, item := range d.Paths {
		if strings.Contains(path, ":") {
			t.Errorf("%s: use /verb, not :verb (Go ServeMux matches whole segments)", path)
		}
		health := path == "/healthz" || path == "/readyz" // outside /v1, like Kubernetes probes expect
		// The upstream callback is outside /v1 like /oauth/callback (ADR-0027 §2.4).
		health = health || path == "/auth/upstream/callback"
		// ADR-0027 §8: a provider's deprovisioning events, outside /v1 beside the callback.
		health = health || path == "/auth/upstream/events/{idp}"
		if !strings.HasPrefix(path, "/v1/") && !strings.HasPrefix(path, "/oauth") && !strings.HasPrefix(path, "/.well-known/") && !health {
			t.Errorf("%s: unexpected path prefix", path)
		}
		for method, raw := range item {
			op, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			id, _ := op["operationId"].(string)
			if id == "" {
				t.Errorf("%s %s: no operationId", method, path)
				continue
			}
			if prev, dup := ids[id]; dup {
				t.Errorf("operationId %s used by %s and %s", id, prev, path)
			}
			ids[id] = path
			if _, ok := op["x-kelso-stability"]; !ok {
				t.Errorf("%s: no x-kelso-stability", id)
			}
		}
	}
	for _, p := range []string{"/oauth/callback", "/v1/admin/brokers/{broker}/approve", "/v1/admin/connections/{connection}/adopt",
		"/v1/admin/connections/{connection}/disable", "/v1/admin/connections/{connection}/remove", "/v1/connections/{connection}/ops/{op}"} {
		if _, ok := d.Paths[p]; !ok {
			t.Errorf("missing route %s", p)
		}
	}
}

// WriteOnlyPaths gives each operation the places in its JSON request body that the schema marks writeOnly: by
// position, never by a bare name, so a free-form object (a personal policy's rules, a watch's args) keeps a url or a
// token key as it is.
func TestWriteOnlyPaths(t *testing.T) {
	got, err := WriteOnlyPaths(Spec)
	if err != nil {
		t.Fatal(err)
	}
	for route, want := range map[string][][]string{
		"PUT /v1/admin/identity-providers/{idp}": {{"client_key"}, {"client_secret"}, {"events_secret"}},
		"PUT /v1/admin/settings/confirmations":   {{"acknowledged"}},
		"POST /v1/me/notifications/destinations": {{"ntfy", "token"}, {"ntfy", "topic"}, {"telegram", "bot_token"},
			{"webhook", "secret"}, {"webhook", "url"}},
		"POST /v1/auth/enrol/options": {{"enrol_code"}},
	} {
		if !slices.EqualFunc(got[route], want, slices.Equal) {
			t.Errorf("%s: %q, want %q", route, got[route], want)
		}
	}
	for _, route := range []string{"PUT /v1/connections/{connection}/policy", "POST /v1/admin/policies", "POST /v1/watches"} {
		if p, ok := got[route]; ok {
			t.Errorf("%s has write-only paths %q", route, p)
		}
	}
}

// A request body WriteOnlyPaths can't read by position is refused, not skipped: one given as a $ref, and a writeOnly
// property in a media type other than JSON (a step-up hashes JSON bodies only, so the mark would bind nothing).
func TestWriteOnlyPathsRefuseUnreadBodies(t *testing.T) {
	doc := func(body string) []byte {
		return []byte("paths:\n  /x:\n    post:\n      requestBody:\n" + body +
			"components:\n  schemas:\n    Secret: {type: string, writeOnly: true}\n" +
			"    Form: {type: object, properties: {code: {$ref: \"#/components/schemas/Secret\"}}}\n" +
			"    Plain: {type: object, properties: {code: {type: string}}}\n" +
			"  requestBodies:\n    Body: {content: {application/json: {schema: {type: object}}}}\n")
	}
	for _, body := range []string{
		"        $ref: \"#/components/requestBodies/Body\"\n",
		"        content:\n          application/x-www-form-urlencoded:\n            schema: {$ref: \"#/components/schemas/Form\"}\n",
		"        content:\n          multipart/form-data:\n            schema: {properties: {f: {writeOnly: true}}}\n",
	} {
		if got, err := WriteOnlyPaths(doc(body)); err == nil {
			t.Errorf("%s accepted: %q", body, got)
		}
	}
	plainForm := "        content:\n          application/x-www-form-urlencoded:\n            schema: {$ref: \"#/components/schemas/Plain\"}\n" +
		"          application/json:\n            schema: {$ref: \"#/components/schemas/Form\"}\n"
	if got, err := WriteOnlyPaths(doc(plainForm)); err != nil || !slices.EqualFunc(got["POST /x"], [][]string{{"code"}}, slices.Equal) {
		t.Errorf("a form without writeOnly beside JSON: %q %v", got, err)
	}
}

// WriteOnlyPaths follows $ref, allOf and array items, and refuses a write-only value it can't place: under
// additionalProperties or patternProperties, one member of an anyOf or oneOf, inside a recursive schema, the whole
// body, and a $ref it can't resolve.
func TestWriteOnlyPathsResolve(t *testing.T) {
	doc := func(body string) []byte {
		return []byte("paths:\n  /x:\n    post:\n      requestBody:\n        content:\n          application/json:\n" +
			"            schema: " + body + "\n" +
			"components:\n  schemas:\n    Secret: {type: string, writeOnly: true}\n    Plain: {type: string}\n" +
			"    Wrap: {allOf: [{$ref: \"#/components/schemas/Secret\"}]}\n" +
			"    Holder: {type: object, properties: {key: {$ref: \"#/components/schemas/Secret\"}}}\n" +
			"    Tree: {type: object, properties: {key: {$ref: \"#/components/schemas/Secret\"}, kids: {type: array, items: {$ref: \"#/components/schemas/Tree\"}}}}\n" +
			"    Loop: {type: object, properties: {name: {type: string}, next: {$ref: \"#/components/schemas/Loop\"}}}\n")
	}
	for body, want := range map[string][][]string{
		`{properties: {key: {$ref: "#/components/schemas/Secret"}, name: {$ref: "#/components/schemas/Plain"}}}`: {{"key"}},
		`{properties: {key: {allOf: [{$ref: "#/components/schemas/Plain"}, {writeOnly: true}]}}}`:                {{"key"}},
		`{properties: {key: {$ref: "#/components/schemas/Wrap"}}}`:                                               {{"key"}},
		`{properties: {a: {$ref: "#/components/schemas/Holder"}, l: {type: array, items: {$ref: "#/components/schemas/Holder"}}}}`: {
			{"a", "key"}, {"l", "*", "key"}},
		`{properties: {l: {type: array, items: {writeOnly: true}}}}`:                             {{"l", "*"}},
		`{allOf: [{$ref: "#/components/schemas/Holder"}, {properties: {b: {writeOnly: true}}}]}`: {{"b"}, {"key"}},
		`{properties: {free: {type: object, additionalProperties: true}, url: {type: string}}}`:  nil,
		`{$ref: "#/components/schemas/Loop"}`:                                                    nil,
	} {
		got, err := WriteOnlyPaths(doc(body))
		if err != nil || !slices.EqualFunc(got["POST /x"], want, slices.Equal) {
			t.Errorf("%s: %q %v, want %q", body, got["POST /x"], err, want)
		}
	}
	for _, body := range []string{
		`{properties: {key: {$ref: "#/components/schemas/Missing"}}}`,
		`{properties: {key: {$ref: "other.yaml#/Secret"}}}`,
		`{properties: {m: {type: object, additionalProperties: {$ref: "#/components/schemas/Secret"}}}}`,
		`{properties: {m: {type: object, patternProperties: {"^x": {writeOnly: true}}}}}`,
		`{properties: {k: {oneOf: [{$ref: "#/components/schemas/Secret"}, {type: integer}]}}}`,
		`{properties: {k: {type: string, readOnly: true, writeOnly: true}}}`,
		`{$ref: "#/components/schemas/Tree"}`,
		`{$ref: "#/components/schemas/Secret"}`,
	} {
		if got, err := WriteOnlyPaths(doc(body)); err == nil {
			t.Errorf("%s accepted: %q", body, got)
		}
	}
}

// Operations reads every operation with its CLI command, scopes and workspace class, and refuses a malformed
// x-kelso-scopes or x-kelso-workspace.
func TestOperationsExtensions(t *testing.T) {
	ops, err := Operations(Spec)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]Operation{}
	for _, o := range ops {
		byID[o.ID] = o
	}
	if o := byID["listUsers"]; o.Method != "GET" || o.Route != "/v1/admin/users" || o.CLI != "kelso team list" ||
		!slices.Equal(o.Scopes, []string{"admin:users"}) {
		t.Errorf("listUsers = %+v", o)
	}
	if o := byID["getDiscovery"]; o.ID == "" || o.HasScopes || len(o.Scopes) != 0 {
		t.Errorf("getDiscovery = %+v", o)
	}
	if o := byID["getMe"]; !o.HasScopes || len(o.Scopes) != 0 {
		t.Errorf("getMe = %+v", o)
	}
	for _, bad := range []string{"[a, a]", `[""]`, `["a b"]`, "a", "{a: b}"} {
		spec := "paths:\n  /v1/x:\n    get:\n      operationId: x\n      x-kelso-scopes: " + bad + "\n"
		if _, err := Operations([]byte(spec)); err == nil {
			t.Errorf("x-kelso-scopes: %s was accepted", bad)
		}
	}
	if o := byID["oauthToken"]; o.Workspace != WorkspaceCredential {
		t.Errorf("oauthToken = %+v", o)
	}
	for _, bad := range []string{"every", `""`, "[home]", "{a: b}", "Home"} {
		spec := "paths:\n  /v1/x:\n    get:\n      operationId: x\n      x-kelso-workspace: " + bad + "\n"
		if _, err := Operations([]byte(spec)); err == nil {
			t.Errorf("x-kelso-workspace: %s was accepted", bad)
		}
	}
}

// Operations skips no operation: what it can't read is refused, and an alias is followed.
func TestOperationsSkipsNone(t *testing.T) {
	for name, spec := range map[string]string{
		"no paths":                   "openapi: 3.1.0\n",
		"empty paths":                "paths: {}\n",
		"a path item not a mapping":  "paths:\n  /v1/x: 1\n",
		"an operation not a mapping": "paths:\n  /v1/x:\n    get: 1\n",
		"a path item by $ref":        "paths:\n  /v1/x:\n    $ref: '#/x'\n",
		"an unknown path item key":   "paths:\n  /v1/x:\n    gett: {operationId: x}\n",
		"no operationId":             "paths:\n  /v1/x:\n    get: {summary: x}\n",
	} {
		if _, err := Operations([]byte(spec)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	spec := "x-scopes: &s [a, b]\nx-op: &op {operationId: y, x-kelso-scopes: [c]}\n" +
		"paths:\n  /v1/x:\n    summary: x\n    x-note: y\n    get: {operationId: x, x-kelso-scopes: *s}\n    put: *op\n"
	ops, err := Operations([]byte(spec))
	if err != nil || len(ops) != 2 || ops[0].ID != "x" || !slices.Equal(ops[0].Scopes, []string{"a", "b"}) ||
		ops[1].ID != "y" || ops[1].Method != "PUT" || !slices.Equal(ops[1].Scopes, []string{"c"}) {
		t.Fatalf("aliases: %+v %v", ops, err)
	}
}

// BodyProperties names the top-level properties of each operation's JSON request body, so a step-up refuses any
// other key; a body that takes keys of its own (additionalProperties, a union) is open.
func TestBodyProperties(t *testing.T) {
	got, err := BodyProperties(Spec)
	if err != nil {
		t.Fatal(err)
	}
	refresh := got["POST /v1/admin/connections/{connection}/refresh"]
	if refresh.Open || !slices.Contains(refresh.Names, "plan") || !slices.Contains(refresh.Names, "confirmation") {
		t.Fatalf("refresh: %+v", refresh)
	}
	app := got["PATCH /v1/admin/apps/{app}"]
	for _, k := range []string{"scopes", "jwks_url", "level"} {
		if app.Open || !slices.Contains(app.Names, k) {
			t.Fatalf("apps patch lacks %s: %+v", k, app)
		}
	}
	doc := []byte(`openapi: 3.0.3
paths:
  /a:
    post:
      requestBody:
        content:
          application/json:
            schema:
              allOf:
                - $ref: "#/components/schemas/Base"
                - type: object
                  properties: {extra: {type: string}}
  /b:
    post:
      requestBody:
        content:
          application/json:
            schema: {type: object, additionalProperties: {type: string}}
components:
  schemas:
    Base: {type: object, properties: {name: {type: string}}}
`)
	got, err = BodyProperties(doc)
	if err != nil {
		t.Fatal(err)
	}
	if a := got["POST /a"]; a.Open || !slices.Equal(a.Names, []string{"extra", "name"}) {
		t.Fatalf("allOf: %+v", a)
	}
	if !got["POST /b"].Open {
		t.Fatalf("additionalProperties: %+v", got["POST /b"])
	}
}
