package authn

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"viakelso.com/kelso/api/openapi"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// The gateway's request hash is the one api/testvectors/stepup.json pins (and sdk/go computes).
func TestStepUpRequestHashVectors(t *testing.T) {
	b, err := os.ReadFile("../../../api/testvectors/stepup.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Vectors []struct {
			Name            string            `json:"name"`
			Workspace       string            `json:"workspace"`
			Method          string            `json:"method"`
			Route           string            `json:"route"`
			Params          map[string]string `json:"params"`
			Body            json.RawMessage   `json:"body"`
			ExpectedVersion *string           `json:"expected_version"`
			JCS             string            `json:"jcs"`
			RequestHash     string            `json:"request_hash"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(b, &f); err != nil || len(f.Vectors) < 6 {
		t.Fatalf("vectors: %v", err)
	}
	for _, v := range f.Vectors {
		req := core.StepUpRequest{Workspace: v.Workspace, Method: v.Method, Route: v.Route, Params: v.Params, Body: v.Body, ExpectedVersion: v.ExpectedVersion}
		c, err := canonicalRequest(req)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if string(c) != v.JCS {
			t.Fatalf("%s: jcs\n got %s\nwant %s", v.Name, c, v.JCS)
		}
		h, err := StepUpRequestHash(req)
		if err != nil || base64.RawURLEncoding.EncodeToString(h[:]) != v.RequestHash || h != sha256.Sum256([]byte(v.JCS)) {
			t.Fatalf("%s: hash %x %v", v.Name, h, err)
		}
	}
}

// Every operation that takes the Kelso-Step-Up header has x-kelso-step-up metadata, and no other does.
func TestEveryStepUpRouteHasMetadata(t *testing.T) {
	routes, err := stepUpRoutes()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for op, takes := range takesStepUp(t, openapi.Spec) {
		if _, has := routes[op]; takes != has {
			t.Errorf("%s: Kelso-Step-Up %v, x-kelso-step-up %v", op, takes, has)
		}
		if takes {
			n++
		}
	}
	if n < 10 || len(routes) != n {
		t.Fatalf("%d step-up routes, %d with metadata", n, len(routes))
	}
	if _, err := parseStepUpRoutes([]byte("paths:\n  /v1/x/{a}:\n    post:\n      x-kelso-step-up: {summary: \"X {b}\"}\n")); err == nil {
		t.Fatal("a template naming an unknown parameter was accepted")
	}
}

// takesStepUp says for each operation of an OpenAPI document ("POST /v1/x") whether it takes the Kelso-Step-Up header, on
// its own or with every operation of its path.
func takesStepUp(t *testing.T, spec []byte) map[string]bool {
	t.Helper()
	type params []struct {
		Ref string `yaml:"$ref"`
	}
	has := func(ps params) bool {
		for _, p := range ps {
			if p.Ref == "#/components/parameters/StepUpHeader" {
				return true
			}
		}
		return false
	}
	var doc struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(spec, &doc); err != nil {
		t.Fatal(err)
	}
	decode := func(where string, n yaml.Node, into any) {
		if err := n.Decode(into); err != nil {
			t.Fatalf("%s: %v", where, err)
		}
	}
	ops := map[string]bool{}
	for route, item := range doc.Paths {
		var shared params
		if n, ok := item["parameters"]; ok {
			decode(route, n, &shared)
		}
		for key, n := range item {
			switch key {
			case "parameters":
			case "get", "put", "post", "delete", "options", "head", "patch", "trace":
				var op struct {
					Parameters params `yaml:"parameters"`
				}
				decode(key+" "+route, n, &op)
				ops[strings.ToUpper(key)+" "+route] = has(shared) || has(op.Parameters)
			default:
				t.Errorf("%s: %q is neither a method nor parameters; does it matter for the step-up?", route, key)
			}
		}
	}
	return ops
}

// A header that stands at the path counts for each of its operations, so none slips past
// TestEveryStepUpRouteHasMetadata.
func TestStepUpHeaderAtThePath(t *testing.T) {
	got := takesStepUp(t, []byte(`paths:
  /v1/shared:
    parameters: [{$ref: "#/components/parameters/Limit"}, {$ref: "#/components/parameters/StepUpHeader"}]
    get: {summary: x}
    post: {parameters: [{$ref: "#/components/parameters/Limit"}]}
  /v1/own:
    parameters: [{$ref: "#/components/parameters/Limit"}]
    get: {summary: x}
    delete: {parameters: [{$ref: "#/components/parameters/StepUpHeader"}]}
`))
	want := map[string]bool{"GET /v1/shared": true, "POST /v1/shared": true, "GET /v1/own": false, "DELETE /v1/own": true}
	if !maps.Equal(got, want) {
		t.Fatalf("%v, want %v", got, want)
	}
}

// The summary comes from the route metadata and the request only; whatever the request carries is quoted with
// control, bidi and zero-width characters escaped, so it can't pass for gateway text.
func TestStepUpSummary(t *testing.T) {
	req := core.StepUpRequest{Method: "POST", Route: "/v1/admin/connections/{connection}/credentials",
		Params: map[string]string{"connection": "con_\u202egnp.exe"},
		Body:   json.RawMessage(`{"broker":"brk_b","slot":"default\u200b","op":"put","sealed":"AAAA","extra":"not shown"}`)}
	got, _, err := describe(req)
	if err != nil {
		t.Fatal(err)
	}
	want := "Put a credential on connection \"con_\\u202egnp.exe\" (broker: \"brk_b\", slot: \"default\\u200b\", op: \"put\")"
	if got != want {
		t.Fatalf("summary\n got %s\nwant %s", got, want)
	}
	ver := `"v7"`
	got, _, _ = describe(core.StepUpRequest{Method: "DELETE", Route: "/v1/me/passkeys/{passkey}",
		Params: map[string]string{"passkey": "pk_x"}, ExpectedVersion: &ver})
	if got != `Remove passkey "pk_x", if still at version "v7"` {
		t.Fatalf("summary %s", got)
	}
	odd := "\"v7\" \u202e"
	got, _, _ = describe(core.StepUpRequest{Method: "DELETE", Route: "/v1/me/passkeys/{passkey}",
		Params: map[string]string{"passkey": "pk_x"}, ExpectedVersion: &odd})
	if got != `Remove passkey "pk_x", if still at version "\"v7\" \u202e"` {
		t.Fatalf("summary %s", got)
	}
	got, _, _ = describe(core.StepUpRequest{Method: "POST", Route: "/v1/audit/entries/{seq}/erase",
		Params: map[string]string{"seq": "7"}, Body: json.RawMessage(`{"reason":"` + strings.Repeat("x", 200) + `"}`)})
	if !strings.HasPrefix(got, `Erase audit entry "7" (reason: "xxxx`) || !strings.Contains(got, "…") || len([]rune(got)) > maxSummaryLen {
		t.Fatalf("summary %s", got)
	}
	got, _, _ = describe(core.StepUpRequest{Method: "POST", Route: "/v1/device-authorizations/{user_code}/decision",
		Params: map[string]string{"user_code": "ABCD"}, Body: json.RawMessage(`{"verdict":"approve","device_name":["a",1]}`)})
	if got != `Decide device authorization "ABCD" (verdict: "approve", device_name: 2, listed below)` {
		t.Fatalf("summary %s", got)
	}
	// A dotted field shows each value of an object whole: every limit of the workspace settings, none cut.
	got, _, _ = describe(core.StepUpRequest{Method: "POST", Route: "/v1/admin/workspace-settings",
		Body: json.RawMessage(`{"limits":{"watches_per_principal":1000,"watches_per_workspace":20000,` +
			`"subscriptions_per_principal":0,"subscriptions_per_workspace":900}}`)})
	if got != `Change the workspace's settings (limits.watches_per_principal: 1000, limits.watches_per_workspace: 20000, `+
		`limits.subscriptions_per_principal: 0, limits.subscriptions_per_workspace: 900)` {
		t.Fatalf("summary %s", got)
	}
	_, _, err = describe(core.StepUpRequest{Method: "GET", Route: "/v1/me"})
	if kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("a route without a step-up: %v", err)
	}
}

func TestLimitKey(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"192.0.2.7", "192.0.2.7"},
		{"192.0.2.7:51234", "192.0.2.7"},
		{" 192.0.2.7 ", "192.0.2.7"},
		{"[2001:db8::1]:443", "2001:db8::"},
		{"2001:db8::ffff:1", "2001:db8::"},
		{"fe80::1%eth0", "fe80::"},
		{"::ffff:192.0.2.7", "192.0.2.7"},
		{"step-up:usr_x", "step-up:usr_x"},
	} {
		if got, ok := limitKey(tc.in); !ok || got != tc.want {
			t.Errorf("limitKey(%q) = %q %v, want %q", tc.in, got, ok, tc.want)
		}
	}
	for _, bad := range []string{"", "localhost", "step-up:", "hand-off:", "not an address"} {
		if _, ok := limitKey(bad); ok {
			t.Errorf("limitKey(%q) accepted", bad)
		}
	}
}

// A step-up summary never lists a write-only field of its route, one inside it, nor an object holding one: the route
// table refuses it. The same name at another position is a plain field.
func TestStepUpFieldsRefuseWriteOnly(t *testing.T) {
	spec := func(fields string) []byte {
		return []byte(`paths:
  /v1/x/{id}:
    put:
      x-kelso-step-up: { summary: "Change {id}", fields: [` + fields + `] }
      requestBody:
        content:
          application/json:
            schema: { $ref: "#/components/schemas/X" }
components:
  schemas:
    X:
      properties:
        name: {type: string}
        secret: {type: string}
        auth: {type: object, properties: {kind: {type: string}, secret: {type: string, writeOnly: true}}}
        list: {type: array, items: {type: object, properties: {key: {type: string, writeOnly: true}, n: {type: string}}}}
`)
	}
	if _, err := parseStepUpRoutes(spec("name, secret, auth.kind, list.n")); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"auth.secret", "auth", "auth.secret.inner", "list", "list.key"} {
		if _, err := parseStepUpRoutes(spec(f)); err == nil || !strings.Contains(err.Error(), "write-only") {
			t.Errorf("fields [%s]: %v", f, err)
		}
	}
}

// bindPaths digests the values at the given paths only, through objects and array items, and keeps every other
// value, a key of the same name included.
func TestBindWriteOnlyPaths(t *testing.T) {
	body := []byte(`{"a":{"key":"s1","other":"x"},"key":"plain","l":[{"key":"s2"},{"n":1},"text"],"m":null}`)
	got, err := bindWriteOnly(body, [][]string{{"a", "key"}, {"l", "*", "key"}, {"missing", "key"}, {"m", "key"}})
	if err != nil {
		t.Fatal(err)
	}
	s := string(got)
	for _, v := range []string{`"s1"`, `"s2"`} {
		if strings.Contains(s, v) {
			t.Fatalf("%s kept: %s", v, s)
		}
	}
	for _, v := range []string{`"key":"plain"`, `"other":"x"`, `{"n":1}`, `"text"`, `"m":null`} {
		if !strings.Contains(s, v) {
			t.Fatalf("%s lost: %s", v, s)
		}
	}
	if same, err := bindWriteOnly(body, nil); err != nil || string(same) != string(body) {
		t.Fatalf("no paths: %s %v", same, err)
	}
}

// A field that carries a list (scopes, grants, redirect URIs, connections, resources, users, rules) is never cut: the
// summary counts it and the details list every item whole, one line each, and a scalar too long for the summary is cut
// there and shown whole in the details. What is shown is what the hash covers.
func TestStepUpFieldsShownWhole(t *testing.T) {
	scopes := []string{}
	for i := range 12 {
		scopes = append(scopes, "https://www.googleapis.com/auth/scope-number-"+strconv.Itoa(i)+".readonly")
	}
	body, _ := json.Marshal(map[string]any{"scopes": scopes, "variant": "web", "slot": "default"})
	summary, lines, err := describe(core.StepUpRequest{Method: "POST", Route: "/v1/admin/connections/{connection}/oauth",
		Params: map[string]string{"connection": "con_x"}, Body: body})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(summary, "scopes: 12, listed below") || strings.Contains(summary, "googleapis") {
		t.Fatalf("summary %s", summary)
	}
	for _, sc := range scopes {
		if !slices.Contains(lines, "scopes: "+sc) {
			t.Fatalf("scope %s isn't listed whole: %q", sc, lines)
		}
	}
	// Items that aren't strings are shown as canonical JSON, whole.
	_, lines, _ = describe(core.StepUpRequest{Method: "PUT", Route: "/v1/connections/{connection}/policy",
		Params: map[string]string{"connection": "con_x"},
		Body:   json.RawMessage(`{"rules":[{"id":"r1","allow":{"ops":["` + strings.Repeat("a", 120) + `"]}}]}`)})
	if len(lines) != 1 || !strings.HasPrefix(lines[0], `rules: {"allow":{"ops":["aaa`) || !strings.HasSuffix(lines[0], `"]},"id":"r1"}`) {
		t.Fatalf("rules %q", lines)
	}
	// A long scalar: cut in the summary, whole in the details.
	long := "https://" + strings.Repeat("x", 150) + ".example/cb"
	b2, _ := json.Marshal(map[string]any{"verdict": "approve", "client_id": "app_x", "redirect_uri": long})
	summary, lines, _ = describe(core.StepUpRequest{Method: "POST", Route: "/v1/auth/authorize/decision", Body: b2})
	if !strings.Contains(summary, "…") || !slices.Contains(lines, "redirect_uri, in full: "+long) {
		t.Fatalf("summary %s, lines %q", summary, lines)
	}
	// Positions are shown as a person counts them, with what the request says.
	_, lines, _ = describe(core.StepUpRequest{Method: "POST", Route: "/v1/admin/change-sets/{id}/undo",
		Params: map[string]string{"id": "chs_x"}, Body: json.RawMessage(`{"items":[0,2]}`)})
	if want := []string{"items: number 1 (0 in the request, which counts from 0)", "items: number 3 (2 in the request, which counts from 0)"}; !slices.Equal(lines, want) {
		t.Fatalf("positions %q", lines)
	}
	// An empty list is shown as such, with no lines.
	summary, lines, _ = describe(core.StepUpRequest{Method: "POST", Route: "/v1/admin/connections/{connection}/oauth",
		Params: map[string]string{"connection": "con_x"}, Body: json.RawMessage(`{"scopes":[]}`)})
	if !strings.Contains(summary, "scopes: none") || len(lines) != 0 {
		t.Fatalf("empty: %s %q", summary, lines)
	}
}

// A step-up body holds only its route's own properties, each spelled exactly: any other top-level key (a case- or
// Unicode-folded spelling that encoding/json would still decode into a property, or one the route doesn't take) is
// refused before a step-up is offered (StepUpBind). Checked for every step-up route.
func TestStepUpBodyKeysExact(t *testing.T) {
	routes, err := stepUpRoutes()
	if err != nil {
		t.Fatal(err)
	}
	props, err := bodyProperties()
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for key := range routes {
		shape, ok := props[key]
		if !ok || shape.Open || len(shape.Names) == 0 {
			continue
		}
		method, route, _ := strings.Cut(key, " ")
		params := map[string]string{}
		for _, m := range routeParam.FindAllStringSubmatch(route, -1) {
			params[m[1]] = "x"
		}
		req := func(body string) core.StepUpRequest {
			return core.StepUpRequest{Workspace: "wsp_x", Method: method, Route: route, Params: params, Body: json.RawMessage(body)}
		}
		name := shape.Names[0]
		folded := strings.ToUpper(name[:1]) + name[1:]
		if strings.HasPrefix(name, "s") {
			folded = "ſ" + name[1:]
		}
		for _, bad := range []string{`{"` + folded + `":1}`, `{"no_such_property_here":1}`} {
			if err := exactBody(req(bad)); kelso.CodeOf(err) != problem.InvalidInput {
				t.Errorf("%s: body %s: %v", key, bad, err)
			}
		}
		checked++
	}
	if checked < 20 {
		t.Fatalf("only %d step-up routes checked", checked)
	}
}

// A step-up shows every property its body gives, not only the route's summary fields: an app's jwks, jwks_url and
// level, a connection's ceiling, an identity provider's skew and offline access, the team's default invite lifetime.
// Checked for every property of every step-up route; a write-only value is named, never shown.
func TestStepUpShowsEveryProperty(t *testing.T) {
	routes, err := stepUpRoutes()
	if err != nil {
		t.Fatal(err)
	}
	props, err := bodyProperties()
	if err != nil {
		t.Fatal(err)
	}
	wo, err := writeOnlyPaths()
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for key, r := range routes {
		shape, ok := props[key]
		if !ok || shape.Open {
			continue
		}
		method, route, _ := strings.Cut(key, " ")
		params := map[string]string{}
		for _, m := range routeParam.FindAllStringSubmatch(route, -1) {
			params[m[1]] = "x"
		}
		for _, name := range shape.Names {
			if slices.Contains(r.Fields, name) {
				continue
			}
			probe := "probe-value-" + name
			body, _ := json.Marshal(map[string]any{name: probe})
			summary, lines, err := describe(core.StepUpRequest{Method: method, Route: route, Params: params, Body: body})
			if err != nil {
				t.Fatalf("%s %s: %v", key, name, err)
			}
			all := summary + "\n" + strings.Join(lines, "\n")
			if slices.Contains(r.Opaque, name) {
				// Delta review, decision 2: a protocol value (a digest, a challenge, a sealed blob) is named, bound by
				// the hash, not spelled out in the lines (the request carries it).
				if strings.Contains(all, probe) || !slices.Contains(lines, opaqueLine(name)) {
					t.Fatalf("%s: opaque %s: %q", key, name, all)
				}
			} else if slices.ContainsFunc(wo[key], func(p []string) bool { return slices.Equal(p, []string{name}) }) {
				if strings.Contains(all, probe) || !slices.Contains(lines, name+": "+secretShown) {
					t.Fatalf("%s: write-only %s: %q", key, name, all)
				}
			} else if !slices.Contains(lines, name+": "+probe) {
				t.Fatalf("%s: %s isn't shown: %q", key, name, all)
			}
			checked++
		}
	}
	if checked < 30 {
		t.Fatalf("checked %d properties", checked)
	}

	// The cases above, as their routes take them.
	cases := []struct {
		method, route, body string
		want                []string
	}{
		{"PATCH", "/v1/admin/apps/{app}", `{"jwks_url":"https://keys.example/jwks","level":"admin","jwks":{"keys":[{"kid":"k1"}]}}`,
			[]string{"jwks_url: https://keys.example/jwks", "level: admin", `jwks: {"keys":[{"kid":"k1"}]}`}},
		{"POST", "/v1/admin/connections", `{"label":"gh","connector":"github","ceiling":{"write":"allow"}}`,
			[]string{`ceiling: {"write":"allow"}`}},
		{"PUT", "/v1/admin/identity-providers/{idp}", `{"issuer":"https://idp.example","skew_seconds":3600,"offline_access":true}`,
			[]string{"skew_seconds: 3600", "offline_access: true"}},
		{"PUT", "/v1/admin/settings/team", `{"two_person":false,"invite_ttl_default":"720h"}`,
			[]string{"invite_ttl_default: 720h"}},
		{"POST", "/v1/admin/workspace-settings", `{"limits":{"watches_per_principal":5,"other":{"a":1}}}`,
			[]string{`limits.other: {"a":1}`}},
	}
	for _, c := range cases {
		params := map[string]string{}
		for _, m := range routeParam.FindAllStringSubmatch(c.route, -1) {
			params[m[1]] = "x"
		}
		_, lines, err := describe(core.StepUpRequest{Method: c.method, Route: c.route, Params: params, Body: json.RawMessage(c.body)})
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range c.want {
			if !slices.Contains(lines, w) {
				t.Fatalf("%s %s: no %q in %q", c.method, c.route, w, lines)
			}
		}
	}
}

// Details too long to show are refused with their size, not advice to split a change that may be
// one whole document.
func TestWithDetailsRefusesWithTheSize(t *testing.T) {
	_, err := withDetails("s", []string{strings.Repeat("a", maxDetailsLen+1)})
	if kelso.CodeOf(err) != problem.InvalidInput || !strings.Contains(err.Error(), "65 KiB, more than the 64 KiB") ||
		strings.Contains(err.Error(), "smaller") {
		t.Fatalf("%v", err)
	}
}

// Delta review, decision 2: the routes that carry protocol values name them opaque, and an opaque name is a body
// property its route takes, never one of its summary fields.
func TestStepUpOpaqueValues(t *testing.T) {
	routes, err := stepUpRoutes()
	if err != nil {
		t.Fatal(err)
	}
	opaque := map[string][]string{
		"POST /v1/admin/connections/{connection}/refresh":     {"confirmation", "plan"},
		"POST /v1/admin/connections":                          {"confirmation"},
		"POST /v1/admin/connections/{connection}/adopt":       {"record"},
		"POST /v1/admin/connections/{connection}/credentials": {"sealed", "number"},
		"POST /v1/me/passkeys":                                {"challenge_id", "credential"},
		"POST /v1/auth/authorize/decision":                    {"code_challenge", "dpop_jkt", "kelso_ticket", "state"},
	}
	// Every route, so no value is hidden from the person without this list changing with it.
	for key, r := range routes {
		if !slices.Equal(r.Opaque, opaque[key]) {
			t.Errorf("%s: opaque %q, want %q", key, r.Opaque, opaque[key])
		}
	}
	for key := range opaque {
		if _, ok := routes[key]; !ok {
			t.Errorf("%s: not a step-up route", key)
		}
	}
	for _, spec := range []string{
		"paths:\n  /x:\n    post:\n      x-kelso-step-up: { summary: x, fields: [a], opaque: [a] }\n      requestBody: { content: { application/json: { schema: { type: object, properties: { a: { type: string } } } } } }\n",
		"paths:\n  /x:\n    post:\n      x-kelso-step-up: { summary: x, opaque: [b] }\n      requestBody: { content: { application/json: { schema: { type: object, properties: { a: { type: string } } } } } }\n",
	} {
		if _, err := parseStepUpRoutes([]byte(spec)); err == nil {
			t.Errorf("accepted: %s", spec)
		}
	}
}

// A protocol value isn't a secret, and the hand-off page shows the request with it, so its line never says it is "not
// shown"; a write-only value's still does, as only its digest is in the bound request.
func TestStepUpOpaqueValueWording(t *testing.T) {
	if strings.Contains(opaqueShown, "not shown") || !strings.Contains(opaqueShown, "not a secret") {
		t.Fatalf("opaque: %q", opaqueShown)
	}
	for _, name := range []string{"sealed", "number", "plan"} {
		line := opaqueLine(name)
		if !strings.HasPrefix(line, name+": ") || !strings.HasSuffix(line, "bound as the request sends it") || strings.Contains(line, "not shown") {
			t.Errorf("%s: %q", name, line)
		}
	}
	// Who stores a first token reads what it is, not that it is a protocol value.
	if strings.Contains(opaqueLine("sealed")+opaqueLine("number"), "protocol value") {
		t.Errorf("%q, %q", opaqueLine("sealed"), opaqueLine("number"))
	}
	if !strings.Contains(secretShown, "not shown") {
		t.Fatalf("write-only: %q", secretShown)
	}
}

// 35 The setting: what an app's registration or change grants for client approvals is in its step-up statement:
// signed_approval_decisions and approval_max_age in the summary, approvals:decide and approvals:read_all among the
// scopes; none of them is opaque.
func TestAppStepUpShowsClientApprovals(t *testing.T) {
	body := json.RawMessage(`{"scopes":["approvals:decide","approvals:read_all"],"signed_approval_decisions":true,"approval_max_age":900}`)
	for _, r := range []struct{ method, route string }{{"POST", "/v1/admin/apps"}, {"PATCH", "/v1/admin/apps/{app}"}} {
		summary, lines, err := describe(core.StepUpRequest{Method: r.method, Route: r.route, Params: map[string]string{"app": "app_x"}, Body: body})
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range []string{"signed_approval_decisions: true", "approval_max_age: 900"} {
			if !strings.Contains(summary, w) {
				t.Errorf("%s %s: no %q in %q", r.method, r.route, w, summary)
			}
		}
		for _, w := range []string{"scopes: " + core.ScopeApprovalsDecide, "scopes: " + core.ScopeApprovalsReadAll} {
			if !slices.Contains(lines, w) {
				t.Errorf("%s %s: no %q in %q", r.method, r.route, w, lines)
			}
		}
		if strings.Contains(strings.Join(lines, "\n"), opaqueShown) {
			t.Errorf("%s %s: a client-approval field is opaque: %q", r.method, r.route, lines)
		}
	}
}
