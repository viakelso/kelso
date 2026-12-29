package kelso

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"os"
	"slices"
	"testing"

	"viakelso.com/kelso/sdk/go/jcs"
)

var updateVectors = flag.Bool("update-vectors", false, "rewrite the shared vectors in api/testvectors")

const stepUpVectorFile = "../../api/testvectors/stepup.json"

type stepUpVector struct {
	Name            string            `json:"name"`
	Workspace       string            `json:"workspace"`
	Method          string            `json:"method"`
	Route           string            `json:"route"`
	Params          map[string]string `json:"params"`
	Body            json.RawMessage   `json:"body"`
	ExpectedVersion string            `json:"expected_version,omitempty"`
	JCS             string            `json:"jcs"`
	RequestHash     string            `json:"request_hash"`
}

type stepUpFile struct {
	Description string         `json:"description"`
	Vectors     []stepUpVector `json:"vectors"`
}

// vecWorkspace is the workspace of every vector (the hash binds the workspace).
const vecWorkspace = "wsp_wwwwwwwwwwwwwwwwwwwwwwwwww"

var stepUpInputs = []stepUpVector{
	{Name: "adopt", Workspace: vecWorkspace, Method: "POST", Route: "/v1/admin/connections/{connection}/adopt",
		Params: map[string]string{"connection": "con_aaaaaaaaaaaaaaaaaaaaaaaaaa"},
		Body:   json.RawMessage(`{"label":"github-org","scope":"shared","preset":"approve-writes"}`)},
	{Name: "credential-put-with-sealed", Workspace: vecWorkspace, Method: "POST", Route: "/v1/admin/connections/{connection}/credentials",
		Params: map[string]string{"connection": "con_aaaaaaaaaaaaaaaaaaaaaaaaaa"},
		Body: json.RawMessage(`{"broker":"brk_bbbbbbbbbbbbbbbbbbbbbbbbbb","slot":"default","op":"put",` +
			`"sealed":"3q2-7wABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0uLw"}`)},
	{Name: "no-body-with-if-match", Workspace: vecWorkspace, Method: "DELETE", Route: "/v1/admin/connections/{connection}",
		Params: map[string]string{"connection": "con_aaaaaaaaaaaaaaaaaaaaaaaaaa"}, Body: json.RawMessage(`null`),
		ExpectedVersion: `"v7"`},
	{Name: "numbers-unicode-nesting", Workspace: vecWorkspace, Method: "PUT", Route: "/v1/admin/policy/{version}",
		Params: map[string]string{"version": "pv_1", "dry_run": "true"},
		Body:   json.RawMessage(`{"z":[3,1.5,-0,1e2],"a":{"é":"café 😀","b":true,"n":null},"line":"a\nb\u001f"}`)},
	// A writeOnly property (client_secret) is bound by its digest: the jcs, which the gateway stores, holds
	// "sha256:" + base64url(SHA-256(JCS("s3cr3t-provider-client-secret"))), never the secret.
	{Name: "write-only-client-secret", Workspace: vecWorkspace, Method: "PUT", Route: "/v1/admin/identity-providers/{idp}",
		Params: map[string]string{"idp": "idp_aaaaaaaaaaaaaaaaaaaaaaaaaa"},
		Body: json.RawMessage(`{"issuer":"https://login.example.com","client_id":"kelso","client_auth":"client_secret_basic",` +
			`"client_secret":"s3cr3t-provider-client-secret"}`),
		ExpectedVersion: `"v3"`},
	// Write-only by position: the route's acknowledged (a boolean) is digested; a client_secret or an acknowledged
	// elsewhere, nested in an object, inside array items or as an object value, is kept as it is.
	{Name: "write-only-by-position", Workspace: vecWorkspace, Method: "PUT", Route: "/v1/admin/settings/confirmations",
		Params: map[string]string{},
		Body: json.RawMessage(`{"acknowledged":true,"plain":"kept","nested":{"client_secret":"n3sted","keep":1},` +
			`"list":[{"client_secret":"in-array"},{"acknowledged":false},"text"],` +
			`"client_secret":{"value":"obj3ct","kid":"k1"}}`)},
	// The notification destinations' secrets, nested: each write-only path of the route.
	{Name: "write-only-notification-destinations", Workspace: vecWorkspace, Method: "POST", Route: "/v1/me/notifications/destinations",
		Params: map[string]string{},
		Body: json.RawMessage(`{"kind":"webhook","webhook":{"url":"https://hooks.example.com/services/T0/B0/x1","secret":"whsec_s3cret"},` +
			`"ntfy":{"server":"https://ntfy.sh","topic":"t0p1c","token":"tk_ntfy"},"telegram":{"bot_token":"123:b0t","chat_id":"@chan"}}`)},
	// A free-form object keeps every key: a personal policy's rules matching args.url, with keys named like
	// write-only properties of other routes, are hashed, stored and shown as they are.
	{Name: "free-form-keys-kept", Workspace: vecWorkspace, Method: "PUT", Route: "/v1/connections/{connection}/policy",
		Params: map[string]string{"connection": "con_aaaaaaaaaaaaaaaaaaaaaaaaaa"},
		Body: json.RawMessage(`{"rules":[{"match":{"op":"http.request","args":{"url":"https://hooks.example.org/allowed",` +
			`"token":"t","code":"c","secret":"s","topic":"x"}},"verdict":"allow"}]}`),
		ExpectedVersion: `"pe_1"`},
}

func computeStepUp(t *testing.T, v stepUpVector) stepUpVector {
	t.Helper()
	var body any
	d := json.NewDecoder(bytes.NewReader(v.Body))
	if err := d.Decode(&body); err != nil {
		t.Fatal(err)
	}
	req := StepUpRequest{Workspace: v.Workspace, Method: v.Method, Route: v.Route, Params: v.Params, Body: body, ExpectedVersion: v.ExpectedVersion}
	h, err := StepUpRequestHash(req)
	if err != nil {
		t.Fatal(err)
	}
	// The bound body, computed here on its own: the value at each of the route's write-only paths replaced by its
	// digest.
	if body != nil {
		body = bindIndependently(t, body, []string{}, writeOnlyPaths[v.Method+" "+v.Route])
	}
	doc := map[string]any{"workspace": v.Workspace, "method": v.Method, "route": v.Route, "body": body, "expected_version": nil}
	params := map[string]any{}
	for k, p := range v.Params {
		params[k] = p
	}
	doc["params"] = params
	if v.ExpectedVersion != "" {
		doc["expected_version"] = v.ExpectedVersion
	}
	c, err := jcs.Canonical(doc)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(c)
	if got := base64.RawURLEncoding.EncodeToString(sum[:]); got != h {
		t.Fatalf("%s: hash of the canonical form %s != %s", v.Name, got, h)
	}
	v.JCS, v.RequestHash = string(c), h
	return v
}

// TestStepUpVectors pins the request_hash construction that the gateway recomputes server side; both
// sides test against api/testvectors/stepup.json.
func TestStepUpVectors(t *testing.T) {
	if *updateVectors {
		f := stepUpFile{Description: "Step-up request_hash (05 Step-up): base64url(SHA-256(JCS({workspace, method, route, " +
			"params, body, expected_version}))). workspace is the request's workspace id; route is the OpenAPI route template; params are the path and query parameters " +
			"as strings; body is the full JSON body as sent, nothing stripped (credential put includes the sealed " +
			"ciphertext), except that the value at each of the route's write-only paths (the properties its request schema " +
			"marks writeOnly, by position: openapi.WriteOnlyPaths) is replaced by \"sha256:\" + base64url(SHA-256(JCS(value))); " +
			"a key of the same name elsewhere, in a free-form object too, is kept; expected_version is the If-Match value or null. " +
			"jcs shows the RFC 8785 form, which is also what the gateway stores and a hand-off shows."}
		for _, in := range stepUpInputs {
			f.Vectors = append(f.Vectors, computeStepUp(t, in))
		}
		b, err := json.MarshalIndent(f, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(stepUpVectorFile, append(b, '\n'), 0o644); err != nil { //nolint:gosec // G306: a committed, public test vector
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(stepUpVectorFile)
	if err != nil {
		t.Fatalf("read vectors (run go test -update-vectors once): %v", err)
	}
	var f stepUpFile
	if err := json.Unmarshal(raw, &f); err != nil || len(f.Vectors) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	for _, v := range f.Vectors {
		got := computeStepUp(t, v)
		if got.JCS != v.JCS || got.RequestHash != v.RequestHash {
			t.Errorf("%s: got %s %s, want %s %s", v.Name, got.JCS, got.RequestHash, v.JCS, v.RequestHash)
		}
	}
}

// bindIndependently replaces each value of v whose position (its keys from the body down, "*" for an array item)
// is one of paths by "sha256:" + base64url(SHA-256(JCS(value))), written apart from StepUpBound so the vectors check
// it.
func bindIndependently(t *testing.T, v any, at []string, paths [][]string) any {
	t.Helper()
	if slices.ContainsFunc(paths, func(p []string) bool { return slices.Equal(p, at) }) {
		c, err := jcs.Canonical(v)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(c)
		return "sha256:" + base64.RawURLEncoding.EncodeToString(sum[:])
	}
	switch x := v.(type) {
	case map[string]any:
		for k, y := range x {
			x[k] = bindIndependently(t, y, append(slices.Clone(at), k), paths)
		}
	case []any:
		for i, y := range x {
			x[i] = bindIndependently(t, y, append(slices.Clone(at), "*"), paths)
		}
	}
	return v
}
