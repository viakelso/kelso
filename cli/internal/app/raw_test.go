package app

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
)

func withGitHubAccount(h *harness) {
	h.g.Connections = []gen.Connection{{Id: conID, Label: "work", Connector: "github", Status: gen.ConnectionStatusActive,
		Origin: gen.ConnectionOriginTunnel, Scope: gen.ConnectionScopeShared, Health: gen.ConnectionHealthOk, BrokerGroup: "default"}}
}

func TestHTTPCommand(t *testing.T) {
	h := newHarness(t)
	h.login()
	withGitHubAccount(h)
	r := h.run("http", "github", "get", "/repos/acme/api/issues", "state=open", "label=a", "label=b",
		"--header", "Accept: application/json", "--json")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	if len(h.g.Raw) != 1 {
		t.Fatalf("raw %+v", h.g.Raw)
	}
	c := h.g.Raw[0]
	q := *c.HTTP.Query
	if c.Connection != conID || c.HTTP.Method != "GET" || c.HTTP.Path != "/repos/acme/api/issues" ||
		q["state"][0] != "open" || len(q["label"]) != 2 || (*c.HTTP.Headers)["Accept"] != "application/json" {
		t.Fatalf("request %+v", c.HTTP)
	}
	r = h.run("http", "github@work", "POST", "/repos/acme/api/issues", "--body", `{"title":"x"}`, "--dry-run", "--json")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	c = h.g.Raw[1]
	if b, _ := c.HTTP.Body.(map[string]any); b["title"] != "x" || !c.DryRun || c.HTTP.ContentType != nil {
		t.Fatalf("request %+v", c.HTTP)
	}
	r = h.run("http", "github", "POST", "/x", "--body", "not json")
	if r.code == 0 {
		t.Fatal("a non-JSON body without --content-type ran")
	}
	r = h.run("http", "github", "POST", "/x", "--body", "a=b", "--content-type", "application/x-www-form-urlencoded", "--json")
	if r.code != 0 || len(h.g.Raw) != 3 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	if h.g.Raw[2].HTTP.Body != "a=b" || *h.g.Raw[2].HTTP.ContentType != "application/x-www-form-urlencoded" {
		t.Fatalf("exit %d: %s %+v", r.code, r.err, h.g.Raw[2].HTTP)
	}
}

func TestGraphQLCommand(t *testing.T) {
	h := newHarness(t)
	h.login()
	withGitHubAccount(h)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "q.graphql"), []byte("query R($o: String!) { repository(owner: $o) { id } }"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := h.run("graphql", "github", "@"+filepath.Join(dir, "q.graphql"), "--var", "o=acme", "--var", "n=3", "--var", "ids=[1,2]", "--var", "s=a,b", "--operation", "R", "--json")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	g := h.g.Raw[0].GraphQL
	v := *g.Variables
	if g.Query != "query R($o: String!) { repository(owner: $o) { id } }" || *g.OperationName != "R" || v["o"] != "acme" || v["n"] != float64(3) ||
		len(v["ids"].([]any)) != 2 || v["s"] != "a,b" {
		t.Fatalf("request %+v", g)
	}
}

// A body that isn't UTF-8 text (an image) goes as body_base64, byte for byte; a JSON string would turn its invalid
// bytes into U+FFFD.
func TestHTTPCommandBinaryBody(t *testing.T) {
	h := newHarness(t)
	h.login()
	withGitHubAccount(h)
	png := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 0x0d, 0xff, 0xfe, 0x80}
	path := filepath.Join(t.TempDir(), "chart.png")
	if err := os.WriteFile(path, png, 0o600); err != nil {
		t.Fatal(err)
	}
	r := h.run("http", "github", "POST", "/x", "--body", "@"+path, "--content-type", "image/png", "--json")
	if r.code != 0 || len(h.g.Raw) != 1 {
		t.Fatalf("exit %d: %s", r.code, r.err)
	}
	c := h.g.Raw[0].HTTP
	if c.Body != nil || c.BodyBase64 == nil || *c.ContentType != "image/png" {
		t.Fatalf("request %+v", c)
	}
	if got, err := base64.StdEncoding.DecodeString(*c.BodyBase64); err != nil || !bytes.Equal(got, png) {
		t.Fatalf("body %x, %v", got, err)
	}
	// Without --content-type: application/octet-stream at the gateway (no content_type sent).
	r = h.run("http", "github", "POST", "/x", "--body", "@"+path, "--json")
	if r.code != 0 || h.g.Raw[1].HTTP.BodyBase64 == nil || h.g.Raw[1].HTTP.ContentType != nil {
		t.Fatalf("exit %d: %s %+v", r.code, r.err, h.g.Raw[1].HTTP)
	}
}

// A variable's value keeps its digits: an integer beyond 2^53 goes as typed, never through a float64.
func TestNamedValuesKeepNumbersExact(t *testing.T) {
	m := map[string]any{}
	if err := namedValues(m, []string{"id=9007199254740993", "o={\"n\":12345678901234567890}"}, "variables"); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(m)
	if err != nil || string(b) != `{"id":9007199254740993,"o":{"n":12345678901234567890}}` {
		t.Fatalf("%s %v", b, err)
	}
	if err := namedValues(m, []string{"novalue"}, "variables"); err == nil {
		t.Fatal("a pair without = was taken")
	}
}
