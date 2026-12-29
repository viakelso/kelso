package kit_test

import (
	"net/url"
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

// A query: signed file route carries the service's signed query byte for byte; every other route refuses one, and
// no refusal quotes it.
func TestPrepareSignedQuery(t *testing.T) {
	op := manifest.Op{ID: "demo.file.download", Version: 1, Kind: manifest.KindRead, Routes: []manifest.Route{
		{Method: "GET", Path: "/f/{key+}", Host: "files", File: true, Query: manifest.QuerySigned},
		{Method: "GET", Path: "/plain/{key+}", Host: "files", File: true},
		{Method: "GET", Path: "/meta/{id}"},
	}}
	u, err := url.Parse(conformance.SignedURLCanary("files.example", "/f/a/b.pdf"))
	if err != nil {
		t.Fatal(err)
	}
	// Not in Encode's order or escaping: re-encoding would break the signature.
	raw := "z=1&" + u.RawQuery + "&a=%7e~&b=x%2By"
	p, err := kit.Prepare(op, nil, nil, kit.NewRequest("GET", "/f/{key+}", kit.PathParam("key", "a/b.pdf"),
		kit.SignedQuery(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if p.RawQuery != raw || p.URL("https://files.example") != "https://files.example/f/a/b.pdf?"+raw {
		t.Fatalf("prepared %q", p.URL("https://files.example"))
	}
	// A signed route without a signed query takes ordinary parameters.
	if p, err := kit.Prepare(op, nil, nil, kit.NewRequest("GET", "/f/{key+}", kit.PathParam("key", "a"),
		kit.Query("v", 2))); err != nil || p.RawQuery != "v=2" {
		t.Fatalf("plain query on a signed route: %v %+v", err, p)
	}

	for _, c := range []struct {
		name, tpl, code string
		opts            []kit.RequestOption
	}{
		{"file route not signed", "/plain/{key+}", "internal", []kit.RequestOption{kit.PathParam("key", "a"), kit.SignedQuery(u.RawQuery)}},
		{"not a file route", "/meta/{id}", "internal", []kit.RequestOption{kit.Path("a"), kit.SignedQuery(u.RawQuery)}},
		{"with query parameters", "/f/{key+}", "internal", []kit.RequestOption{kit.PathParam("key", "a"), kit.SignedQuery(u.RawQuery), kit.Query("v", 1)}},
		{"too long", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.PathParam("key", "a"), kit.SignedQuery(u.RawQuery + "&p=" + strings.Repeat("x", kit.MaxSignedQuery))}},
		{"space", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.PathParam("key", "a"), kit.SignedQuery(u.RawQuery + "&p=a b")}},
		{"fragment", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.PathParam("key", "a"), kit.SignedQuery(u.RawQuery + "#x")}},
		{"line break", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.PathParam("key", "a"), kit.SignedQuery(u.RawQuery + "\r\nX: y")}},
		{"bad escape", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.PathParam("key", "a"), kit.SignedQuery(u.RawQuery + "&p=%zz")}},
		{"semicolon", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.PathParam("key", "a"), kit.SignedQuery(u.RawQuery + ";p=1")}},
		{"method override", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.PathParam("key", "a"), kit.SignedQuery(u.RawQuery + "&_METHOD=DELETE")}},
	} {
		_, err := kit.Prepare(op, nil, nil, kit.NewRequest("GET", c.tpl, c.opts...))
		wantCode(t, err, c.code)
		if err != nil && conformance.FindSignedURL([]byte(err.Error())) {
			t.Errorf("%s: the error quotes the signed query: %v", c.name, err)
		}
	}
}

// A signed path is carried byte for byte whenever the broker accepts it (netguard.ParseSignedURL: any valid
// percent-encoding whose decoded segments pass CheckPath's rules), and refused, never re-spelt, when not.
func TestPrepareSignedPath(t *testing.T) {
	op := manifest.Op{ID: "demo.file.download", Version: 1, Kind: manifest.KindRead, Routes: []manifest.Route{
		{Method: "GET", Path: "/f/{key+}", Host: "files", File: true, Query: manifest.QuerySigned},
		{Method: "GET", Path: "/plain/{key+}", Host: "files", File: true},
	}}
	u, err := url.Parse(conformance.SignedURLCanary("files.example", "/f/a%20b/%28c%29%C3%A9%2C+x@y.pdf"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		u.EscapedPath(),
		"/f/a%2Bb.pdf", "/f/a%3Db", "/f/a%24b", "/f/a%26b", "/f/a%3Ab", "/f/a%40b",
		"/f/k%2B%3D%24%26%3A%40/x.pdf",   // S3 SigV4 key spelling
		"/f/%c3%a9.pdf",                  // lower-case hex
		"/f/(c).pdf", "/f/a+b=c$d&e:f@g", // literal path characters
		"/%66/x.pdf", // matched on the canonical spelling, as the broker does
	} {
		if _, err := netguard.ParseSignedURL("https://files.example" + path); err != nil {
			t.Fatalf("%s: the broker refuses it: %v", path, err)
		}
		p, err := kit.Prepare(op, nil, nil, kit.NewRequest("GET", "/f/{key+}", kit.SignedPath(path),
			kit.SignedQuery(u.RawQuery)))
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		if p.Path != path || p.URL("https://files.example") != "https://files.example"+path+"?"+u.RawQuery {
			t.Errorf("%s: prepared %q", path, p.URL("https://files.example"))
		}
	}
	for _, c := range []struct {
		name, tpl, code string
		opts            []kit.RequestOption
	}{
		{"dot segment", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.SignedPath("/f/../x")}},
		{"encoded dot segment", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.SignedPath("/f/%2E%2E/x")}},
		{"encoded dot segment, lower case", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.SignedPath("/f/%2e./x")}},
		{"encoded slash", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.SignedPath("/f/a%2Fb")}},
		{"encoded backslash", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.SignedPath("/f/a%5Cb")}},
		{"encoded semicolon", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.SignedPath("/f/a%3Bb")}},
		{"encoded NUL", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.SignedPath("/f/a%00b")}},
		{"literal NUL", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.SignedPath("/f/a\x00b")}},
		{"double encoding", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.SignedPath("/f/a%252Fb")}},
		{"double-encoded dot", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.SignedPath("/f/%252E%252E/x")}},
		{"malformed escape", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.SignedPath("/f/a%2")}},
		{"invalid UTF-8", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.SignedPath("/f/%C3")}},
		{"empty segment", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.SignedPath("/f//x")}},
		{"space", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.SignedPath("/f/a b")}},
		{"query in the path", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.SignedPath("/f/a?b=1")}},
		{"empty query in the path", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.SignedPath("/f/a?")}},
		{"fragment", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.SignedPath("/f/a#b")}},
		{"relative", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.SignedPath("f/a")}},
		{"authority", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.SignedPath("@evil.example/f/a")}},
		{"off the route", "/f/{key+}", "invalid_input", []kit.RequestOption{kit.SignedPath("/g/x.pdf")}},
		{"with path parameters", "/f/{key+}", "internal", []kit.RequestOption{kit.SignedPath("/f/x"), kit.PathParam("key", "x")}},
		{"route not signed", "/plain/{key+}", "internal", []kit.RequestOption{kit.SignedPath("/plain/x")}},
	} {
		_, err := kit.Prepare(op, nil, nil, kit.NewRequest("GET", c.tpl, append(c.opts, kit.SignedQuery(u.RawQuery))...))
		wantCode(t, err, c.code)
		if err != nil && conformance.FindSignedURL([]byte(err.Error())) {
			t.Errorf("%s: the error quotes the signed URL: %v", c.name, err)
		}
	}
}
