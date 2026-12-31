package policy

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

// FuzzContentSections: any source either fails with a ParseError or gives a document whose canonical form keeps its
// hash, whose content configuration screens an output to valid JSON, and which classifies against another.
func FuzzContentSections(f *testing.F) {
	f.Add([]byte(contentDoc))
	f.Add([]byte(contentPolicy))
	f.Add([]byte("version: 1\nmasking: { rules: [ { name: a, match: { detector: { name: x, regex: \"a+\" } }, action: withhold, ttl: 1h } ] }"))
	f.Add([]byte("version: 1\nmodes: { default: permissive, connections: { m: { mode: audit, scopes: { \"repo:a/b\": enforce } } } }"))
	f.Add([]byte("version: 1\ntrust: { connectors: { github: { orgs: [a], collaborators: true } }, connections: { m: { domains: [\"*.x.example\"] } } }"))
	base, err := documentNamed([]byte(contentDoc))
	if err != nil {
		f.Fatal(err)
	}
	out := []byte(`{"items":[{"id":"1","from":{"address":"a@bank.example","name":"A"},"subject":"code 482913","snippet":"TCK-123456 a@b.example 4111 1111 1111 1111","labels":["INBOX"]}]}`)
	f.Fuzz(func(t *testing.T, src []byte) {
		doc, p, err := parseNamed(src)
		if err != nil {
			var pe *ParseError
			if !errors.As(err, &pe) {
				t.Fatalf("not a ParseError: %T %v", err, err)
			}
			return
		}
		c, err := doc.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		_, back, err := parseNamed(c)
		if err != nil {
			t.Fatalf("canonical form does not parse: %v\n%s", err, c)
		}
		if back.Hash() != p.Hash() {
			t.Fatalf("hash changed on round trip\n%s", c)
		}
		for _, con := range []core.ConnectionRef{contentConn, {ID: conID("m"), Label: "m", Connector: "github"}} {
			r := p.ScreenContent(context.Background(), con, contentOp, nil, map[string]string{"mailbox": "me@corp.example"}, out)
			if !json.Valid(r.Response.JSON) || !json.Valid(r.Log) {
				t.Fatalf("invalid output %s", r.Response.JSON)
			}
		}
		_ = Classify(base, doc)
		_ = Classify(doc, base)
	})
}

// FuzzContentFixtures: any fixtures source either fails with a ParseError or runs.
func FuzzContentFixtures(f *testing.F) {
	f.Add([]byte(contentFixtures))
	f.Add([]byte(`[ { name: x, content: { connection: { label: m, connector: google }, op: a.b, output: [1, {a: b}], absent: [a], expect_output: 3 } } ]`))
	_, p, err := parseNamed([]byte(contentPolicy))
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, src []byte) {
		if _, err := RunFixtures(p, src, testConnections); err != nil {
			var pe *ParseError
			if !errors.As(err, &pe) {
				t.Fatalf("not a ParseError: %T %v", err, err)
			}
		}
	})
}
