package conformance

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

// Canned answers a request with the body of the longest key its URL path ends with (JSON, status 200), and 404
// otherwise: a service answer the fakes don't give, for a test of how an op reads it.
type Canned map[string]string

// RoundTrip implements http.RoundTripper.
func (c Canned) RoundTrip(r *http.Request) (*http.Response, error) {
	keys := make([]string, 0, len(c))
	for k := range c {
		if strings.HasSuffix(r.URL.Path, k) {
			keys = append(keys, k)
		}
	}
	status, body := http.StatusNotFound, `{}`
	if len(keys) > 0 {
		slices.SortFunc(keys, func(a, b string) int { return len(b) - len(a) })
		status, body = http.StatusOK, c[keys[0]]
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewReader([]byte(body))), Request: r}, nil
}

// CannedConn is the connection InvokeCanned runs on: its config, and the credential and auth variant the broker
// injects (as Backend's; an empty credential is a placeholder for an OAuth variant).
type CannedConn struct {
	Config     map[string]string
	Credential string
	Variant    string
}

// InvokeCanned runs connector c's op id with input against canned answers, on conn, and returns its output as JSON.
func InvokeCanned(t testing.TB, c kit.Connector, m manifest.Manifest, conn CannedConn, id, input string, answers Canned) (map[string]any, error) {
	t.Helper()
	i := slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == id })
	j := slices.IndexFunc(c.Ops, func(o kit.AnyOp) bool { return o.Definition().ID == id })
	if i < 0 || j < 0 {
		t.Fatalf("no op %s", id)
	}
	cred := conn.Credential
	if cred == "" {
		cred = "canned"
	}
	b := &Backend{Client: &http.Client{Transport: answers}, Credential: cred, Variant: conn.Variant}
	ctx := NewCtx(t.Context(), m, m.Ops[i], kit.Connection{ID: "con_test", Label: "work", Connector: m.ID, Config: conn.Config}, b, testkit.Epoch)
	ctx.Ops = c.Ops
	if manifest.IsUpload(m.Ops[i]) {
		st := DefaultStage // an upload op sends the suite's default staged file, as a golden case does
		ctx.Staged = &st
	}
	out, err := c.Ops[j].Invoke(ctx, json.RawMessage(input))
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v, nil
}
