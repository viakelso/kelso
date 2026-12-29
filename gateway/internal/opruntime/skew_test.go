package opruntime_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/notion"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// A broker whose manifest is older than the gateway's refuses a declared read of an op it doesn't route with
// route_mismatch (06 Manifest versions; a 1.2.0 broker doesn't know notion.discussion.get). The call fails with
// broker_upgrade_needed naming the read op, and the write is never sent. A broker on the gateway's own version (or one
// that announced none) refuses it for another reason, a host or config its operator changed: the call fails with
// broker_refused and route_mismatch, not with advice to upgrade.
func TestOldBrokerRefusesANewReadOp(t *testing.T) {
	mf, err := manifests.Get("notion", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: notion.Connector(), Manifest: m})
	if err != nil {
		t.Fatal(err)
	}
	cs := conns{{Ref: core.ConnectionRef{ID: "con_nt", Label: "nt", Connector: "notion", Scope: "shared"}, Major: 1,
		Status: catalog.StatusActive}}
	gpub, gpriv, _ := ed25519.GenerateKey(rand.Reader)
	bpub, bpriv, _ := ed25519.GenerateKey(rand.Reader)
	brk := core.BrokerID(grant.BrokerID(bpub))
	const (
		page = "7a5c0000-0000-4000-8000-000000000001"
		disc = "d15c0000-0000-4000-8000-000000000001"
	)
	cases := []struct {
		name      string
		announced map[string]string
		code      kelso.Code
		detail    string
	}{
		{"older broker", map[string]string{"notion": "1.2.0"}, problem.BrokerUpgradeNeeded, "notion.discussion.get@1"},
		{"same version", map[string]string{"notion": m.Version}, problem.BrokerRefused, "host or config changed"},
		{"newer broker", map[string]string{"notion": "1.99.0"}, problem.BrokerRefused, "host or config changed"},
		{"not announced", nil, problem.BrokerRefused, "host or config changed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			skewCase(t, reg, cs, brk, gpub, gpriv, bpriv, page, disc, c.announced, c.code, c.detail)
		})
	}
}

func skewCase(t *testing.T, reg *catalog.Registry, cs conns, brk core.BrokerID, gpub ed25519.PublicKey, gpriv, bpriv ed25519.PrivateKey,
	page, disc string, announced map[string]string, code kelso.Code, detail string) {
	t.Helper()
	bpub := bpriv.Public().(ed25519.PublicKey)
	var ops []string
	router := &fakes.BrokerRouter{Broker: brk, Func: func(req core.ExecRequest) (core.ExecResult, error) {
		g, err := grant.Verify(req.Exec.GetGrant(), grant.Keyset{V: 1, Wsp: "wsp_t",
			Keys: []grant.KeysetKey{{Kid: "key_g", Alg: grant.AlgEd25519, Pub: gpub}}})
		if err != nil {
			return core.ExecResult{}, err
		}
		ops = append(ops, g.Act.Op)
		if g.Act.Op == "notion.page.get@1" { // an op the old broker routes
			body := `{"object":"page","id":"` + page + `","parent":{"type":"workspace","workspace":true},"properties":{}}`
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
				Http:    &brokerv1.HttpResponse{Status: 200, BodySize: uint64(len(body))},
				Receipt: receipt(t, bpriv, g, "ok", "")}, Body: []byte(body), Manifests: announced}, nil
		}
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_REFUSED,
			Refusal: grant.RefusalRouteMismatch}, Manifests: announced}, nil
	}}
	audit := &auditSink{}
	rt, err := opruntime.New(opruntime.Config{Registry: reg, Connections: cs, Router: router,
		Signer: signer{"key_g", gpriv}, Issuer: "https://gw.test", Brokers: brokerKeys{brk: bpub},
		Cursors: keyOf(make([]byte, 32)), Audit: audit.append,
		Authorize: opruntime.ReadAuthorizerFunc(func(context.Context, core.Principal, core.ConnectionID, string, int, json.RawMessage) error {
			return nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	def, op, err := catalog.New(reg, cs, nil).Resolve(context.Background(), principal, "nt", "notion.comment.create", 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = rt.Plan(context.Background(), principal, def, op,
		json.RawMessage(`{"page":"`+page+`","discussion":"`+disc+`","body":"Agreed"}`))
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != code || ke.Refusal != grant.RefusalRouteMismatch ||
		!strings.Contains(ke.Detail, detail) {
		t.Fatalf("plan: %v", err)
	}
	if !slices.Contains(ops, "notion.discussion.get@1") || slices.ContainsFunc(ops, func(o string) bool {
		return o != "notion.page.get@1" && o != "notion.discussion.get@1"
	}) {
		t.Fatalf("sent %v", ops)
	}
}
