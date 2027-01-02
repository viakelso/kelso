package opruntime_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// The request cap (kit.MaxRequests) bounds the requests one op run sends. An op that sends one request per item
// sizes its pages from it, so the largest page it serves fits; the request past the cap is a typed refusal, never
// internal.

// capEnv runs ops of one connector through the runtime; the broker answers every request with answer.
type capEnv struct {
	rt     *opruntime.Runtime
	cat    *catalog.Catalog
	router *fakes.BrokerRouter
	conn   string
	pub    ed25519.PublicKey // the key grants are signed with
	bpriv  ed25519.PrivateKey
}

func newCapEnv(t *testing.T, c kit.Connector, m manifest.Manifest, answer func(method, path string) string, alter ...func(*opruntime.Config)) *capEnv {
	t.Helper()
	reg, err := catalog.NewRegistry(catalog.Source{Connector: c, Manifest: m})
	if err != nil {
		t.Fatal(err)
	}
	cs := conns{{Ref: core.ConnectionRef{ID: "con_c", Label: "c", Connector: c.ID, Scope: "shared"},
		Major: c.Major, Status: catalog.StatusActive, AccountID: "owner@example.com", AccountKind: manifest.ActorBot}}
	gpub, gpriv, _ := ed25519.GenerateKey(rand.Reader)
	bpub, bpriv, _ := ed25519.GenerateKey(rand.Reader)
	router := &fakes.BrokerRouter{Broker: core.BrokerID(grant.BrokerID(bpub)), Func: func(req core.ExecRequest) (core.ExecResult, error) {
		h := req.Exec.GetHttp()
		u, err := url.Parse(h.GetUrl())
		if err != nil {
			return core.ExecResult{}, err
		}
		body := answer(h.GetMethod(), u.Path)
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Http: &brokerv1.HttpResponse{Status: 200, BodySize: uint64(len(body)),
				Headers: []*brokerv1.Header{{Name: "Content-Type", Value: "application/json"}}}}, Body: []byte(body)}, nil
	}}
	cfg := opruntime.Config{Registry: reg, Connections: cs, Router: router,
		Signer: signer{"key_g", gpriv}, Issuer: "https://gw.test", Cursors: keyOf(make([]byte, 32)), Brokers: brokerKeys{core.BrokerID(grant.BrokerID(bpub)): bpub},
		Audit: (&auditSink{}).append,
		Authorize: opruntime.ReadAuthorizerFunc(func(context.Context, core.Principal, core.ConnectionID, string, int,
			json.RawMessage) error {
			return nil
		}),
		WriteReads: opruntime.WriteReadAuthorizerFunc(func(context.Context, core.Principal, core.ConnectionID, string, int,
			json.RawMessage, map[string][]string) (bool, error) {
			return true, nil
		})}
	for _, f := range alter {
		f(&cfg)
	}
	rt, err := opruntime.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &capEnv{rt: rt, cat: catalog.New(reg, cs, nil), router: router, conn: "c", pub: gpub, bpriv: bpriv}
}

func (e *capEnv) run(t *testing.T, opID, input string, outcome core.Outcome) (core.RunResult, error) {
	t.Helper()
	return e.runIn(context.Background(), t, opID, input, outcome)
}

// runIn is run under ctx (the pipeline's call context, with its record of minted cursors).
func (e *capEnv) runIn(ctx context.Context, t *testing.T, opID, input string, outcome core.Outcome) (core.RunResult, error) {
	t.Helper()
	def, op, err := e.cat.Resolve(ctx, principal, e.conn, opID, 0)
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := e.rt.Describe(ctx, principal, def, op, json.RawMessage(input))
	if err != nil {
		t.Fatal(err)
	}
	return e.rt.Run(ctx, core.RunRequest{Call: "call_1", Descriptor: d, Decision: core.Decision{Outcome: outcome,
		Rules: []string{"r"}}, Def: def, Op: op, Input: json.RawMessage(input), DH: [32]byte{1}})
}

func (e *capEnv) sent() int {
	return len(e.router.Requests)
}

// gmailAnswer plays Gmail for list and search: a mailbox of 500 messages, a full page for whatever maxResults asks
// (Gmail's own ceiling is 500), and each message's metadata.
func gmailAnswer(t *testing.T) func(method, path string) string {
	var lists atomic.Int32
	return func(method, path string) string {
		switch {
		case method == "GET" && strings.HasSuffix(path, "/users/me/messages"):
			lists.Add(1)
			ids := make([]string, 500)
			for i := range ids {
				ids[i] = fmt.Sprintf(`{"id":"m%03d","threadId":"t%03d"}`, i, i)
			}
			return `{"messages":[` + strings.Join(ids, ",") + `],"nextPageToken":"p2","resultSizeEstimate":5000}`
		case method == "GET" && strings.Contains(path, "/users/me/messages/m"):
			id := path[strings.LastIndexByte(path, '/')+1:]
			return `{"id":"` + id + `","threadId":"t","labelIds":["INBOX"],"snippet":"hi","internalDate":"1700000000000",` +
				`"payload":{"headers":[{"name":"From","value":"ann@example.com"},{"name":"Subject","value":"s"}]}}`
		}
		t.Errorf("unexpected request %s %s", method, path)
		return `{}`
	}
}

func googleManifest(t *testing.T) manifest.Manifest {
	t.Helper()
	mf, err := manifests.Get("google", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	m.ProviderRules = nil // these tests use the API on any day; provider_rule_test.go has the rules
	return m
}

// TestGmailLargestPageFitsTheCap keeps a full search page within the request cap: a page of 50 (and a limit past the
// op's maximum) would send the list plus 50 metadata reads, one past the cap, and fail as internal. The page is sized
// from the cap: the call succeeds with a full page and a cursor.
func TestGmailLargestPageFitsTheCap(t *testing.T) {
	for _, c := range []struct{ op, input string }{
		{"google.message.search", `{"q":"in:inbox","limit":50}`},
		{"google.message.search", `{"q":"in:inbox","limit":1000}`},
		{"google.message.list", `{"labels":["INBOX"],"limit":50}`},
	} {
		t.Run(c.op+" "+c.input, func(t *testing.T) {
			e := newCapEnv(t, google.Connector(), googleManifest(t), gmailAnswer(t))
			res, err := e.run(t, c.op, c.input, core.OutcomeAllow)
			if err != nil {
				t.Fatalf("run: %v", err)
			}
			var page struct {
				Items []json.RawMessage `json:"items"`
				Next  string            `json:"next"`
			}
			if err := json.Unmarshal(res.Output, &page); err != nil {
				t.Fatal(err)
			}
			if got := e.sent(); got > kit.MaxRequests || got != len(page.Items)+1 {
				t.Fatalf("sent %d requests for %d items (cap %d)", got, len(page.Items), kit.MaxRequests)
			}
			if len(page.Items) != kit.MaxRequests-1 || page.Next == "" {
				t.Fatalf("%d items, next %q: want a full page of %d with a cursor", len(page.Items), page.Next,
					kit.MaxRequests-1)
			}
		})
	}
}

// --- an op that sends one request too many ---

type loopIn struct {
	N int `json:"n" doc:"Requests to send." kelso:"summary"`
}

type loopOut struct {
	Sent int `json:"sent"`
}

func loopRun(ctx kit.Ctx, in loopIn) (loopOut, error) {
	for i := range in.N {
		if err := ctx.Do(ctx.Request("GET", "/things/{id}", kit.Path(strconv.Itoa(i))), &struct{}{}); err != nil {
			return loopOut{Sent: i}, err
		}
	}
	return loopOut{Sent: in.N}, nil
}

func loopConnector() kit.Connector {
	read := kit.Op[loopIn, loopOut]{ID: "loop.thing.read", Version: 1, Title: "Read things", Summary: "Read {n}",
		Run: loopRun}
	write := kit.Op[loopIn, loopOut]{ID: "loop.thing.touch", Version: 1, Title: "Touch things", Summary: "Touch {n}",
		Preview: func(_ kit.Ctx, in loopIn) (kit.Preview, error) { return kit.Preview{Text: strconv.Itoa(in.N)}, nil },
		Run: func(ctx kit.Ctx, in loopIn) (loopOut, error) {
			for i := range in.N {
				if err := ctx.Do(ctx.Request("POST", "/things/{id}", kit.Path(strconv.Itoa(i))), &struct{}{}); err != nil {
					return loopOut{Sent: i}, err
				}
			}
			return loopOut{Sent: in.N}, nil
		}}
	return kit.Connector{ID: "loop", Major: 1, Ops: []kit.AnyOp{read, write}}
}

func loopManifest() manifest.Manifest {
	return manifest.Manifest{
		ID: "loop", Version: "1.0.0", Contract: manifest.ContractVersion,
		Auth:  manifest.Auth{Variants: []manifest.AuthVariant{{ID: "token", Kind: "bearer"}}},
		Fence: map[string][]string{"default": {"https://api.loop.example/"}},
		Ops: []manifest.Op{
			{ID: "loop.thing.read", Version: 1, Kind: manifest.KindRead, Risk: 1, Effects: []string{},
				Routes: []manifest.Route{{Method: "GET", Path: "/things/{id}"}}},
			{ID: "loop.thing.touch", Version: 1, Kind: manifest.KindWrite, Risk: 2, Effects: []string{},
				Idempotency: manifest.IdempotencyNatural,
				Routes:      []manifest.Route{{Method: "POST", Path: "/things/{id}"}}},
		},
	}
}

// TestRequestCapRefusal: the request past the cap is never sent. A read is refused as invalid_input (a smaller
// page fits); a write, whose earlier requests may have changed something, is an unknown outcome. Neither is
// internal.
func TestRequestCapRefusal(t *testing.T) {
	for _, c := range []struct {
		op   string
		want problem.Code
	}{
		{"loop.thing.read", problem.InvalidInput},
		{"loop.thing.touch", problem.UnknownOutcome},
	} {
		t.Run(c.op, func(t *testing.T) {
			e := newCapEnv(t, loopConnector(), loopManifest(), func(string, string) string { return `{}` })
			if _, err := e.run(t, c.op, `{"n":`+strconv.Itoa(kit.MaxRequests)+`}`, core.OutcomeAllow); err != nil ||
				e.sent() != kit.MaxRequests {
				t.Fatalf("a run of exactly the cap: %v, sent %d", err, e.sent())
			}
			e = newCapEnv(t, loopConnector(), loopManifest(), func(string, string) string { return `{}` })
			_, err := e.run(t, c.op, `{"n":`+strconv.Itoa(kit.MaxRequests+1)+`}`, core.OutcomeAllow)
			var ke *kelso.Error
			if !errors.As(err, &ke) || ke.Code != c.want {
				t.Fatalf("over the cap: %v, want %s", err, c.want)
			}
			if !strings.Contains(ke.Detail, "request_cap") {
				t.Fatalf("detail %q doesn't name the cap", ke.Detail)
			}
			if e.sent() != kit.MaxRequests {
				t.Fatalf("sent %d, want the cap (%d): the request past it must not leave", e.sent(), kit.MaxRequests)
			}
		})
	}
}
