package mcpclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
)

// initialize selects legacy behavior even at a dual-era endpoint. Discovery must choose the modern path first.
func TestDualEraServerUsesItsModernProtocol(t *testing.T) {
	srv := newStateless(t)
	srv.answers["initialize"] = result(`{"protocolVersion":"2025-11-25","capabilities":{}}`)
	_, info, err := Open(t.Context(), srv.do, Options{})
	if err != nil || info.ProtocolVersion != StatelessVersion {
		t.Fatalf("dual-era selection: %q, %v", info.ProtocolVersion, err)
	}
	for _, method := range srv.methods() {
		if method == "initialize" {
			t.Fatal("selected legacy semantics at a modern endpoint")
		}
	}
}

// A legacy server which rejects unfamiliar offered versions must keep working, including one accepting only the
// version used before protocol caching. Discovery does not turn its handshake into a modern request.
func TestStrictLegacyVersionStillWorks(t *testing.T) {
	srv := newServer(t)
	srv.answers["server/discover"] = status(404, `{"jsonrpc":"2.0","id":ID,"error":{"code":-32601,"message":"no such method"}}`)
	srv.answers["initialize"] = func(id, raw json.RawMessage) *Response {
		var p struct {
			Version string `json:"protocolVersion"`
		}
		if json.Unmarshal(raw, &p) != nil {
			t.Fatal("invalid initialize")
		}
		if p.Version != "2025-06-18" {
			return status(400, ``)(id, raw)
		}
		return jsonAnswer(id, `{"protocolVersion":"2025-06-18","capabilities":{}}`)
	}
	_, info, err := Open(t.Context(), srv.do, Options{})
	if err != nil || info.ProtocolVersion != "2025-06-18" {
		t.Fatalf("strict legacy: %q, %v", info.ProtocolVersion, err)
	}
}

// Remembering an older legacy revision does not pin the next initialize offer to that revision.
func TestRememberedLegacyVersionCanUpgrade(t *testing.T) {
	srv := newServer(t)
	srv.answers["initialize"] = func(id, raw json.RawMessage) *Response {
		var p struct {
			Version string `json:"protocolVersion"`
		}
		if json.Unmarshal(raw, &p) != nil {
			t.Fatal("invalid initialize")
		}
		return jsonAnswer(id, `{"protocolVersion":"`+p.Version+`","capabilities":{}}`)
	}
	_, info, err := Open(t.Context(), srv.do, Options{Protocol: "2025-06-18"})
	if err != nil || info.ProtocolVersion != "2025-11-25" {
		t.Fatalf("legacy upgrade: %q, %v", info.ProtocolVersion, err)
	}
}

// A cache made by a newer broker is only a hint; an unknown remembered version triggers normal discovery.
func TestUnknownRememberedVersionIsACacheMiss(t *testing.T) {
	srv := newStateless(t)
	_, info, err := Open(t.Context(), srv.do, Options{Protocol: "2099-01-01"})
	if err != nil || info.ProtocolVersion != StatelessVersion {
		t.Fatalf("unknown cache: %q, %v", info.ProtocolVersion, err)
	}
}

// A legacy server may express its missing-session refusal as a JSON-RPC error inside HTTP 400. Keep that status
// when tools/list turns the response into an error, so the pre-call recovery can recognize the refused cached era.
func TestVersionRefusalKeepsItsHTTPStatus(t *testing.T) {
	srv := newStateless(t)
	srv.answers["tools/list"] = status(400, `{"jsonrpc":"2.0","id":ID,"error":{"code":-32000,"message":"session required"}}`)
	sess, _, err := Open(t.Context(), srv.do, Options{Protocol: StatelessVersion})
	if err != nil {
		t.Fatal(err)
	}
	_, err = sess.ListTools(t.Context())
	if !VersionRejected(err) {
		t.Fatalf("lost HTTP version/era refusal: %v", err)
	}
}

// Unknown-method replies vary widely among legacy servers. None of these answered probes may break a handshake
// that already worked; only the handshake's own answer determines whether the legacy connection succeeds.
func TestLegacyProbeRepliesFallBackToAWorkingInitialize(t *testing.T) {
	for _, code := range []int{200, 202, 400, 404, 405, 406, 415, 422, 500, 501, 503} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			srv := newServer(t)
			srv.answers["server/discover"] = func(json.RawMessage, json.RawMessage) *Response {
				return &Response{Status: code, Header: map[string][]string{"Content-Type": {"text/html"}}, Body: []byte("<html>unknown request</html>")}
			}
			_, info, err := Open(t.Context(), srv.do, Options{})
			if err != nil || info.ProtocolVersion != "2025-06-18" {
				t.Fatalf("answered probe blocked initialize: %q, %v", info.ProtocolVersion, err)
			}
			if !slices.Equal(srv.methods(), []string{"server/discover", "initialize", "notifications/initialized"}) {
				t.Fatalf("methods %v", srv.methods())
			}
		})
	}
	for name, body := range map[string]string{"not RPC": `{"legacy":true}`, "invalid RPC error": `{"jsonrpc":"2.0","id":ID,"error":"unknown"}`, "empty": ``, "unknown RPC error": `{"jsonrpc":"2.0","id":ID,"error":{"code":-32601,"message":"unknown"}}`} {
		t.Run(name, func(t *testing.T) {
			srv := newServer(t)
			srv.answers["server/discover"] = status(200, body)
			_, info, err := Open(t.Context(), srv.do, Options{})
			if err != nil || info.ProtocolVersion != "2025-06-18" {
				t.Fatalf("unrecognized JSON blocked initialize: %q, %v", info.ProtocolVersion, err)
			}
		})
	}
}

// Authentication/permission/rate refusals and a missing response are not an invitation to send another request.
func TestProbeDoesNotFallBackWithoutPermissionOrAnAnswer(t *testing.T) {
	for _, code := range []int{401, 403, 429} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			srv := newServer(t)
			srv.answers["server/discover"] = status(code, ``)
			if _, _, err := Open(t.Context(), srv.do, Options{}); err == nil {
				t.Fatal("ignored refusal")
			}
			if !slices.Equal(srv.methods(), []string{"server/discover"}) {
				t.Fatalf("methods %v", srv.methods())
			}
		})
	}
	calls := 0
	noAnswer := errors.New("no response")
	_, _, err := Open(t.Context(), func(context.Context, Request) (*Response, error) { calls++; return nil, noAnswer }, Options{})
	if !errors.Is(err, noAnswer) || calls != 1 {
		t.Fatalf("no answer: %d attempts, %v", calls, err)
	}
}

// A recognizable modern response must not be used to select legacy semantics, even on an unexpected HTTP status.
func TestClearModernProbeRepliesDoNotFallBack(t *testing.T) {
	for _, code := range []int{200, 400, 500} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			srv := newServer(t)
			srv.answers["server/discover"] = status(code, `{"jsonrpc":"2.0","id":ID,"error":{"code":-32022,"message":"unsupported","data":{"supported":["2099-01-01"]}}}`)
			if _, _, err := Open(t.Context(), srv.do, Options{}); err == nil {
				t.Fatal("ignored modern refusal")
			}
			if !slices.Equal(srv.methods(), []string{"server/discover"}) {
				t.Fatalf("methods %v", srv.methods())
			}
		})
	}
}

// A supported legacy version list means initialize can work, even if discovery itself used an unexpected status.
func TestLegacyVersionListFallsBackAtAnyProbeStatus(t *testing.T) {
	for _, code := range []int{200, 202, 400, 405, 500} {
		for _, asError := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/error=%t", code, asError), func(t *testing.T) {
				srv := newServer(t)
				body := `{"jsonrpc":"2.0","id":ID,"result":{"supportedVersions":["2025-11-25"]}}`
				if asError {
					body = `{"jsonrpc":"2.0","id":ID,"error":{"code":-32022,"message":"unsupported","data":{"supported":["2025-11-25"]}}}`
				}
				srv.answers["server/discover"] = status(code, body)
				_, info, err := Open(t.Context(), srv.do, Options{})
				if err != nil || info.ProtocolVersion != "2025-06-18" {
					t.Fatalf("legacy list blocked initialize: %q, %v", info.ProtocolVersion, err)
				}
				if !slices.Equal(srv.methods(), []string{"server/discover", "initialize", "notifications/initialized"}) {
					t.Fatalf("methods %v", srv.methods())
				}
			})
		}
	}
}
