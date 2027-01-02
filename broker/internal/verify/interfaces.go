package verify

import (
	"context"
	"errors"
	"io"
	"net/http"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// Keys is the broker's pinned grant keyset (06 Gateway keys).
type Keys interface {
	// Keyset returns the pinned keyset.
	Keyset() grant.Keyset
	// Refresh asks the gateway once for its current keyset (KeysetRequest) after a grant named an unknown kid, and
	// reports whether a new keyset was accepted. The implementation accepts only a keyset a pinned key signed.
	Refresh(ctx context.Context, kid string) bool
}

// StaticKeys is a fixed keyset that never refreshes.
type StaticKeys grant.Keyset

// Keyset implements Keys.
func (k StaticKeys) Keyset() grant.Keyset { return grant.Keyset(k) }

// Refresh implements Keys.
func (StaticKeys) Refresh(context.Context, string) bool { return false }

// Call is one outbound HTTP request that passed steps 1–9. The broker's outbound package performs steps 10 and 11
// with it: the URL inside the slot's resolved fence of Record (never anything else), resolve and check the
// addresses, connect to the checked address, inject the slot's credential per the manifest's auth spec, follow no
// cross-host redirects.
type Call struct {
	RateGroup string // broker-resolved method group, also for raw calls
	Grant     grant.Grant
	Record    brokerlocal.ConnectionRecord
	Manifest  *state.Manifest
	Route     *manifest.RouteMatch // the matched route of a typed op; nil for raw requests
	Scopes    []string             // what the op needs that a session with the connector's MCP server carries out; nil without one
	Slot      string
	// For is whom a request without a grant serves: the consumers of its sources (brokerlocal.SourceRecord.Consumer).
	For    []string
	Method string
	URL    string // normalised, exactly as hashed into rh
	Header http.Header
	Body   []byte
	// Write is the class the broker checked. After a write was sent, a lost answer is UNKNOWN_OUTCOME.
	Write bool
	// MaxResponseBytes caps the body the outbound reads (the smaller of the grant's lim.maxb, the manifest's
	// limit and 20 MiB). The outbound stops reading beyond it and sets Response.Truncated.
	MaxResponseBytes int64
	// Redirects is the number of same-host redirects allowed (lim.redir, default 0).
	Redirects uint64

	// A request to the connector's remote MCP server (tier 2r, mcp.go) differs in four ways: the broker built its
	// headers itself (Protocol: sent as they are, without the manifest's request allow-list or fixed headers, which
	// are its API's), the credential goes in as Inject says when the variant is a header variant, only a credential
	// of Variants (when set) is sent, and KeepResponse names response headers kept beside the baseline.
	// ExpectedMCPLineage, when nonzero, requires this exact sign-in across renewal. TrackMCPLineage returns
	// which sign-in was actually injected; NoRetry forbids repeating an answered continuation after a 401.
	ExpectedMCPLineage [32]byte
	TrackMCPLineage    bool
	NoRetry            bool
	ProtocolStream     bool // retain a legacy MCP tool SSE body for a person's nested answer
	// OnWire, when set, is called once the request has its connection to the service: from then on it may arrive.
	OnWire       func()
	Protocol     bool
	Inject       *manifest.HeaderAuth
	Variants     []string
	KeepResponse []string
}

// Asks is whom the request is for and what its operation uses the credential for, for state.Permit.
func (c Call) Asks() (whom []string, use appuse.Use) {
	use = appuse.UseFor(false, c.Scopes)
	if c.Route != nil {
		use = appuse.UseFor(c.Manifest.Manifest.TiedHistory(c.Route.Op), c.Route.Op.Scopes)
	}
	if len(c.For) > 0 {
		return c.For, use
	}
	return []string{c.Grant.Act.Consumer}, use
}

// Way is the way the request takes to the service (manifest.WayAPI, manifest.WayTool).
func (c Call) Way() string {
	if c.Protocol {
		return manifest.WayTool
	}
	return manifest.WayAPI
}

// Response is what the service answered, before step 12.
type Response struct {
	Status        int
	Header        http.Header
	Body          []byte
	BodyStream    io.ReadCloser // only ProtocolStream; the MCP client owns and bounds it
	MCPLineage    [32]byte
	MCPGeneration uint64
	Truncated     bool // the body was larger than Call.MaxResponseBytes
	// Injected lists every secret value the outbound injected into the request (after any refresh) and every other
	// secret value of the call's connection (its other slots, a live socket ticket), so step 12 can replace echoes
	// of them. The executor clears it after the scan.
	Injected [][]byte
	// Account is the account the credential belongs to, where the outbound knows it (receipt acct).
	Account string
	// Repeated reports whether this answers the call's second request, after a 401 and a renewal.
	Repeated bool
}

// OutboundError is a failure of steps 10 or 11.
type OutboundError struct {
	Code string // grant.RefusalFenceViolation, grant.RefusalSSRFBlocked or grant.RefusalUpstreamError
	// Sent reports whether any request byte may have reached the service. A write that was sent and then failed
	// has an unknown outcome.
	Sent bool
	// Repeated reports whether the service had answered an earlier request of the same call with a 401, which this one
	// repeats after a renewal. Sent is about this request alone.
	Repeated bool
	Err      error // the cause; never carries the credential or the request body
	// Detail is the refusal_detail of an endpoint_unreachable refusal (the endpoint as the fence names it and how the
	// connect failed), a credential_moved one (the servers), a use_not_permitted one (the reason) or a provider_rule one (the rule): built by the broker from its records and its own dial,
	// never from a server's answer or the credential. Empty otherwise.
	Detail string
}

// refusalDetail is the refusal_detail of a result refused with e; e may be nil.
func (e *OutboundError) refusalDetail() string {
	if e == nil {
		return ""
	}
	return grant.RefusalDetail(e.Code, e.Detail)
}

// NotPermitted is the refusal of a request that state.Permit or state.ProviderRule refused. Another error refuses the
// request too, and that the store or the host's list can't be read keeps its code: only the operator can help.
func NotPermitted(err error) *OutboundError {
	switch code := state.Code(err); code {
	case grant.RefusalUseNotPermitted, grant.RefusalProviderRule:
		return &OutboundError{Code: code, Err: err, Detail: state.ReasonOf(err)}
	case grant.RefusalStoreUnavailable:
		return &OutboundError{Code: code, Err: err}
	}
	return &OutboundError{Code: grant.RefusalUpstreamError, Err: err}
}

func (e *OutboundError) Error() string {
	if e.Err != nil {
		return "outbound: " + e.Code + ": " + e.Err.Error()
	}
	return "outbound: " + e.Code
}

func (e *OutboundError) Unwrap() error { return e.Err }

// Outbound performs steps 10 and 11 (06 Outbound).
type Outbound interface {
	Do(ctx context.Context, c Call) (*Response, error)
}

// Scanner is the leak scan of step 12: it replaces every injected secret, in raw, base64, base64url, hex and
// URL-encoded forms, in the response headers and body, and returns the count of replacements.
type Scanner interface {
	Scan(secrets [][]byte, h http.Header, body []byte) (http.Header, []byte, int)
}

// Credentials runs credential actions after steps 1–9 (state.State for put, rotate and check; the broker's OAuth
// package wraps it for oauth.begin and oauth.complete). Errors are *grant.Error with the refusal code.
type Credentials interface {
	ExecCredential(ctx context.Context, g grant.Grant, a *brokerv1.CredentialAction) (*brokerv1.CredentialResult, error)
}

// StagingCredentials is separate from ordinary OAuth: only managed pool stores implement staging_v1.
type StagingCredentials interface {
	StagingSupported() bool
	StagingTerminal(grant.Grant, *brokerv1.CredentialAction) bool
	ExecStaging(context.Context, grant.Grant, *brokerv1.CredentialAction) (*brokerv1.StagingResult, error)
}

// LocalFlows is implemented by Credentials that run OAuth flows: LocalFlow reports whether st is a pending,
// unexpired authorization for con and slot that the broker's local operator began. Only such a flow's
// oauth.complete may run on a personal connection under a chain not rooted at its owner (ceiling.Check).
type LocalFlows interface {
	LocalFlow(con, slot, st string) bool
}

// MCPResult is the answer of a tool call: the result JSON and every secret value the call injected, which the
// executor's leak scan replaces in the result (and then clears) before it leaves the broker. An implementation must
// list every secret value of the call's connection in Injected too, as Response.Injected does (the outbound's
// ConnectionSecrets), not only what this call injected.
type MCPResult struct {
	Result   []byte
	Injected [][]byte
}

// MCP hands a tier-2 tool call that passed steps 1–9 to kelso-sandboxd.
type MCP interface {
	Call(ctx context.Context, rec brokerlocal.ConnectionRecord, g grant.Grant, c *brokerv1.McpCall) (*MCPResult, error)
}

// Streams starts and stops push streams that passed steps 1–9.
type Streams interface {
	Control(ctx context.Context, rec brokerlocal.ConnectionRecord, g grant.Grant, c *brokerv1.StreamControl) error
}

// ErrUnavailable is returned by optional handlers (MCP, streams) that are not configured.
var ErrUnavailable = errors.New("verify: handler not available on this broker")
