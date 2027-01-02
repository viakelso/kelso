// Package core holds the gateway's shared domain types and the ports the other packages implement (ports.go). It is a
// contract (docs/design/36-contracts.md, How a contract may change).
//
// Dependency rule: core imports only the standard library, its leaf packages (ids, kelso), api, pkg, screen and
// connectors/kit types, and the generated store package. Nothing in core imports a block's implementation.
package core

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"time"

	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// Re-exported id types, so most code needs only core.
type (
	WorkspaceID   = ids.WorkspaceID
	UserID        = ids.UserID
	AgentID       = ids.AgentID
	ConnectionID  = ids.ConnectionID
	ApprovalID    = ids.ApprovalID
	CallID        = ids.CallID
	SessionID     = ids.SessionID
	FamilyID      = ids.FamilyID
	BrokerID      = ids.BrokerID
	BrokerGroupID = ids.BrokerGroupID
	PasskeyID     = ids.PasskeyID
	WithheldID    = ids.WithheldID
	PrincipalID   = ids.PrincipalID
	PrincipalKind = ids.PrincipalKind
)

// Level is a token family's access level (05 Access levels).
type Level string

// Levels. reviewer is part of the type, though no principal gets it.
const (
	LevelStandard Level = "standard"
	LevelReviewer Level = "reviewer"
	LevelTop      Level = "top"
)

// Scopes (05 Scopes).
const (
	ScopeOpsRead          = "ops:read"
	ScopeOpsWrite         = "ops:write"
	ScopeHTTPRaw          = "http:raw"
	ScopeGraphQLRaw       = "graphql:raw"
	ScopeCatalogRead      = "catalog:read"
	ScopeApprovalsWait    = "approvals:wait"
	ScopeApprovalsDecide  = "approvals:decide"
	ScopeContentRelease   = "content:release"
	ScopeEventsRead       = "events:read"
	ScopeAuditRead        = "audit:read"
	ScopeAdminPolicy      = "admin:policy"
	ScopeAdminConnections = "admin:connections" // every connection: create, share and change shared ones (connections.manage)
	// ScopeAdminPersonalConnections is a member's (connections.personal): create and change their own personal
	// connections, never a shared one or another user's.
	ScopeAdminPersonalConnections = "admin:personal_connections"
	ScopeAdminBrokers             = "admin:brokers"
	ScopeAdminUsers               = "admin:users"
	ScopeAdminApps                = "admin:apps"
	ScopeAdminAudit               = "admin:audit"
	// ScopeAdminPropose proposes change sets for the owner to confirm and reads what a proposal is built on (30
	// Agent-driven setup). It changes nothing, so it is the one admin scope an agent may hold.
	ScopeAdminPropose = "admin:propose"
)

// MCPScopes are the scopes the MCP surface serves (13 MCP surface): its protected-resource metadata lists them and
// a token holding none of them is refused there. The raw scopes are among them: kelso_http and kelso_graphql are
// listed to a token that holds them.
var MCPScopes = []string{ScopeOpsRead, ScopeOpsWrite, ScopeCatalogRead, ScopeApprovalsWait, ScopeContentRelease,
	ScopeHTTPRaw, ScopeGraphQLRaw}

// Chain is a delegation chain, root first: [usr_…, dev_…, agt_…]. Depth ≤ 8 (05 Act chains).
type Chain struct {
	IDs  []PrincipalID `json:"ids"`
	Hash [32]byte      `json:"-"` // SHA-256(dCBOR(ids)); computed by pkg/grant
}

// Root is the principal on whose authority the chain acts.
func (c Chain) Root() PrincipalID {
	if len(c.IDs) == 0 {
		return ""
	}
	return c.IDs[0]
}

// Leaf is the immediate caller.
func (c Chain) Leaf() PrincipalID {
	if len(c.IDs) == 0 {
		return ""
	}
	return c.IDs[len(c.IDs)-1]
}

// Contains reports whether id is anywhere in the chain.
func (c Chain) Contains(id PrincipalID) bool {
	for _, x := range c.IDs {
		if x == id {
			return true
		}
	}
	return false
}

// Constraints are the narrowing constraints of a token family (05 Act chains); the effective constraints are the
// intersection along the chain.
type Constraints struct {
	Connections []string `json:"connections,omitempty"` // ids; empty = all visible, NoConnection alone = none
	// May is what may be done on a connection of the list, by its id: action categories (30). One it doesn't name has no
	// such limit; one it names with an empty list allows nothing.
	May     map[string][]string `json:"may,omitempty"`
	Ops     []string            `json:"ops,omitempty"` // op globs; empty = all
	TTL     time.Duration       `json:"ttl,omitempty"`
	IPAllow []string            `json:"ip_allow,omitempty"`
}

// LeavesOut is the first of the categories that c doesn't allow on connection con, "" when it allows them all.
func (c Constraints) LeavesOut(con ConnectionID, categories []string) string {
	may, limited := c.May[string(con)]
	if !limited {
		return ""
	}
	if len(categories) == 0 { // nobody knows what it does
		categories = manifest.Categories
	}
	for _, cat := range categories {
		if !slices.Contains(may, cat) {
			return cat
		}
	}
	return ""
}

// WithRead is c with reading allowed on connection con if c allows something else there: for a read that kelso makes for a write,
// and whose answer the caller doesn't get.
func (c Constraints) WithRead(con ConnectionID) Constraints {
	may, limited := c.May[string(con)]
	if !limited || len(may) == 0 || slices.Contains(may, manifest.CategoryRead) {
		return c
	}
	c.May = maps.Clone(c.May)
	c.May[string(con)] = append([]string{manifest.CategoryRead}, may...)
	return c
}

// LimitCategories are the categories a login needs on the connection for a call of the categories cats. Whoever opens a
// browser may do everything its signed-in accounts can do. Withheld content is content to read, whatever its risk.
func LimitCategories(d *Descriptor, cats []string) []string {
	switch {
	case d.Op != nil && d.Op.ID == OpBrowserOpen().ID:
		return manifest.Categories
	case d.Action == ActionRelease || d.Action == ActionDetokenize:
		return []string{manifest.CategoryRead}
	}
	return cats
}

// NoConnection is the only entry of Constraints.Connections when a login reaches none for now, as one that follows an access bundle
// may: an empty list means all. No connection has it as its id.
const NoConnection = "!none"

// ActingUser is an identity stated by a managing app, not checked by a kelso sign-in.
type ActingUser struct {
	ID         UserID `json:"id"`
	ExternalID string `json:"external_id"`
	StatedBy   AppID  `json:"stated_by"`
}

// Principal is an authenticated caller after step 1 of the pipeline.
type Principal struct {
	ActingUser  *ActingUser   `json:"acting_user,omitempty"`
	Workspace   WorkspaceID   `json:"workspace"`
	ID          PrincipalID   `json:"id"` // the leaf
	Kind        PrincipalKind `json:"kind"`
	Level       Level         `json:"level"`
	Roles       []string      `json:"roles,omitempty"` // role names of the root user (workspace scope)
	Scopes      []string      `json:"scopes,omitempty"`
	Chain       Chain         `json:"chain"`
	Family      FamilyID      `json:"family,omitempty"`  // token family; empty for web sessions
	Access      FamilyID      `json:"access,omitempty"`  // the root of Family, with which it ends; empty for web sessions and in older watches
	Session     SessionID     `json:"session,omitempty"` // work session
	ClientID    string        `json:"client_id,omitempty"`
	App         string        `json:"app,omitempty"`
	DPoP        bool          `json:"dpop"`
	Constraints Constraints   `json:"constraints"`
	// WebSession is set when the caller is a user with a web session (cookie), not a token.
	WebSession string `json:"-"`
	// ActsFor is whose work kelso itself goes on with, as Consumer names it: set only on the keeper's principal.
	ActsFor string `json:"-"`
	// AuthTime is the time of the last passkey assertion (web sessions, top tokens).
	AuthTime time.Time `json:"-"`
	// TokenExpiresAt is when the access token the principal was verified from expires; zero for a web session. A response
	// that outlives its request ends then, as a request would be refused.
	TokenExpiresAt time.Time `json:"-"`
	// CountsFor is the access whose last use this principal's work moves (05 Whose use it is): empty for a web session, a
	// personal access token and an agent lent by a person's sign-in. UseDue tells whether a use would be recorded now.
	CountsFor FamilyID `json:"-"`
	UseDue    bool     `json:"-"`
	// AccessEnds is when Access ends if nothing more happens (05 The clock), zero for never and for a web session.
	AccessEnds time.Time `json:"-"`
	// ManagedEpoch counts the stops of the workspace and its managing app when the principal was checked (Standing.Epoch).
	// What waits keeps it, and is refused once it has grown.
	ManagedEpoch int64 `json:"-"`
	// ManagedNarrowings counts what was taken out of the app's ceiling by then (Standing.Narrowings).
	ManagedNarrowings int64 `json:"-"`
	// Ceiling is that of the app that manages the workspace, read with the check of the token; nil when no app does.
	Ceiling *AppCeiling `json:"-"`
	// ManagedAutomation is the managing app's live setting, read with Ceiling; never taken from a saved principal.
	ManagedAutomation AppAutomation `json:"-"`
	// Derived says that the token wasn't given out for the user's own calls but exchanged from another one. It is read from
	// the token's family, whatever the caller says.
	Derived bool `json:"derived,omitempty"`
	// WithoutAgent is the statement that no AI agent or model is behind the app or device of the token. Use reads it.
	WithoutAgent bool `json:"-"`
	// WebSessionExpiresAt, WebSessionIdle and WebSessionIdleExpiresAt are a web session's absolute expiry, idle timeout
	// and current idle expiry (GET /v1/me shows them, so a reloaded page or a second tab knows when the session ends).
	WebSessionExpiresAt     time.Time     `json:"-"`
	WebSessionIdle          time.Duration `json:"-"`
	WebSessionIdleExpiresAt time.Time     `json:"-"`
}

// Root is the chain root.
func (p Principal) Root() PrincipalID { return p.Chain.Root() }

// Whose an agent or another caller is (07 Matchers, principal.of).
const (
	OfPerson    = "person"
	OfWorkspace = "workspace"
)

// Of says whose the caller is: a person's, or the workspace's, for the chain of an agent that has no person behind it and so no
// role. It is "" for a chain that starts at anything else.
func (p Principal) Of() string {
	switch p.Root().Kind() {
	case ids.KindUser:
		return OfPerson
	case ids.KindAgent:
		return OfWorkspace
	}
	return ""
}

// Consumer is who uses a connection when p does (40 The consumer), as grant.Action.Consumer names it; "" when p doesn't
// say, as for a request that runs in somebody else's name. It goes by what the session or the token was issued as, which
// every token derived from it shares. A client id doesn't count: anybody can name one.
func (p Principal) Consumer() string {
	switch {
	case p.ActsFor != "":
		return p.ActsFor
	case p.App != "":
		return p.App
	case p.WebSession != "":
		return grant.ConsumerKelso
	case p.Family != "":
		return grant.ConsumerPrograms
	}
	return ""
}

// Use is what a call is for, as far as kelso knows (05 The use of a caller). It isn't who calls: see Consumer.
type Use string

// Uses. What kelso doesn't know is an agent's.
const (
	UseAgent        Use = grant.UseAgent
	UseWithoutAgent Use = grant.UseWithoutAgent
)

// Use is the use of p's calls. A person's approval doesn't change it.
func (p Principal) Use() Use {
	if p.WebSession != "" || p.WithoutAgent {
		return UseWithoutAgent
	}
	return UseAgent
}

// SaysTo is what a rule of the service that stands in the way of p tells it: the rule, whose it is, and what p's person can do.
// Nobody can state the use of an app that manages workspaces (05 The use of a caller).
func SaysTo(rule *manifest.ProviderRule, p Principal) string {
	if p.Ceiling != nil || slices.ContainsFunc(p.Chain.IDs, func(id PrincipalID) bool { return id.Kind() == ids.KindAgent }) {
		return rule.Says()
	}
	return rule.Says() + "; if no AI agent or model is behind this program, its person or an admin can state that in kelso"
}

// HasScope reports whether the principal holds scope s.
func (p Principal) HasScope(s string) bool {
	for _, x := range p.Scopes {
		if x == s {
			return true
		}
	}
	return false
}

// Tier is the call tier (07 Request descriptor).
type Tier string

// Tiers.
const (
	TierOp      Tier = "op"
	TierMCP     Tier = "mcp"
	TierHTTP    Tier = "http"
	TierGraphQL Tier = "graphql"
)

// Action is what the call asks for.
type Action string

// Actions.
const (
	ActionCall       Action = "call"
	ActionDetokenize Action = "detokenize"
	ActionRelease    Action = "release"
)

// Taint is a work session's integrity level (10 Taint).
type Taint string

// Taint levels.
const (
	TaintNone Taint = "none"
	TaintBase Taint = "base"
	TaintHigh Taint = "high"
)

// Descriptor is the normalised request every call becomes before policy (07 Request descriptor). Rules match
// descriptors, never raw requests.
type Descriptor struct {
	Workspace  WorkspaceID         `json:"workspace"`
	Connection ConnectionRef       `json:"connection"`
	Tier       Tier                `json:"tier"`
	Action     Action              `json:"action"`
	Op         *OpRef              `json:"op,omitempty"`
	HTTP       *HTTPRef            `json:"http,omitempty"`
	GraphQL    *GraphQLRef         `json:"graphql,omitempty"`
	MCP        *MCPRef             `json:"mcp,omitempty"`
	Args       map[string]any      `json:"args"`    // validated input; targets canonicalised by the connector
	Targets    map[string][]string `json:"targets"` // canonical target fields incl. implied ones
	Principal  Principal           `json:"principal"`
	Session    SessionRef          `json:"session"`
	Now        time.Time           `json:"now"`
	// Ctx is the request's context beyond the call: ctx.watch for a watch's standing read. Nil for calls.
	Ctx *DescriptorCtx `json:"ctx,omitempty"`
	// File is the file part of a download op's descriptor (25 Policy): the delivery asked for and what Describe's
	// metadata read found. Nil for every other op.
	File *FileDescriptor `json:"file,omitempty"`
	// Slots are the credential slots that the call can use: the first one that holds a credential. None is the connection's own.
	Slots []string `json:"-"`
}

// Withheld says why content isn't handed out: the reason of a use_not_permitted refusal, and who can change it.
type Withheld struct {
	Reason string `json:"reason"`
	Detail string `json:"detail"`
}

// TransferDownload is OpRef.Transfer of a download op (manifest transfer: download).
const TransferDownload = "download"

// TransferUpload is OpRef.Transfer of an upload op (manifest transfer: upload).
const TransferUpload = "upload"

// FileUpload is FileDescriptor.Direction of an upload op.
const FileUpload = "upload"

// FileDescriptor is the file part of a descriptor (25 The descriptor). Class and Size come from Describe's
// metadata read; Type and Bind are for the gateway (the files policy, the approval statement's bind) and are not
// part of the descriptor's JSON. A held download keeps them in its sealed input (approvals/seal.go).
type FileDescriptor struct {
	Deliver string `json:"deliver"`         // metadata | inline | handle
	Class   string `json:"class,omitempty"` // text | binary; an unknown declared type counts as binary
	Size    *int64 `json:"size,omitempty"`  // the exact size, when the service gives one
	// Type is the declared media type, normalised ("" unknown).
	Type string `json:"-"`
	// Name is the file's name as the service gives it (untrusted free text): only the approval card shows it,
	// screened like a preview.
	Name string `json:"-"`
	// Bind holds the file route's path parameters named by the op's manifest bind, as the metadata read found them.
	Bind map[string]string `json:"-"`

	// Upload ops (25 Policy): Direction is "upload", Class, Size, Type and Name are the stage's facts, Findings the
	// kinds of its content findings and Unscanned why it wasn't scanned. Deliver is empty.
	Direction string   `json:"direction,omitempty"`
	Findings  []string `json:"findings,omitempty"`
	Unscanned string   `json:"unscanned,omitempty"`
	// Stage is the staged file's facts, for the gateway (the card, the grant); a held call keeps its id and hash.
	// An op of several files (kit.FilesField) has its first file here and the others in More, in input order;
	// Class, Size, Findings and Unscanned then sum up all of them.
	Stage *StageFacts   `json:"-"`
	More  []*StageFacts `json:"-"`
}

// Staged returns an upload's staged files in input order: Stage, then More. Nil for anything else.
func (f *FileDescriptor) Staged() []*StageFacts {
	if f == nil || f.Stage == nil {
		return nil
	}
	return append([]*StageFacts{f.Stage}, f.More...)
}

// DescriptorCtx is the ctx part of a descriptor (23 Watches).
type DescriptorCtx struct {
	// Watch marks the evaluation of a watch kind's read op at watch creation, resumption or re-evaluation: only
	// allow creates a watch, because a standing read can't wait for an approval per poll.
	Watch bool `json:"watch,omitempty"`
}

// ConnectionRef is the connection part of a descriptor.
type ConnectionRef struct {
	ID        ConnectionID `json:"id"`
	Label     string       `json:"label"`
	Connector string       `json:"connector"`
	Env       string       `json:"env,omitempty"`
	Scope     string       `json:"scope"` // "shared" | "personal"
	Owner     UserID       `json:"owner,omitempty"`
	Broker    BrokerRef    `json:"broker"`
	Access    string       `json:"access,omitempty"` // "read" | "read_write": the broker ceiling's access, as reported
	// AccountKind is the pinned account's kind from the identity probe: "person", "bot", or "" when unknown
	// (06 Identity probe). In-process only: never part of a descriptor, statement or hash.
	AccountKind string `json:"-"`
	// AsPerson says calls on the connection speak as a person: its connector tells people from bots (the manifest's
	// account.kind) and the account isn't a bot, so an unknown kind counts as a person. The permission settings'
	// "Send as you" applies to them (30 Send as you). In-process only, like AccountKind.
	AsPerson bool `json:"-"`
	// AccountKey stands for the account the connection is signed in to and the service's address: it changes with either
	// of them, and not with a new credential of the same account. "" while the account isn't known, and then it says
	// nothing: two connections without one need not be of the same account. In-process only, like AccountKind.
	AccountKey string `json:"-"`
	// Ceiling is what the broker reported of the connection's ceiling, nil when the stored ceiling predates the files
	// field. The pipeline checks uploads against it before any decision. In-process only, like AccountKind.
	Ceiling *CeilingFacts `json:"-"`
}

// CeilingFacts are the fields of a connection's broker ceiling the gateway checks before a decision.
type CeilingFacts struct {
	Files        string   // "deny" | "read" | "allow"
	MaxFileBytes *uint64  // nil: the manifest's limit
	Ops          []string // op ids, "prefix.*" patterns or "*"
	Roots        []string // the only people it works for; empty: everybody
}

// BrokerRef is the broker group of a connection.
type BrokerRef struct {
	Group     BrokerGroupID     `json:"group"`
	Labels    map[string]string `json:"labels,omitempty"`
	Assurance string            `json:"assurance"`
}

// OpRef is the op part of a descriptor, from the manifest and the op definition.
type OpRef struct {
	ID       string   `json:"id"`
	Version  int      `json:"version"`
	Kind     string   `json:"kind"` // "read" | "write"
	Risk     int      `json:"risk"` // 1..4
	Effects  []string `json:"effects"`
	Flow     []string `json:"flow"`
	Resource string   `json:"resource,omitempty"`
	Wire     string   `json:"wire"` // "single" | "multi"
	// Explicit: the manifest keeps the op out of every preset (manifest.Op.Explicit), so a connection's preset rules
	// never match it.
	Explicit bool `json:"explicit,omitempty"`
	// Transfer is "download" for a download op, from the manifest; empty otherwise.
	Transfer string `json:"transfer,omitempty"`
	// ClassifiedBy says what classified a raw request (31 Classify): "op" (an op route or a pinned document), "pattern"
	// (the op's id is the pattern's) or "default" (the protocol default: the request is unknown). Empty for a typed op
	// call, which is an op.
	ClassifiedBy string `json:"classified_by,omitempty"`
	// Candidates are the ops ("id@version", sorted) a raw request's route belongs to when several ops share it and
	// nothing in the request picks one (github.issue.close and .reopen both PATCH an issue): ID names the first, and
	// the policy decides the request as each and keeps the strictest decision, so a rule or override on any of
	// them reaches it. Empty when one op (or none) classified the request.
	Candidates []string `json:"candidates,omitempty"`
	// Near is the op, or the ops as its Candidates, whose route a raw request's path is but for a "/" at its end
	// (manifest.Class.Near). The policy decides the request as this too, and keeps the strictest decision.
	Near *OpRef `json:"near,omitempty"`
}

// Keys beside the op ids (which have a dot) in a connection's op categories (catalog.OpCategories, policy.OpIndex).
const (
	OpsExplicit = "explicit"    // lists the explicit ops, which no category's allow reaches
	OpsAsPerson = "send_as_you" // there when the connection speaks as a person (ConnectionRef.AsPerson)
)

// Known reports whether an op, a pattern or a pinned document classified the request (31: op.known).
func (o OpRef) Known() bool { return o.ClassifiedBy != manifest.ByDefault }

// Categories returns the op's action categories (30 Categories; manifest.OpCategories).
func (o OpRef) Categories() []string { return manifest.OpCategories(o.Kind, o.Risk, o.Effects) }

// Critical reports whether the op's effects trigger the floor (07 Floor).
func (o OpRef) Critical() bool {
	for _, e := range o.Effects {
		switch e {
		case "money", "destructive", "security", "irreversible":
			return true
		}
	}
	return false
}

// HTTPRef is the raw-tier part of a descriptor (and an op's route).
type HTTPRef struct {
	Method       string `json:"method"`
	PathTemplate string `json:"path_template,omitempty"`
	Path         string `json:"path"`
}

// GraphQLRef is the GraphQL part of a descriptor.
type GraphQLRef struct {
	Type          string   `json:"type"` // "query" | "mutation"
	Roots         []string `json:"roots"`
	OperationName string   `json:"operation_name,omitempty"`
}

// RawRequest is one classified raw request (tiers http and graphql), exactly as it goes to the broker.
type RawRequest struct {
	Method string
	URL    string // the full URL: the raw base or the GraphQL endpoint, the path and the encoded query
	Header http.Header
	Body   []byte
	RH     []byte // the request hash (grant.RequestHash)
	// GrantOp is the grant's op ("http.raw" or "graphql.raw") and GrantKind its class kind: the descriptor's kind,
	// except a GraphQL read the broker can't tell is one (neither pinned nor manifest.QueryOnly), which it counts
	// as a write.
	GrantOp   string
	GrantKind string
	// Content is the field map of the response for the content filter (manifest Raw.ContentFor): encoded fields and
	// the item a response is. The pipeline screens every string of a raw response as free text in any case.
	Content *manifest.ContentMap
	// Answers are the reads whose items the service's answer can show, as the manifest says for the ops of the request's
	// route (answers_with, raw_answers_with): what the policy says of them decides whether the caller sees it.
	Answers []OpRef
}

// MCPCall is one call on a vendor's remote MCP server (tier 2r; 31 Custom MCP servers), exactly as it goes to the
// broker: tool manifest.ToolsList lists the tools.
type MCPCall struct {
	Server    string // manifest.MCPServerName
	Tool      string
	Arguments json.RawMessage // a JSON object
	TDH       []byte          // the pinned definition hash; 32 zero bytes for an unpinned tool and a listing
	AH        []byte          // the arguments hash (grant.JSONHash)
}

// MCPRef is the tier-2 part of a descriptor.
type MCPRef struct {
	Server         string `json:"server"`
	Tool           string `json:"tool"`
	DefinitionHash string `json:"definition_hash"`
	Class          string `json:"class"`
	// Unpinned: the owner hasn't pinned the tool's definition where tools need one, so the call is unknown.
	Unpinned bool `json:"unpinned,omitempty"`
}

// SessionRef is the work-session part of a descriptor.
type SessionRef struct {
	ID          SessionID `json:"id"`
	Taint       Taint     `json:"taint"`
	ConfMax     string    `json:"conf_max"`
	ReadSources []string  `json:"read_sources,omitempty"`
}

// Outcome is a policy outcome (07 Outcomes and evaluation). Restrictiveness: deny > ask > ask_judge > allow.
type Outcome string

// Outcomes.
const (
	OutcomeAllow    Outcome = "allow"
	OutcomeAskJudge Outcome = "ask_judge"
	OutcomeAsk      Outcome = "ask"
	OutcomeDeny     Outcome = "deny"
)

// Restrictiveness orders outcomes: a higher value is more restrictive.
func (o Outcome) Restrictiveness() int {
	switch o {
	case OutcomeAllow:
		return 0
	case OutcomeAskJudge:
		return 1
	case OutcomeAsk:
		return 2
	default:
		return 3 // deny, and anything unknown fails closed
	}
}

// ApproverSpec says who may decide an approval (08 Who may decide).
type ApproverSpec struct {
	Roles           []string `json:"roles,omitempty"`
	Users           []UserID `json:"users,omitempty"`
	ConnectionOwner bool     `json:"connection_owner,omitempty"`
	Reviewers       bool     `json:"reviewers,omitempty"`  // reviewer-level agents may decide
	Min             int      `json:"min,omitempty"`        // quorum; default 1
	AllowSelf       bool     `json:"allow_self,omitempty"` // never for floor ops
	HumanOnly       bool     `json:"human_only,omitempty"` // set by the floor: a human with a passkey
	// OneTouch: the call is high-risk and the permission settings keep such requests to one touch each
	// (high_risk_touch: each), so the inbox never puts it in a group (30 Approving in bulk).
	OneTouch bool `json:"one_touch,omitempty"`
	// KelsoPageOnly: the approval is decided on kelso's own approval page only; a client's signed decision is
	// refused (35 Client approvals, Policy).
	KelsoPageOnly bool `json:"kelso_page_only,omitempty"`
	// ClientStepUp: a client's signed decision counts only when its step-up (amr) names one of these methods
	// (StepUpMethods); empty accepts any.
	ClientStepUp []string `json:"client_step_up,omitempty"`
}

// Step-up methods a client reports with a signed approval decision (35 Client approvals: amr).
const (
	StepUpPasskey  = "passkey"
	StepUpTOTP     = "totp"
	StepUpPassword = "password"
	StepUpNone     = "none"
)

// StepUpMethods lists the step-up methods.
var StepUpMethods = []string{StepUpPasskey, StepUpTOTP, StepUpPassword, StepUpNone}

// Decision is the result of PolicyEngine.Decide.
type Decision struct {
	Outcome Outcome  `json:"outcome"`
	Rules   []string `json:"rules"` // ids of the deciding rules
	// DecidedAs names the ops the call's op covers, or that a raw request counts as, whose rules are part of the decision; empty
	// when only rules on the op itself decided.
	DecidedAs     []string      `json:"decided_as,omitempty"`
	PolicyVersion [32]byte      `json:"-"`          // policy version hash (grant dec.pv)
	Reasons       []string      `json:"reasons"`    // human-readable; never values
	Floor         bool          `json:"floor"`      // the floor raised or set the outcome
	Taint         Taint         `json:"taint"`      // session taint the decision saw
	Approvers     ApproverSpec  `json:"approvers"`  // for ask: the intersection of all asking rules
	DenyCode      string        `json:"deny_code"`  // policy_denied | floor_denied | taint_denied | ceiling_denied | no_eligible_approver | transient (the policy could not be read now)
	Relaxed       bool          `json:"relaxed"`    // the top-level floor relaxation applied (audit entry)
	ExpiresIn     time.Duration `json:"expires_in"` // for ask: the approval expiry from the rule (default 24 h)
	// NoBatch marks an ask that can't be approved in a group (the taint gate says so): the approver signs it alone,
	// after seeing its own preview.
	NoBatch bool `json:"no_batch,omitempty"`
	// Categories are the call's action categories (30 Categories), kept with an approval for the inbox.
	Categories []string `json:"categories,omitempty"`
	// OwnersLimit marks a deny whose first deciding rule or setting is the personal connection's owner's, and OwnerCalls that
	// the caller is that person and not an agent of theirs. For the refusal's text only.
	OwnersLimit, OwnerCalls bool `json:"-"`
	// CeilingOut names what the ceiling of the managing app leaves out, for a ceiling_denied: a connector, an operation, a raw
	// door or a category.
	CeilingOut string `json:"-"`
}

// Clock is the time source. Tests use a fixed clock (conformance/testkit).
type Clock interface {
	Now() time.Time
}

// SystemClock is the real clock.
type SystemClock struct{}

// Now returns time.Now().
func (SystemClock) Now() time.Time { return time.Now() }

// OpDef is the catalog's view of one op on one connection: manifest data plus the op definition.
type OpDef struct {
	Connection   ConnectionRef   `json:"connection"`
	Op           OpRef           `json:"op"`
	Title        string          `json:"title"`
	Summary      string          `json:"summary"` // template
	Hash         string          `json:"hash"`    // SHA-256 of the op's JCS definition
	InputSchema  json.RawMessage `json:"input_schema"`
	OutputSchema json.RawMessage `json:"output_schema"`
	Bind         []string        `json:"bind,omitempty"`
	Idempotency  string          `json:"idempotency,omitempty"`
	// Locks are the op's manifest locks (pkg/manifest locks.go), for the pipeline; not part of the op's API form.
	Locks []manifest.Lock `json:"-"`
	// Routes is the number of writes an upload op declares (UP): one per route, or per GraphQL document of a route
	// that names several; a held upload's statement allows one grant each, for each staged file. For a mail write
	// op it is the number of verbs it declares (manifest.MailWrites): a held one's statement allows one grant per
	// verb, and its approved run sends each verb at most once. Zero for every other op; not part of the op's API
	// form.
	Routes int `json:"-"`
	// Paths are the op's manifest routes: a held write whose plan has no request binds its target from them and
	// the input (approvals.InputRequests). Not part of the op's API form.
	Paths []manifest.Route `json:"-"`
	// PerVerb marks a mail write op (Routes counts its verbs): its statement allows one grant per verb whatever
	// files it carries, as a mail upload sends every staged file within each of its append and submit verbs
	// (32 Attachments). Not part of the op's API form.
	PerVerb bool `json:"-"`
	// LongRead marks a long read (manifest long_read): one approval holds for all its pages. Not part of the op's API form.
	LongRead bool `json:"-"`
	// Scopes are the op's (manifest scopes), for SlotUse. Not part of the op's API form.
	Scopes []string `json:"-"`
	// TiedHistory is manifest.TiedHistory of the op: set for a long read that the service ties to the app behind the connection.
	TiedHistory bool `json:"-"`
	// Keep and Unkeep (pkg/manifest keep.go; gateway/internal/keeper): after a successful call the pipeline records the
	// item Keep names in the call's output, for the keeper to renew; Unkeep is the renew op whose item the call ends,
	// named by the input field UnkeepField; UnkeepMatch are the input fields whose values must equal the item's
	// recorded ones for the call to end it (the op's bind fields the renew op's keep records: Slack's channel), so an
	// id named in another conversation ends nothing. Not part of the op's API form.
	// Ends is set on an end op (a Keep's End): the renew op whose items it ends for the gateway.
	Keep *manifest.Keep `json:"-"`
	// AnswersWith is the read op whose item a write's answer shows (manifest answers_with), as the policy decides it,
	// and KeepAnswer the fields that stay when it isn't allowed. Nil for every other op.
	AnswersWith *OpRef   `json:"-"`
	KeepAnswer  []string `json:"-"`
	Ends        string   `json:"-"`
	Unkeep      string   `json:"-"`
	UnkeepField string   `json:"-"`
	UnkeepMatch []string `json:"-"`
	// Barred is set where a rule of the service's provider leaves whoever asked no way to the op there (09 A provider's rule): what
	// the rule tells them. Each call is refused with it. Not part of the op's API form.
	Barred string `json:"-"`
	// Browser is what the op does for the gateway at a browser provider (pkg/manifest browsers.go). Nobody else can call it.
	Browser string `json:"-"`
	// Labels are the op's label and description for people per locale, from the connector's message catalogs
	// (09 Labels for people); nil when the gateway has none. Label picks one.
	Labels map[string]manifest.OpMessage `json:"-"`
}

// Label returns the op's label and description in locale, falling back to English and then to the op's title.
func (d OpDef) Label(locale string) manifest.OpMessage {
	if m, ok := d.Labels[locale]; ok {
		return m
	}
	if m, ok := d.Labels[manifest.DefaultLocale]; ok {
		return m
	}
	return manifest.OpMessage{Label: d.Title}
}

// ctxKey is unexported so only core can attach request-scoped values.
type ctxKey int

const principalKey ctxKey = 1

// SameAccess reports whether a and b, the same caller at two times, may see and do the same. What changes with every check,
// such as the time left, isn't compared.
func SameAccess(a, b Principal) bool {
	return a.Level == b.Level && a.App == b.App && a.Family == b.Family && a.Session == b.Session &&
		slices.Equal(a.Chain.IDs, b.Chain.IDs) && slices.Equal(a.Roles, b.Roles) && slices.Equal(a.Scopes, b.Scopes) &&
		slices.Equal(a.Constraints.Connections, b.Constraints.Connections) && slices.Equal(a.Constraints.Ops, b.Constraints.Ops) &&
		maps.EqualFunc(a.Constraints.May, b.Constraints.May, slices.Equal) &&
		slices.Equal(a.Constraints.IPAllow, b.Constraints.IPAllow)
}

// ApprovalAccess is what decides, beside the approval as its caller sees it, what that caller is told of the approval and its
// call, as it stood when a wait for it ended: the caller itself, and rights that live elsewhere, change without it and don't
// show in the approval. Whoever prepares an answer goes by it and asks for none of them again.
type ApprovalAccess struct {
	Principal  Principal
	Decides    bool // may decide it (ApprovalService.MayDecide)
	Connection bool // sees its connection
}

// Same reports whether a and b, of the same caller and approval at two times, allow the same.
func (a ApprovalAccess) Same(b ApprovalAccess) bool {
	return SameAccess(a.Principal, b.Principal) && a.Decides == b.Decides && a.Connection == b.Connection
}

// WithPrincipal returns ctx carrying the authenticated principal.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey, p)
}

// PrincipalFrom returns the principal attached by WithPrincipal.
func PrincipalFrom(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey).(Principal)
	return p, ok
}

type managingCallerKey struct{}

// WithManagingCaller returns ctx carrying the managing app that calls. It carries no principal.
func WithManagingCaller(ctx context.Context, c ManagingCaller) context.Context {
	return context.WithValue(ctx, managingCallerKey{}, c)
}

// ManagingCallerFrom returns the managing app attached by WithManagingCaller.
func ManagingCallerFrom(ctx context.Context) (ManagingCaller, bool) {
	c, ok := ctx.Value(managingCallerKey{}).(ManagingCaller)
	return c, ok
}

// RecoveryKey is the gateway's recovery key as the API shows it (ADR-0045): whether its public half is set, its
// fingerprint and when it was set. The private half never reaches the gateway.
type RecoveryKey struct {
	Set         bool
	Fingerprint string
	SetAt       time.Time
}
