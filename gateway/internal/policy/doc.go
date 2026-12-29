// Package policy is kelso's policy engine (docs/design/07-policy-model.md, ADR-0009): one policy document per
// workspace with permission settings by action category, structured rules and CEL conditions, four outcomes, a
// built-in floor, a taint gate and hard invariants. It implements core.PolicyEngine (Engine) and core.PolicyStore (Store).
//
// # Document
//
// ParseDocument reads the YAML document (version 1): defaults.unmatched, the permissions section (what agents may do
// per action category, per service and per action; docs/design/30-agent-permissions.md, permissions.go),
// workspace-wide rules, a connections section with each connection's rules and top_direct relaxation, the audit
// section (stored, not interpreted), and
// the content sections: masking (data rules and locks; profiles and assign stored, not interpreted), trust and
// modes. Every rule has an id, structured matchers, an optional CEL `when`, an outcome (allow, ask,
// ask_judge, deny), and for asks an approver spec and an expiry. Parsing is strict (unknown fields are errors),
// bounded (MaxSourceBytes, MaxRules, MaxWhenBytes) and normalising, so equal policies have equal hashes
// (Document.Hash = SHA-256 of the canonical JSON, the grant's dec.pv).
//
// # Matchers
//
// Lists mean "one of" and fields AND together. Op ids, MCP servers and tools and GraphQL roots take globs where '*'
// matches any run of characters; HTTP paths take globs where '*' stays within a segment and '**' crosses them.
// targets.<field> and args.<field> follow the list rule of 07: on a list, an allow holds only if every element
// matches, a deny or ask (a restrictive rule) if any does; a missing, empty or ill-typed value holds for a restrictive
// rule and never for an allow. So a rule fails closed whatever the caller leaves out.
//
// Request targets are canonical (the connector's canonicalisers, e.g. GitHub owners and names in lower case). With
// WithTargetCanon (StoreConfig.Targets, NewEngine), rule target values are canonicalised the same way whenever a
// policy is compiled, on save and on load; a value no connector op accepts is refused. Literal matchesTarget values
// must already be canonical; that is checked at save, and only logged when a stored version is loaded. See
// TargetCanon. Numbers compare exactly (as rationals), so integers beyond 2^53 are not rounded.
//
// A raw HTTP or GraphQL request that no op route matched carries a synthetic op of kind "raw" (risk 1 for GET, HEAD
// and GraphQL queries, else risk 4 and destructive). No op matcher matches it and op.kind conditions see "raw", so
// only a rule naming the raw tier (tier http or graphql, or an http or graphql matcher) opens it; without one the
// floor denies it. HTTP path globs assume a canonical path: the engine denies a raw request whose path has empty,
// "." or ".." segments, backslashes, a query or fragment, or percent-encoded separators, dots or NUL.
//
// # CEL
//
// `when` is type-checked at save against a typed view of the descriptor (connection, tier, action, op, http,
// graphql, mcp, args, targets, principal, session, now), with standard CEL, string extensions, ip/cidr parsing,
// glob(value, pattern) and matchesTarget(field, list) (the targets list rule with the rule's polarity). Each
// expression is limited to CostLimitPerExpression and a decision to CostLimitPerDecision. An expression that errors
// at runtime (for example args.x on a call without x) or runs over budget fails closed: a restrictive rule counts as
// matched, an allow rule does not. A rule not limited to exact op ids may read args.x only behind has(args.x) or
// 'x' in args, checked at save. Comprehension variables may not shadow the descriptor variables.
//
// # Evaluation
//
// Evaluate is the order of 07 and a security contract (property-tested): matching rules, plus one rule generated
// from the permission settings for the call's categories (a category's allow reaches only non-explicit ops called as
// ops; ask and deny reach every call) → most restrictive wins (approver specs intersected) → defaults.unmatched →
// ask_judge falls back to ask (there is no judge) → floor (a write kelso doesn't recognise, an unknown raw request or
// tool call, asks; detokenise and release need ask; a high-risk ask is for a human only, one per touch unless
// high_risk_touch is group) with the one top_direct relaxation for top tokens, which relaxes the permission settings'
// asks but never an asking rule the admin wrote → taint gate, only where the protection against steering
// (permissions.steering, per service) is ask; it is off by default (raw, GraphQL and tier-2 writes after untrusted
// input are denied, a public sink asks, a highly tainted session's writes ask) → hard invariants (a connection without
// an entry in the policy, read-only connections, personal-connection root, a token without a known level, a
// non-canonical raw path, chain depth, token constraints) that only lower to deny → empty approver intersection denies
// → an approved re-decision turns ask into allow.
//
// # Content sections
//
// masking.rules and masking.locks are the data rules of 10 Data rules: matchers (connection, op globs, output path,
// partition scope, sender globs, value, item class, detector or admin RE2 pattern, principal), an action (drop,
// withhold, mask, flag, keep; hash and pseudonymize are refused), a unit, a marker, sinks and, for withhold, a ttl.
// They are checked at save: RE2 patterns of bounded size, known detectors, partitions and item classes, and, with
// WithFieldMaps, paths and scopes that some op the rule applies to declares in its field map. A keep matched by
// anything but a detector acts on the whole field it matches (unit span is refused). Policy.FilterConnection compiles
// them per connection for the content filter (contentcfg serves it as core.FilterConfig); every rule in the document is
// admin-written, so only these may keep a secret, a code, an auth link or auth mail. A rule's name and an admin
// pattern's name appear in markers (`[kelso:removed rule:bank]`), so they must not hold anything secret. The connector
// preset's locks always apply: the document can add locks, never remove a preset's. Inside a lock nothing of its
// classes is withheld or masked; it is dropped. trust and modes are parsed and checked here and handed to the taint
// package (Policy.Trust, Policy.Modes, Policy.ModeOf), which gives them their meaning; a connection the modes section
// gives no mode is in DefaultMode (enforce), and the widening check ranks an unset mode the same way. Content fixtures
// (ContentFixture) let `kelso policy test` check what an op output looks like after screening.
//
// A stored version loads only when it reads with its stored hash (legacy.go). One stored before the permission settings
// has no permissions section and is refused with an error that says so (30 No migration): such an install is
// redeployed.
//
// # Lifecycle
//
// Store keeps immutable versions in policy_versions and the active pointer in policy_active, both under row-level
// security. Activating a widening version (IsWidening: a sound, conservative structured diff; removing, reordering
// or changing a rule with a `when` is widening because conditions share the per-decision budget, any change to the
// audit section is, and the content sections are compared structurally, see Classify) needs step-up. Compiled
// versions are cached per workspace and hash.
// Creating and activating versions append config audit entries in the same transaction. Store.Test replays recent
// decisions (ReplaySource) against a draft and runs fixtures (RunFixtures).
package policy
