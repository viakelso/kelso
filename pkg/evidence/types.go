// Package evidence builds approval statements and verifies the WebAuthn assertions over them
// (06 Approval statement). The v1 broker must not import this package (17 Module boundaries, ADR-0022).
//
// This file is a public contract (docs/design/36-contracts.md, How a contract may change). The CBOR
// shape of api/cddl/approval.cddl. Types only; encoding, the challenge and verification are in the package's
// other files.
//
// Encoding: required maps and arrays (Statement.Bind, Statement.Eff, …) must encode as empty
// containers when nil, never CBOR null: dCBOR EncOptions with NilContainers: cbor.NilContainerAsEmpty, so Go and
// TypeScript produce the same statement bytes and challenge.
package evidence

import "strconv"

// Version is the approval statement version (the v field).
const Version = 2

// Statement limits and domain separation.
const (
	MaxLifetimeSeconds = 600 // exp - iat
	ChallengeTag       = "kelso-approval-v2"
	DecisionApprove    = "approve"
	DecisionAnswer     = "answer" // a person's response to a service's own question, whatever they chose
)

// AnswerBind begins the bind members of an answer: service_answer.1 is the response to the first question, as AnswerChoice,
// AnswerAccept or AnswerDecline.
const (
	AnswerBind    = "service_answer."
	AnswerAccept  = "accept"
	AnswerDecline = "decline"
)

// AnswerChoice names the choice at position n, counted from 1 as a person sees it.
func AnswerChoice(n int) string { return "choice " + strconv.Itoa(n) }

// Statement is what a human confirms with a passkey.
type Statement struct {
	V     uint              `cbor:"v"`
	Wsp   string            `cbor:"ten"`
	Aid   string            `cbor:"aid"`
	Nonce []byte            `cbor:"nonce"` // 16 bytes
	Iat   uint64            `cbor:"iat"`
	Exp   uint64            `cbor:"exp"`
	Brk   string            `cbor:"brk"`
	Con   string            `cbor:"con"`
	Op    string            `cbor:"op"` // op@version
	Eff   []string          `cbor:"eff"`
	Root  string            `cbor:"root"`
	Ch    []byte            `cbor:"ch"` // 32 bytes, equals the grant's chain hash
	DH    []byte            `cbor:"dh"` // 32 bytes
	RH    []byte            `cbor:"rh,omitempty"`
	Bind  map[string]string `cbor:"bind"`
	BH    map[string][]byte `cbor:"bh,omitempty"`
	N     uint              `cbor:"n"`
	// Floor marks a floor action (ADR-0027 §7): signed, so offline verification knows a decision needed
	// both evidences under floor_passkey whatever the log entry says. Absent when false, so every other statement
	// encodes without it.
	Floor bool   `cbor:"floor,omitempty"`
	Dec   string `cbor:"dec"` // "approve", or "answer" for a service's own question
}

// Batch is one passkey touch over several statements (untainted sessions only, 08 Approval fatigue).
type Batch struct {
	V     uint        `cbor:"v"`
	Items []Statement `cbor:"items"`
}

// Evidence is a WebAuthn assertion over SHA-256(ChallengeTag || ST).
type Evidence struct {
	ST   []byte    `cbor:"st"`          // exact dCBOR statement or batch bytes
	I    *uint     `cbor:"i,omitempty"` // index into a batch
	Who  string    `cbor:"who"`         // "usr_…"
	Cred []byte    `cbor:"cred"`        // passkey credential id
	WA   Assertion `cbor:"wa"`
}

// Assertion holds the raw WebAuthn assertion parts.
type Assertion struct {
	AD  []byte `cbor:"ad"`  // authenticatorData
	CDJ []byte `cbor:"cdj"` // clientDataJSON
	Sig []byte `cbor:"sig"`
}

// Confirmations without passkeys (ADR-0027 §2 and §5). Types and constants only; encoding and verification are in
// upstream.go.

// Kind names an evidence's kind. A WebAuthn evidence (Evidence) has no kind member on the wire; KindWebAuthn names it
// in code.
type Kind string

// Evidence kinds.
const (
	KindWebAuthn Kind = "webauthn"
	KindUpstream Kind = "upstream"
)

// UpstreamVersion is the upstream evidence version (the v field).
const UpstreamVersion = 1

// UpstreamNonceTag separates the upstream confirmation's nonce derivation (ADR-0027 §2): the nonce sent to the
// provider is derived from this tag, the confirmation's purpose, the challenge id and the bound value (the statement
// or request hash), so an ID token obtained for one thing confirms nothing else.
const UpstreamNonceTag = "kelso-upstream-confirm-v1"

// UpstreamEvidence is an upstream confirmation of a statement: a fresh sign-in at the workspace's provider whose ID
// token carries the derived nonce (api/cddl/approval.cddl, upstream-evidence).
type UpstreamEvidence struct {
	V    uint   `cbor:"v"`           // UpstreamVersion
	Kind Kind   `cbor:"kind"`        // KindUpstream
	ST   []byte `cbor:"st"`          // exact dCBOR statement or batch bytes confirmed
	I    *uint  `cbor:"i,omitempty"` // index into a batch
	Who  string `cbor:"who"`         // "usr_…"
	CID  string `cbor:"cid"`         // the confirmation challenge, "cch_…"
	Iss  string `cbor:"iss"`         // the link's issuer
	Sub  string `cbor:"sub"`         // the link's subject
	IDT  string `cbor:"idt"`         // the compact ID token as received
}

// DecisionEvidence is what a decision submits (api/cddl/approval.cddl, decision-evidence): one evidence, or both kinds
// over the same statement and challenge for a floor action (ADR-0027 §7). Exactly one of each item's fields is set.
type DecisionEvidence []EvidenceItem

// EvidenceItem is one evidence of a decision, by kind.
type EvidenceItem struct {
	WebAuthn *Evidence
	Upstream *UpstreamEvidence
}

// Kind reports the item's kind, or "" when it holds none or both.
func (e EvidenceItem) Kind() Kind {
	switch {
	case e.WebAuthn != nil && e.Upstream == nil:
		return KindWebAuthn
	case e.Upstream != nil && e.WebAuthn == nil:
		return KindUpstream
	}
	return ""
}
