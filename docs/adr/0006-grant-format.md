# ADR-0006: Grants are COSE_Sign1 over deterministic CBOR, bound to the exact request

- Status: accepted
- Date: 2026-12-05
- Related: [06 grant format](../design/06-broker-protocol-and-grants.md#grant-format)

## Context

The broker must execute only what the gateway authorised, exactly as authorised, once. The statement travels over the
tunnel, must be verifiable with a public key pinned at the broker, and must carry binary hashes and optional
approval evidence. Candidates: macaroons, Biscuit, JWT/JWS, HTTP Message Signatures, COSE.

## Decision

A grant is a COSE_Sign1 (RFC 9052) structure, signed with Ed25519, over a deterministically encoded CBOR map
(RFC 8949 §4.2.1) specified in CDDL. It has one audience (a broker id), one tenant, a 16-byte single-use id, a
lifetime of at most 60 s, one action, and a request hash the broker recomputes over the method, URL, headers and
body it is asked to send. It carries the act-chain summary, the deciding rules and optional approval evidence.

## Consequences

- Compact, unambiguous binary hashes; mature Go libraries (`fxamacker/cbor`, `veraison/go-cose`).
- Exact request binding: the gateway can't get one request authorised and send another.
- No holder-side attenuation. If client-held capability tokens are needed later, Biscuit is reconsidered for that
  use.
- Test vectors and fuzz targets for encoding and verification are part of the format.

## Alternatives considered

- **Macaroons:** HMAC-based, so they need a shared key; their strength (holder attenuation) is unused here.
- **Biscuit:** public-key and attenuable, but brings a Datalog engine into the broker TCB, and the Go
  implementation lagged the spec in 2026.
- **JWT/JWS:** workable but weaker for binary binding (base64 strings, JSON canonicalisation, `alg` confusion
  history).
- **HTTP Message Signatures (RFC 9421):** binds HTTP messages only; grants also cover tool calls and credential
  operations.
