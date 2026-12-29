# ADR-0025: Pin a long-lived gateway identity key, not the TLS key

- Status: accepted
- Date: 2026-12-06
- Deciders: maintainers
- Related: [06 Gateway identity and TLS](../design/06-broker-protocol-and-grants.md#gateway-identity-and-tls),
  [06 Registration](../design/06-broker-protocol-and-grants.md#registration),
  [13 discovery](../design/13-public-api-and-integrations.md)

## Context

Brokers and the `kelso` CLI pinned the SHA-256 of the gateway's TLS SubjectPublicKeyInfo (SPKI). The join token
carried it, the broker checked it on `Register` and on every tunnel connection, and `pkg/sas.Derive` mixed it into the
short authentication string (SAS) that pins a broker before a credential is sealed to it.

TLS keys don't live long. ACME clients generate a new key on every renewal by default (every 60–90 days, or more often
with short-lived certificates), and tailnet certificates do the same. After a renewal:

- every broker refuses the gateway, and tunnels stay down until someone re-pins each broker by hand;
- the CLI either refuses or warns, replaces the pin and drops its broker pins;
- every SAS computed with the old hash no longer matches what `kelso-broker join` printed, so `kelso credential put`
  can't verify any broker that joined before the renewal.

Turning off key reuse is a fragile workaround: operators don't control it behind a managed proxy or a tailnet, and it
still breaks on the first forced reissue.

## Decision

1. **Gateway identity key.** Each gateway deployment has one long-lived Ed25519 key, separate from TLS, created by
   `kelso-gateway init` and held through `KeyWrapper` with the new purpose `gateway-identity`. It is not tenant-scoped,
   so it is stored under the reserved tenant id `ten_deployment`. Its fingerprint is `gid = SHA-256(identity_pub)`.
   It has no scheduled rotation.
2. **TLS binding.** The identity key signs a COSE_Sign1 over dCBOR, `{v: 1, origin, spki: [+ sha256], iat, exp}`,
   that lists the SPKI hashes the gateway may present: the current key and optionally the next one. `exp − iat` is
   at most 30 days. Verifiers allow 5 minutes of clock skew on `iat` only (`iat ≤ now + 5 min`), because the gateway
   serves a binding as soon as it signs it; `exp` has no tolerance. The gateway re-signs it daily and whenever its
   key set changes. Behind a TLS-terminating proxy it learns the keys from watched certificate files or from
   `kelso-gateway tls bind --cert <file>`, which an ACME deploy hook runs.
3. **What is pinned.** Join tokens carry `gid` instead of the SPKI hash, and the trust bundle's `gateway_spki` field
   becomes `gateway_identity` (the `gid`; `api/cddl/grant.cddl`, `grant.TrustBundle.GatewayIdentity`), so certificate
   renewals change neither the bundle nor its hash. Brokers and the CLI pin the identity key.
   On every connection they fetch `/.well-known/kelso` over that same TLS connection, with no redirects, and accept
   it only if the presented SPKI is in an unexpired binding that the pinned key signed. Otherwise they fail closed
   with `tls_binding_missing`. Normal certificate validation still applies. A self-signed install disables it
   explicitly, and then the binding alone authenticates the gateway.
4. **The SAS covers `gid`, not the SPKI hash.** The tag becomes `kelso-sas-v2`. Each broker record keeps the `gid` it
   joined under (`join_gid`). The CLI recomputes the SAS with `join_gid` after checking that `join_gid` is its pinned
   key or a key on the verified chain to it.
5. **Identity rotation.** The old key signs `{v: 1, prev: gid_old, next: identity_pub_new, iat}`, and
   `/.well-known/kelso` publishes the chain of these statements. A client accepts a new key only through an unbroken
   chain from the key it pinned. If the old key may be compromised, nobody trusts the chain: every broker and CLI
   re-pins locally with an explicit fingerprint. Broker SAS values keep verifying across a rotation because they
   use `join_gid`. A broker that re-joins gets a new SAS.

## What changes in the code

**`pkg/sas`:**

- `Tag = "kelso-sas-v2"`.
- `Derive(identityPub, sealingPub, gatewayIdentitySHA256 []byte, joinTokenID string)` keeps the same shape and
  checks. Only the third parameter's meaning and name change. Update the package and function doc comments.
- `SealingKeyMessage` is unchanged.
- Regenerate `api/testvectors/sas.json` with the new tag and `gid` inputs. The fields `gateway_spki_sha256` become
  `gateway_identity_sha256`. The TypeScript tests read the same file.

**New `pkg/gatewayid`:**

- `BindingMessage(Binding) []byte` and `SignBinding(ctx, signer, Binding)`.
- `VerifyBinding(identityPub, coseBytes, origin, presentedSPKISHA256, now) error`. It checks the signature, `v`,
  `origin`, `iat ≤ now + 5 min` and `now < exp` (`ClockSkew`), `exp − iat ≤ 30 days` and that the presented SPKI is
  in `spki`. It returns `ErrBindingMissing` or `ErrBindingExpired`.
- `SignRotation` and `VerifyChain(pinnedGID, chain, currentPub) error`.
- Fixed vectors in `api/testvectors/gatewayid.json`.
- `api/cddl/gatewayid.cddl` for both structures.

**CLI (`cli/`):**

- **Pin.** Store `gateway_identity` (the `gid`) instead of the SPKI hash. First login trusts on first use and prints
  the `kelso-gw:` fingerprint. `kelso login --gateway-identity <fp>` verifies it instead.
- **Every connection.** A custom `VerifyConnection` fetches `/.well-known/kelso` on the same connection
  (`CheckRedirect` returns an error) and runs `gatewayid.VerifyBinding`. Discovery stops following redirects.
- **TLS key change.** A changed SPKI with a valid binding is silent. The warning, re-pin and `cfg.Pins` wipe in
  `cmd_auth.go` go away. The CLI never wipes broker pins because of TLS.
- **Identity change.** Accept it only with a chain that `VerifyChain` accepts from the pinned `gid`. Otherwise refuse
  unless the user passes `--gateway-identity <new fp>`. Even then, the CLI keeps the broker pins and re-checks each
  broker's `join_gid` at its next use.
- **Sealing.** `credential put` computes the SAS with `join_gid` from SealTarget, after the chain check.
- **Help text.** Fix the pointer to the non-existent `kelso brokers join-token`.

**Contracts to change in the same block:**

- **OpenAPI.**
  - The join token response replaces `gateway_spki` with `gateway_identity`.
  - The trust bundle (`api/cddl/grant.cddl`, `pkg/grant.TrustBundle`) replaces `gateway_spki` with
    `gateway_identity`.
  - `SealTarget` and `Broker` gain `join_gid`.
  - A `WellKnown` schema adds `gateway_identity_pub`, `tls_binding` (base64url COSE) and `identity_chain`.
  - Error code `tls_binding_missing`.
- **`tunnel.proto`.** Update the comments on `Register` (TLS check) and on `RegisterResult.sas` (derivation).
- **`pkg/keywrap`.** `PurposeGatewayIdentity = "gateway-identity"` and `TenantDeployment = "ten_deployment"`.

**Where the other sides land:**

- **Broker (BT).** Join stores `gid` from the token. The tunnel and `Register` verify the binding through
  `pkg/gatewayid`, both at join and on every reconnect. `kelso-broker trust repin --gateway-identity <fp>` re-pins.
- **Gateway (GW).**
  - `kelso-gateway init` creates the key.
  - The gateway signs and refreshes the binding from the certificates it loads or the watched files, and serves
    `/.well-known/kelso`.
  - It provides `kelso-gateway tls bind` and `kelso-gateway identity rotate`.
  - Broker records store `join_gid`.

## Consequences

- TLS renewals, including ones that change the key, need no action from brokers, CLI users or the SAS.
- There is one more long-lived secret to protect. It signs only bindings and rotation statements, never grants or
  tokens, and lives behind `KeyWrapper` like the other signing keys.
- A gateway behind a TLS-terminating proxy needs the deploy hook or a watched file. Without one, the first key change
  fails closed with an error that names the command, instead of silently breaking pins.
- An attacker who holds the TLS key but not the identity key can't impersonate the gateway to a pinned client. An
  attacker who holds the identity key can, until clients re-pin, just as they could with the TLS key before.
- Every connection makes one extra request. Clients cache the binding per connection, so it is fetched once per TLS
  session.

## Alternatives considered

- **Keep pinning the SPKI, and require operators to reuse the TLS key.** Many ACME clients and tailnet
  certificates don't allow it, and the next forced reissue breaks everything again.
- **Pin the CA or issuer instead of the key.** That trusts every certificate the CA issues for the name, and it
  says nothing about the key the SAS is meant to bind.
- **Drop the gateway from the SAS.** The SAS would then not show which gateway a broker joined, so a broker joined to
  a different gateway would look the same.
- **Put the identity key in a certificate extension or an RFC 7250 raw public key.** That needs control of
  certificate issuance or TLS stacks that clients and proxies don't commonly support.
