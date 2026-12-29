// Package releaseverify checks a kelso release (ADR-0029): the two signatures over
// the release manifest (kelso-release.txt), the signed build provenance, the SBOMs and every digest the manifest
// lists. `kelso verify` and `kelso-verify` share it.
//
// A release carries:
//
//	kelso-release.txt                     the manifest (format 1), which lists every artefact's digest
//	kelso-release.txt.sigstore.json       a Sigstore bundle over the manifest, from the release workflow's identity,
//	                                      with its transparency-log entry and an RFC 3161 timestamp
//	kelso-release.txt.sig                 an SSH signature (namespace kelso-release) over the manifest by an offline
//	                                      maintainer key listed in allowed_signers
//	kelso-release.provenance.sigstore.json  the signed SLSA provenance: a Sigstore bundle with a DSSE envelope
//	                                      around an in-toto statement, from the isolated build workflow's identity
//
// The Sigstore part is a small verifier of its own, with no dependency beyond the standard library and the Merkle
// proof package: it accepts the one shape the release workflow produces (a v0.3 bundle with a Fulcio certificate,
// an ECDSA P-256 signature, a Rekor v1 entry with an inclusion proof and a signed checkpoint, and RFC 3161
// timestamps) and refuses everything else. Every trust anchor (the Fulcio CAs, the Rekor keys, the timestamp
// authorities, the maintainer keys) is a parameter, so tests use the local stand-in (conformance/testkit/sigstore)
// and nothing contacts a Sigstore service.
package releaseverify
