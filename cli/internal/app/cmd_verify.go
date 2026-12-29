package app

import (
	"context"
	"errors"
	"time"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/pkg/releaseverify"
)

// codeReleaseInvalid: a release that does not verify (exit 1, after the report).
const codeReleaseInvalid = "release_invalid"

func init() {
	register(&command{
		name:    "verify",
		summary: "Verify a downloaded release: both signatures over its manifest, the build provenance, the SBOMs and every digest",
		// ADR-0029: the Sigstore bundle from the release workflow (identity, transparency log, RFC 3161 timestamp),
		// the SSH signature by a maintainer key valid at that timestamp, the signed build provenance and the release build's
		// statement, whose subjects must both be the manifest's artefacts, one SPDX and one CycloneDX SBOM per
		// binary, archive and image, and every file against the manifest. Offline; trusts only what it carries
		// or is given.
		examples: []string{
			"kelso verify ./kelso-v1.2.3",
			"kelso verify ./kelso-v1.2.3 --signer-fingerprint SHA256:…",
			"kelso verify dist/releases/v1.2.3 --trusted-root trusted_root.json --allowed-signers allowed_signers",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "dir"}}, Flags: []argv.Flag{
			{Name: "trusted-root", Kind: argv.String, Help: "a Sigstore trusted root (trusted_root.json) instead of the built-in one"},
			{Name: "allowed-signers", Kind: argv.String, Help: "the maintainer keys (an allowed_signers file) instead of the built-in ones"},
			{Name: "signer-fingerprint", Kind: argv.String, Help: "accept only the maintainer key with this fingerprint (SHA256:…, as ssh-keygen -l prints it)"},
			{Name: "repository", Kind: argv.String, Help: "the repository the release workflows run in (default " + releaseverify.DefaultRepository + ")"},
		}},
		run: runVerify,
	})
}

// verifyResult is what `kelso verify` prints.
type verifyResult struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	Verified  bool   `json:"verified"`
	Signature struct {
		Identity  string    `json:"identity"`
		LogIndex  int64     `json:"log_index"`
		Timestamp time.Time `json:"timestamp"`
	} `json:"sigstore"`
	Maintainer struct {
		Principal   string `json:"principal"`
		Fingerprint string `json:"fingerprint"`
	} `json:"maintainer"`
	Provenance string   `json:"provenance_identity,omitempty"`
	Checked    int      `json:"checked"`
	Problems   []string `json:"problems,omitempty"`
}

func runVerify(_ context.Context, inv *invocation) error {
	dir := inv.str("dir")
	if dir == "" {
		return clierr.Usage("give the release directory: kelso verify DIR")
	}
	p, err := releaseverify.LoadPolicy(releaseverify.Sources{TrustedRoot: inv.str("trusted_root"),
		AllowedSigners: inv.str("allowed_signers"), SignerPin: inv.str("signer_fingerprint"),
		Repository: inv.str("repository")}, true)
	if errors.Is(err, releaseverify.ErrNoTrustedRoot) || errors.Is(err, releaseverify.ErrNoSigners) {
		return clierr.Usage(err.Error())
	}
	if err != nil {
		return clierr.New(codeReleaseInvalid, clierr.ExitOther, err.Error(), "")
	}
	r, err := releaseverify.VerifyRelease(dir, p)
	if err != nil {
		return clierr.New(codeReleaseInvalid, clierr.ExitOther, "the release does not verify: "+err.Error(),
			"do not install it; get the release again from its official location")
	}
	s := r.Signatures
	var out verifyResult
	out.Version, out.Commit, out.Verified = s.Manifest.Version, s.Manifest.Commit, len(r.Problems) == 0
	out.Signature.Identity, out.Signature.LogIndex, out.Signature.Timestamp = s.Identity, s.LogIndex, s.SignedAt
	out.Maintainer.Principal, out.Maintainer.Fingerprint = s.SSHPrincipal, s.SSHKey
	out.Provenance, out.Checked, out.Problems = r.ProvenanceIdentity, r.Checked, r.Problems
	if err := inv.print(out, nil); err != nil {
		return err
	}
	if len(r.Problems) > 0 {
		return clierr.New(codeReleaseInvalid, clierr.ExitOther, "the release does not verify: "+r.Problems[0],
			"the report lists every problem; do not install it")
	}
	return nil
}
