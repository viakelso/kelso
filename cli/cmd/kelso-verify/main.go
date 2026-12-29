// Command kelso-verify checks kelso releases (ADR-0029). It is the small verifier deploy/install.sh pins by digest:
// the installer runs only the build whose SHA-256 it carries, never one a release names, and checks the SSH
// signature itself with ssh-keygen at the time this prints.
//
//	kelso-verify bundle [--trusted-root FILE] MANIFEST BUNDLE
//	    checks the Sigstore bundle over the manifest (the release workflow's identity for the manifest's version
//	    and commit, the transparency-log inclusion, an RFC 3161 timestamp from a trusted authority) and prints the
//	    verified signed time, UTC, as ssh-keygen's -O verify-time= reads it (YYYYMMDDHHMMSSZ)
//	kelso-verify release [--trusted-root FILE] [--allowed-signers FILE] [--signer-fingerprint SHA256:…] DIR
//	    everything `kelso verify` checks: both signatures, the provenance, the SBOMs and every digest
//
// It carries no version string, so the same source and toolchain give the same bytes in every release, and the
// installer's pin changes only when the verifier does.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"viakelso.com/kelso/pkg/releaseverify"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

const usage = `usage:
  kelso-verify bundle [--trusted-root FILE] [--repository URL] MANIFEST BUNDLE
  kelso-verify release [--trusted-root FILE] [--allowed-signers FILE] [--signer-fingerprint SHA256:…] [--repository URL] DIR
`

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	fs := flag.NewFlagSet("kelso-verify "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	var src releaseverify.Sources
	fs.StringVar(&src.TrustedRoot, "trusted-root", "", "a Sigstore trusted root (trusted_root.json) instead of the built-in one")
	fs.StringVar(&src.Repository, "repository", "", "the repository the release workflows run in (default "+releaseverify.DefaultRepository+")")
	var err error
	switch args[0] {
	case "bundle":
		if err = fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 2 {
			fmt.Fprint(stderr, usage)
			return 2
		}
		err = bundle(src, fs.Arg(0), fs.Arg(1), stdout)
	case "release":
		fs.StringVar(&src.AllowedSigners, "allowed-signers", "", "the maintainer keys (allowed_signers) instead of the built-in ones")
		fs.StringVar(&src.SignerPin, "signer-fingerprint", "", "accept only the maintainer key with this fingerprint (SHA256:…)")
		if err = fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			fmt.Fprint(stderr, usage)
			return 2
		}
		err = release(src, fs.Arg(0), stdout)
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "kelso-verify:", err)
		return 1
	}
	return 0
}

func bundle(src releaseverify.Sources, manifestPath, bundlePath string, stdout io.Writer) error {
	p, err := releaseverify.LoadPolicy(src, false)
	if err != nil {
		return err
	}
	manifest, err := releaseverify.ReadFile(manifestPath, releaseverify.MaxManifestSize)
	if err != nil {
		return err
	}
	b, err := releaseverify.ReadFile(bundlePath, releaseverify.MaxBundleSize)
	if err != nil {
		return err
	}
	_, v, err := releaseverify.VerifyBundle(manifest, b, p)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, releaseverify.FormatSSHTime(v.Time))
	return err
}

func release(src releaseverify.Sources, dir string, stdout io.Writer) error {
	p, err := releaseverify.LoadPolicy(src, true)
	if err != nil {
		return err
	}
	r, err := releaseverify.VerifyRelease(dir, p)
	if err != nil {
		return err
	}
	for _, line := range r.Problems {
		fmt.Fprintln(stdout, "FAIL", line)
	}
	if len(r.Problems) > 0 {
		return fmt.Errorf("%s %s does not verify: %d problems", r.Signatures.Manifest.Version, dir, len(r.Problems))
	}
	s := r.Signatures
	fmt.Fprintf(stdout, "kelso %s (%s) verified\n", s.Manifest.Version, s.Manifest.Commit)
	fmt.Fprintf(stdout, "  Sigstore: %s, log index %d, signed %s\n", s.Identity, s.LogIndex, s.SignedAt.Format("2006-01-02T15:04:05.000Z"))
	fmt.Fprintf(stdout, "  SSH:      %s (%s)\n", s.SSHPrincipal, s.SSHKey)
	fmt.Fprintf(stdout, "  build provenance: %s\n", r.ProvenanceIdentity)
	_, err = fmt.Fprintf(stdout, "  %d artefacts, SBOMs and statements checked\n", r.Checked)
	return err
}
