// Command kelso-release-standin signs a dry-run release with the local Sigstore stand-in
// (conformance/testkit/sigstore) in place of the release workflow's keyless signing, and pins a copy of the
// installer to the dry run's trust (scripts/release/sign-dry.sh runs it; test only, never part of a release, and it
// contacts no Sigstore service):
//
//	kelso-release-standin sign DIR TRUSTED_ROOT
//	    writes DIR's Sigstore bundle over the manifest (release.yml's identity, with an RFC 3161 timestamp) and its
//	    build provenance attestation (release-build.yml's identity) with a stand-in whose keys exist only in this
//	    process, and the stand-in's trusted root to TRUSTED_ROOT
//	kelso-release-standin pin-installer --script FILE --out FILE --release DIR [--verify-from NAME] [--trusted-root FILE] [--allowed-signers FILE]
//	    writes a copy of the installer with the release's kelso-verify digests (every platform the manifest lists),
//	    KELSO_VERIFY_FROM set to NAME (default the release's version), and the given trusted root and maintainer
//	    keys pinned
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"viakelso.com/kelso/conformance/testkit/sigstore"
	"viakelso.com/kelso/pkg/releaseverify"
)

func main() { os.Exit(run(os.Args[1:], os.Stderr)) }

func run(args []string, stderr io.Writer) int {
	var err error
	switch {
	case len(args) == 3 && args[0] == "sign":
		err = sign(args[1], args[2])
	case len(args) > 0 && args[0] == "pin-installer":
		err = pinInstaller(args[1:], stderr)
	default:
		fmt.Fprintln(stderr, "usage: kelso-release-standin sign DIR TRUSTED_ROOT | pin-installer --script FILE --out FILE --release DIR [--trusted-root FILE] [--allowed-signers FILE]")
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "kelso-release-standin:", err)
		return 1
	}
	return 0
}

func sign(dir, rootOut string) error {
	s, err := sigstore.New()
	if err != nil {
		return err
	}
	if err := s.SignRelease(dir, sigstore.ReleaseOptions{}); err != nil {
		return err
	}
	root, err := s.TrustedRoot()
	if err != nil {
		return err
	}
	return os.WriteFile(rootOut, root, 0o644) //nolint:gosec // G306: a public trusted root
}

func pinInstaller(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("pin-installer", flag.ContinueOnError)
	fs.SetOutput(stderr)
	script := fs.String("script", "", "the installer (deploy/install.sh)")
	out := fs.String("out", "", "where the pinned copy goes")
	release := fs.String("release", "", "the release whose kelso-verify builds are pinned")
	root := fs.String("trusted-root", "", "the Sigstore trusted root kelso-verify is told to use")
	signers := fs.String("allowed-signers", "", "the maintainer keys (allowed_signers)")
	from := fs.String("verify-from", "", "KELSO_VERIFY_FROM: the release's directory name under the release base (default its version)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *script == "" || *out == "" || *release == "" || fs.NArg() != 0 {
		return errors.New("pin-installer needs --script, --out and --release")
	}
	data, err := os.ReadFile(filepath.Join(*release, releaseverify.ManifestName))
	if err != nil {
		return err
	}
	m, err := releaseverify.ParseManifest(data)
	if err != nil {
		return err
	}
	pins := sigstore.InstallerPins{VerifierSHA256: map[string]string{}, VerifierFrom: m.Version}
	if *from != "" {
		pins.VerifierFrom = *from
	}
	for _, f := range m.Files {
		if f.Name == "kelso-verify" && (f.OS == "linux" || f.OS == "darwin") {
			pins.VerifierSHA256[f.OS+"_"+f.Arch] = f.SHA256
		}
	}
	if len(pins.VerifierSHA256) == 0 {
		return errors.New("the release has no kelso-verify builds to pin")
	}
	if *root != "" {
		if pins.TrustedRoot, err = filepath.Abs(*root); err != nil {
			return err
		}
	}
	if *signers != "" {
		b, err := os.ReadFile(*signers)
		if err != nil {
			return err
		}
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				pins.AllowedSigners = append(pins.AllowedSigners, l)
			}
		}
	}
	src, err := os.ReadFile(*script)
	if err != nil {
		return err
	}
	pinned, err := sigstore.PinInstaller(src, pins)
	if err != nil {
		return err
	}
	return os.WriteFile(*out, pinned, 0o755) //nolint:gosec // G306: a script, as deploy/install.sh
}
