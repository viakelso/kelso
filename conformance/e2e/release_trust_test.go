package e2e

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"viakelso.com/kelso/conformance/testkit/sigstore"
)

// e2eCommit is the source commit test releases name.
const e2eCommit = "e2e0e2e0e2e0e2e0e2e0e2e0e2e0e2e0e2e0e2e0"

// trust is what the installer under test trusts: a stand-in Sigstore (its trusted root in a file), a throwaway
// maintainer key, and the kelso-verify this run built, all written into a copy of deploy/install.sh's pinned block
// (installScript). Test releases are signed by both (testRelease.sign).
var trust struct {
	standIn    *sigstore.StandIn
	key        *sigstore.MaintainerKey
	root       string // the trusted root file
	signerLine string
	verifier   string // kelso-verify's SHA-256
}

// setupTrust creates the trust anchors in dir and writes the pinned installer there; installScript points at it.
func setupTrust(dir, verifier string) error {
	var err error
	if trust.standIn, err = sigstore.New(); err != nil {
		return err
	}
	if trust.key, err = sigstore.NewMaintainerKey(); err != nil {
		return err
	}
	root, err := trust.standIn.TrustedRoot()
	if err != nil {
		return err
	}
	trust.root = filepath.Join(dir, "trusted_root.json")
	if err := os.WriteFile(trust.root, root, 0o600); err != nil {
		return err
	}
	now := time.Now()
	trust.signerLine = trust.key.AllowedSigner("release@example.org", now.AddDate(0, 0, -1), now.AddDate(0, 0, 7))
	bin, err := os.ReadFile(verifier)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(bin)
	trust.verifier = hex.EncodeToString(sum[:])
	script, err := os.ReadFile(filepath.Join(repoRoot, "deploy", "install.sh"))
	if err != nil {
		return err
	}
	pinned, err := sigstore.PinInstaller(script, sigstore.InstallerPins{
		VerifierSHA256: map[string]string{runtime.GOOS + "_" + runtime.GOARCH: trust.verifier},
		VerifierURL:    "file://" + verifier, TrustedRoot: trust.root, AllowedSigners: []string{trust.signerLine}})
	if err != nil {
		return fmt.Errorf("pin the installer: %w", err)
	}
	installScript = filepath.Join(dir, "install.sh")
	return os.WriteFile(installScript, pinned, 0o600) //nolint:gosec // G703: dir is TestMain's temp dir
}
