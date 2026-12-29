package sigstore

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"viakelso.com/kelso/pkg/releaseverify"
)

// ReleaseOptions say how SignRelease signs; the zero value signs as kelso's release workflows would.
type ReleaseOptions struct {
	// Repository is the repository the workflows run in (default releaseverify.DefaultRepository).
	Repository string
	// Manifest and Provenance change how each bundle is made (refusal tests).
	Manifest, Provenance Options
	// ManifestIdentity and ProvenanceIdentity override the signers (refusal tests).
	ManifestIdentity, ProvenanceIdentity *Identity
}

// SignRelease signs the release tree at dir as the release workflow does: a Sigstore bundle over the manifest from
// the release workflow (with an RFC 3161 timestamp), and the build provenance attestation over every artefact from
// the isolated build workflow. The SSH signature is the maintainer's (MaintainerKey, or ssh-keygen).
func (s *StandIn) SignRelease(dir string, o ReleaseOptions) error {
	if o.Repository == "" {
		o.Repository = releaseverify.DefaultRepository
	}
	manifest, err := os.ReadFile(filepath.Join(dir, releaseverify.ManifestName)) //nolint:gosec // G304: the release being signed
	if err != nil {
		return err
	}
	m, err := releaseverify.ParseManifest(manifest)
	if err != nil {
		return err
	}
	id := GitHubWorkflow(o.Repository, releaseverify.DefaultReleaseWorkflow, m.Version, m.Commit)
	if o.ManifestIdentity != nil {
		id = *o.ManifestIdentity
	}
	bundle, err := s.SignBlob(manifest, id, o.Manifest)
	if err != nil {
		return err
	}
	st, err := GitHubProvenance(releaseverify.Subjects(m), o.Repository, releaseverify.DefaultReleaseWorkflow, m.Version, m.Commit)
	if err != nil {
		return err
	}
	pid := GitHubWorkflow(o.Repository, releaseverify.DefaultBuildWorkflow, m.Version, m.Commit)
	if o.ProvenanceIdentity != nil {
		pid = *o.ProvenanceIdentity
	}
	att, err := s.SignDSSE(InTotoPayloadType, st, pid, o.Provenance)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, releaseverify.BundleName), bundle, 0o644); err != nil { //nolint:gosec // G306: a public release file
		return err
	}
	return os.WriteFile(filepath.Join(dir, releaseverify.AttestationName), att, 0o644) //nolint:gosec // G306: a public release file
}

// MaintainerKey is a throwaway Ed25519 maintainer key that signs as ssh-keygen -Y sign does.
type MaintainerKey struct {
	priv ed25519.PrivateKey
	wire []byte
}

// NewMaintainerKey makes a key.
func NewMaintainerKey() (*MaintainerKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &MaintainerKey{priv: priv, wire: sshString(sshString(nil, []byte("ssh-ed25519")), pub)}, nil
}

// Fingerprint is the key's SHA256 fingerprint.
func (k *MaintainerKey) Fingerprint() string { return releaseverify.Fingerprint(k.wire) }

// AllowedSigner is the key's allowed_signers line for the kelso-release namespace, valid from after to before.
func (k *MaintainerKey) AllowedSigner(principal string, after, before time.Time) string {
	return fmt.Sprintf(`%s namespaces="%s",valid-after="%s",valid-before="%s" ssh-ed25519 %s`, principal,
		releaseverify.SSHNamespace, releaseverify.FormatSSHTime(after), releaseverify.FormatSSHTime(before),
		base64.StdEncoding.EncodeToString(k.wire))
}

// Sign returns the armored SSH signature of msg in namespace.
func (k *MaintainerKey) Sign(namespace string, msg []byte) []byte {
	h := sha512.Sum512(msg)
	signed := []byte("SSHSIG")
	for _, f := range [][]byte{[]byte(namespace), nil, []byte("sha512"), h[:]} {
		signed = sshString(signed, f)
	}
	sig := sshString(sshString(nil, []byte("ssh-ed25519")), ed25519.Sign(k.priv, signed))
	blob := binary.BigEndian.AppendUint32([]byte("SSHSIG"), 1)
	for _, f := range [][]byte{k.wire, []byte(namespace), nil, []byte("sha512"), sig} {
		blob = sshString(blob, f)
	}
	return []byte("-----BEGIN SSH SIGNATURE-----\n" + base64.StdEncoding.EncodeToString(blob) + "\n-----END SSH SIGNATURE-----\n")
}

// SignManifest writes the SSH signature of the release's manifest.
func (k *MaintainerKey) SignManifest(dir string) error {
	manifest, err := os.ReadFile(filepath.Join(dir, releaseverify.ManifestName)) //nolint:gosec // G304: the release being signed
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, releaseverify.SSHSignatureName), k.Sign(releaseverify.SSHNamespace, manifest), 0o644) //nolint:gosec // G306: a public release file
}

func sshString(b, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s))) //nolint:gosec // G115: small lengths
	return append(b, s...)
}
