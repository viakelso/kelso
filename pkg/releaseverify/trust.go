package releaseverify

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
)

// The trust anchors built into kelso verify and kelso-verify. Both change only by a signed commit
// (scripts/release/signing.md).
var (
	//go:embed trust/trusted_root.json
	trustedRootJSON []byte
	//go:embed trust/allowed_signers
	allowedSignersFile []byte
)

// ErrNoTrustedRoot: this build carries no Sigstore trusted root. The public-good root is pinned before the first
// published release; until then a trusted root must be given (a dry run's stand-in).
var ErrNoTrustedRoot = errors.New("no Sigstore trusted root is built in yet (it is pinned before the first published release); give one with --trusted-root")

// ErrNoSigners: the built-in allowed_signers lists no maintainer key yet.
var ErrNoSigners = errors.New("no maintainer key is built in yet (the first key ceremony precedes the first published release); give --allowed-signers")

// BuiltinTrustedRoot is the Sigstore trusted root this build carries.
func BuiltinTrustedRoot() (*TrustedRoot, error) {
	if len(trustedRootJSON) == 0 {
		return nil, ErrNoTrustedRoot
	}
	return ParseTrustedRoot(trustedRootJSON)
}

// BuiltinAllowedSigners returns the allowed_signers file this build carries.
func BuiltinAllowedSigners() []byte { return allowedSignersFile }

// BuiltinSigners are the maintainer keys this build carries.
func BuiltinSigners() ([]AllowedSigner, error) {
	s, err := ParseAllowedSigners(allowedSignersFile)
	if err != nil {
		return nil, err
	}
	if len(s) == 0 {
		return nil, ErrNoSigners
	}
	return s, nil
}

// Sources say where a policy's trust anchors come from; empty fields take the built-in ones.
type Sources struct {
	TrustedRoot    string // a trusted_root.json file
	AllowedSigners string // an allowed_signers file
	SignerPin      string // SHA256:… of the one maintainer key accepted
	Repository     string // the repository the release workflows run in
}

// LoadPolicy builds kelso's release policy from the built-in anchors and src. needSigners is false for a check of
// the Sigstore bundle alone.
func LoadPolicy(src Sources, needSigners bool) (Policy, error) {
	p := DefaultPolicy()
	if src.Repository != "" {
		p.Repository = src.Repository
	}
	if src.SignerPin != "" {
		if !reFingerprint.MatchString(src.SignerPin) {
			return p, errors.New("a signer fingerprint is SHA256:<43 base64 characters>, as ssh-keygen -l prints it")
		}
		p.SignerPin = src.SignerPin
	}
	var err error
	if src.TrustedRoot != "" {
		data, err := ReadFile(src.TrustedRoot, MaxTrustedRootSize)
		if err != nil {
			return p, err
		}
		if p.Root, err = ParseTrustedRoot(data); err != nil {
			return p, err
		}
	} else if p.Root, err = BuiltinTrustedRoot(); err != nil {
		return p, err
	}
	if !needSigners {
		return p, nil
	}
	if src.AllowedSigners != "" {
		data, err := ReadFile(src.AllowedSigners, MaxAllowedSignersSize)
		if err != nil {
			return p, err
		}
		if p.Signers, err = ParseAllowedSigners(data); err != nil {
			return p, err
		}
		if len(p.Signers) == 0 {
			return p, errors.New("allowed signers: no key")
		}
	} else if p.Signers, err = BuiltinSigners(); err != nil {
		return p, err
	}
	return p, nil
}

var reFingerprint = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)

// ReadFile reads a file the user named, up to limit bytes.
func ReadFile(p string, limit int64) ([]byte, error) {
	f, err := os.Open(p) //nolint:gosec // G304: a file the user named
	if err == nil {
		defer f.Close()
		var b []byte
		if b, err = io.ReadAll(io.LimitReader(f, limit+1)); err == nil {
			if int64(len(b)) > limit {
				return nil, fmt.Errorf("%s: too large", p)
			}
			return b, nil
		}
	}
	return nil, err
}
