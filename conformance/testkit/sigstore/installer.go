package sigstore

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// InstallerPins are the trust anchors written into a copy of deploy/install.sh's pinned block, as a release commit
// would write them: the kelso-verify builds (platform "os_arch" -> SHA-256) and where to fetch them, the Sigstore
// trusted root kelso-verify is told to use, and the maintainer keys (allowed_signers lines).
type InstallerPins struct {
	VerifierSHA256 map[string]string
	VerifierFrom   string // KELSO_VERIFY_FROM: the release the builds come from
	VerifierURL    string // the default --verifier-url
	TrustedRoot    string // the default --trusted-root
	AllowedSigners []string
}

// PinInstaller returns script with pins written into its pinned block. Every line it changes must be there exactly
// once, so a change to the installer's layout fails loudly instead of leaving a pin out.
func PinInstaller(script []byte, p InstallerPins) ([]byte, error) {
	out := string(script)
	set := func(line, value string) error {
		if strings.ContainsAny(value, "'\n") {
			return fmt.Errorf("pin installer: %q can't be quoted", value)
		}
		if n := strings.Count(out, "\n"+line+"\n"); n != 1 {
			return fmt.Errorf("pin installer: %d lines %q, want one", n, line)
		}
		out = strings.Replace(out, "\n"+line+"\n", "\n"+line+"'"+value+"'\n", 1)
		return nil
	}
	for _, plat := range slices.Sorted(maps.Keys(p.VerifierSHA256)) {
		if err := set("KELSO_VERIFY_SHA256_"+plat+"=", p.VerifierSHA256[plat]); err != nil {
			return nil, err
		}
	}
	for line, v := range map[string]string{"KELSO_VERIFY_FROM=": p.VerifierFrom, "VERIFIER_URL=": p.VerifierURL,
		"TRUSTED_ROOT=": p.TrustedRoot} {
		if v == "" {
			continue
		}
		if err := set(line, v); err != nil {
			return nil, err
		}
	}
	const end = "\n# END allowed_signers\n"
	if strings.Count(out, end) != 1 {
		return nil, fmt.Errorf("pin installer: want one %q", strings.TrimSpace(end))
	}
	var lines bytes.Buffer
	for _, l := range p.AllowedSigners {
		if strings.Contains(l, "\n") || strings.HasPrefix(l, "EOF") {
			return nil, fmt.Errorf("pin installer: bad allowed_signers line %q", l)
		}
		lines.WriteString("\n" + l)
	}
	return []byte(strings.Replace(out, end, lines.String()+end, 1)), nil
}
