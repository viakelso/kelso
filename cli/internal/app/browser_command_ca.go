package app

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"net/url"
	"os"
	"slices"
	"strings"

	"viakelso.com/kelso/cli/internal/clierr"
)

// nodeCA names a file of certificates that Node trusts beside its own list. Other programs don't read it.
const nodeCA = "NODE_EXTRA_CA_CERTS"

// commandCA lets a Node command reach a gateway with a self-signed certificate: it returns the variable for the command's
// environment, and what removes the file that it names. The file holds only the certificate that this CLI verified through
// the gateway's pinned identity. A variable that is set already is the person's choice and stays.
//
// Node trusts a certificate from this list for every host, and as an authority unless the certificate says that it is none.
// One that may sign others (CA:TRUE, as openssl makes them by default) would let the holder of the gateway's TLS key pass for
// any site towards this command, so only one that says CA:FALSE is handed over. For the others the person is told what
// trusting it means and decides. A certificate that a private CA signed doesn't help Node without that CA, which the CLI
// has never verified: then, too, the person is told what to set.
func (inv *invocation) commandCA(s *session, address string) ([]string, func(), error) {
	none := func() {}
	if s.trust == nil || inv.env.Environ != nil && slices.ContainsFunc(inv.env.Environ(), func(kv string) bool { return strings.HasPrefix(kv, nodeCA+"=") }) {
		return nil, none, nil
	}
	a, err := url.Parse(address)
	g, gerr := url.Parse(s.trust.Origin())
	last := s.trust.Last()
	if err != nil || gerr != nil || last == nil || last.Certificate == nil || !strings.EqualFold(a.Host, g.Host) {
		return nil, none, nil
	}
	if !selfSigned(last.Certificate) {
		if s.cfg.TLSBindingOnly {
			inv.note("This gateway's certificate is from a private CA. If the command doesn't trust it, set %s to the file of that CA, "+
				"for a Node command such as npx, and run this again. The installer keeps its CA in ca/kelso-ca.pem.", nodeCA)
		}
		return nil, none, nil
	}
	if c := last.Certificate; !c.BasicConstraintsValid || c.IsCA {
		inv.note("This gateway's self-signed certificate may also sign certificates for other sites, so the command doesn't get it. "+
			"If a Node command such as npx refuses the gateway, you can set %s to a copy of the gateway's certificate file and run this again. "+
			"The command then trusts whoever holds the gateway's key for every site it visits. A certificate made with CA:FALSE avoids that.", nodeCA)
		return nil, none, nil
	}
	f, err := os.CreateTemp("", "kelso-gateway-*.pem") // mode 0600
	if err != nil {
		return nil, none, clierr.New("output_failed", clierr.ExitOther, "the gateway's certificate could not be written for the command", "check the temporary folder (TMPDIR)")
	}
	drop := func() { _ = os.Remove(f.Name()) }
	err = pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: last.Certificate.Raw})
	if cerr := f.Close(); err != nil || cerr != nil {
		drop()
		return nil, none, clierr.New("output_failed", clierr.ExitOther, "the gateway's certificate could not be written for the command", "check the temporary folder (TMPDIR)")
	}
	inv.note("The command gets this gateway's self-signed certificate in %s, for this run only.", nodeCA)
	return []string{nodeCA + "=" + f.Name()}, drop, nil
}

// selfSigned reports whether the certificate is signed with its own key. CheckSignatureFrom would refuse one that may not
// sign others.
func selfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}
