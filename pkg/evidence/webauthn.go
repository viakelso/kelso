package evidence

import (
	"crypto"
	"crypto/subtle"
	"errors"

	pk "viakelso.com/kelso/pkg/passkey"
)

// Limits on the WebAuthn parts of evidence (pkg/passkey).
const (
	MaxClientDataBytes = pk.MaxClientDataBytes
	MaxAuthDataBytes   = pk.MaxAuthDataBytes
	MaxCOSEKeyBytes    = pk.MaxCOSEKeyBytes
	MinRSABits         = pk.MinRSABits
)

// COSE algorithms accepted for passkeys.
const (
	AlgES256   = pk.AlgES256
	AlgEdDSA   = pk.AlgEdDSA
	AlgEd25519 = pk.AlgEd25519
	AlgRS256   = pk.AlgRS256
)

// Authenticator data flags (WebAuthn §6.1).
const (
	FlagUP = pk.FlagUP
	FlagUV = pk.FlagUV
	FlagBE = pk.FlagBE
	FlagBS = pk.FlagBS
	FlagAT = pk.FlagAT
	FlagED = pk.FlagED
)

// ErrAssertion is wrapped by every VerifyAssertion failure. The wrapped reason is structural and never quotes the
// evidence.
var ErrAssertion = errors.New("evidence: assertion invalid")

func fail(reason string) error { return errors.Join(ErrAssertion, errors.New(reason)) }

// Key is the registered passkey an assertion is verified against (from the PasskeyKeys port).
type Key = pk.Key

// Verified is the result of a successful VerifyAssertion.
type Verified struct {
	Statement Statement // the approved statement (the batch item for batch evidence)
	Index     int       // index into the batch, or 0
	InBatch   bool
	Batch     Batch // the whole batch, when InBatch
	SignCount uint32
	Flags     byte
	// Who is the decider the evidence names. It is not covered by the signature: the approval service must check
	// that the credential belongs to Who and that Who may decide.
	Who string
}

// VerifyAssertion verifies approval evidence against a registered passkey (06 Approval statement): the statement
// or batch decodes, the credential id matches, the client data has type webauthn.get, the challenge
// SHA-256("kelso-approval-v2" || st), the expected origin and no cross-origin flag, the authenticator data has the
// RP ID hash and the UP and UV flags, and the signature over authenticatorData || SHA-256(clientDataJSON) verifies.
//
// It doesn't check the statement against the approval (workspace, approval id, expiry, eligibility of the decider,
// consumption of the nonce), nor that the credential belongs to ev.Who (returned as Verified.Who, unsigned): that
// is the approval service's job, on the returned values. Sign counters are
// advisory and only returned.
func VerifyAssertion(ev Evidence, k Key) (Verified, error) {
	var v Verified
	if len(k.CredentialID) == 0 || k.RPID == "" || k.Origin == "" {
		return v, fail("incomplete key")
	}
	if subtle.ConstantTimeCompare(ev.Cred, k.CredentialID) != 1 {
		return v, fail("credential id mismatch")
	}
	// The statement or batch.
	if ev.I == nil {
		s, err := DecodeStatement(ev.ST)
		if err != nil {
			return v, errors.Join(ErrAssertion, err)
		}
		v.Statement = s
	} else {
		b, err := DecodeBatch(ev.ST)
		if err != nil {
			return v, errors.Join(ErrAssertion, err)
		}
		if *ev.I >= uint(len(b.Items)) {
			return v, fail("batch index out of range")
		}
		v.InBatch, v.Batch, v.Index, v.Statement = true, b, int(*ev.I), b.Items[*ev.I]
	}
	ad, err := pk.Verify(pk.Assertion{Cred: ev.Cred, AD: ev.WA.AD, CDJ: ev.WA.CDJ, Sig: ev.WA.Sig},
		Challenge(ev.ST), k)
	if err != nil {
		return v, errors.Join(ErrAssertion, err)
	}
	v.SignCount, v.Flags, v.Who = ad.SignCount, ad.Flags, ev.Who
	return v, nil
}

// AuthenticatorData is the parsed fixed part of WebAuthn authenticator data.
type AuthenticatorData = pk.AuthenticatorData

// ParseAuthenticatorData parses assertion authenticator data (passkey.ParseAuthenticatorData).
func ParseAuthenticatorData(ad []byte) (AuthenticatorData, error) {
	return pk.ParseAuthenticatorData(ad)
}

// ParsePublicKey parses a passkey's COSE_Key (passkey.ParsePublicKey).
func ParsePublicKey(coseKey []byte) (crypto.PublicKey, int, error) {
	return pk.ParsePublicKey(coseKey)
}

// checkClientData checks clientDataJSON for an approval's challenge (passkey.CheckClientData).
func checkClientData(cdj, challenge []byte, origin string) error {
	if err := pk.CheckClientData(cdj, challenge, origin); err != nil {
		return errors.Join(ErrAssertion, err)
	}
	return nil
}
