// Package webauthn is the gateway's WebAuthn relying party (05 Human authentication): it builds ceremony options and
// verifies registration and assertion responses. It wraps github.com/go-webauthn/webauthn so no other package
// imports it; callers see only the types of this package.
//
// The relying party is strict, by design rather than by configuration:
//
//   - one origin per relying party, compared byte for byte with clientDataJSON.origin (no port normalisation, no
//     case folding, no related or top-level origins, crossOrigin must be false);
//   - the RP ID hash in authenticatorData must be SHA-256 of the configured RP ID;
//   - user presence and user verification are required in every ceremony (userVerification: required);
//   - only ES256 (-7, P-256) and Ed25519 (-8 EdDSA, -19 Ed25519) credential keys are accepted;
//   - credentials are discoverable (residentKey: required) and attestation is "none": kelso doesn't judge
//     authenticator models, and a packed self-attestation is still checked for consistency;
//   - a sign counter that doesn't increase (when either side is non-zero) is refused as a possible clone.
//
// Challenges are chosen by the caller (the authn package stores them single-use). Errors are *Error with a
// [Reason]; their messages never include the challenge, client data or key material.
package webauthn

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

// COSE algorithms kelso accepts for passkeys (05 Human authentication: ES256 or Ed25519).
const (
	AlgES256   = -7
	AlgEdDSA   = -8
	AlgEd25519 = -19
)

// Limits on what is parsed from untrusted input. They are far above anything an authenticator sends and keep
// parsing bounded.
const (
	MaxResponseBytes     = 64 << 10 // a registration or assertion response as JSON
	MaxCredentialIDBytes = 1023     // WebAuthn L3 §5.8.3: credential ids are at most 1023 bytes
	ChallengeBytes       = 32
	maxClientDataBytes   = 8 << 10
)

// Reason says why a ceremony was refused. Callers map every reason to the same public error (a refused passkey);
// the reason is for tests and for the audit entry of a failed attempt.
type Reason string

// Reasons.
const (
	ReasonMalformed    Reason = "malformed"     // the response can't be parsed
	ReasonType         Reason = "type"          // clientDataJSON.type is not the expected ceremony
	ReasonChallenge    Reason = "challenge"     // clientDataJSON.challenge differs
	ReasonOrigin       Reason = "origin"        // clientDataJSON.origin differs, or crossOrigin/topOrigin set
	ReasonRPID         Reason = "rp_id"         // rpIdHash differs
	ReasonUserPresence Reason = "user_presence" // UP flag missing
	ReasonUserVerified Reason = "user_verified" // UV flag missing
	ReasonAlgorithm    Reason = "algorithm"     // a key algorithm outside ES256/Ed25519
	ReasonCredential   Reason = "credential"    // the credential id doesn't match the expected one
	ReasonSignature    Reason = "signature"     // signature or attestation statement doesn't verify
	ReasonCounter      Reason = "counter"       // the sign counter didn't increase
	ReasonBackup       Reason = "backup"        // BS without BE, or BE differs from the registered value
	ReasonAttestation  Reason = "attestation"   // an attestation format other than none or packed
)

// Error is a refused ceremony.
type Error struct {
	Reason Reason
}

func (e *Error) Error() string { return "webauthn: refused (" + string(e.Reason) + ")" }

// Is lets errors.Is match any *Error with the same reason.
func (e *Error) Is(target error) bool {
	var t *Error
	return errors.As(target, &t) && t.Reason == e.Reason
}

func refused(r Reason) error { return &Error{Reason: r} }

// ReasonOf returns the reason of a refused ceremony, or "" for other errors.
func ReasonOf(err error) Reason {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return ""
}

// RelyingParty is one relying party: the RP ID and the single web origin ceremonies must come from.
type RelyingParty struct {
	ID     string // e.g. "kelso.example.org"
	Origin string // e.g. "https://kelso.example.org"
	Name   string // shown by some authenticators
}

// Validate checks that the origin is scheme://host[:port] (https, or http for localhost) and that the RP ID is
// the origin's host or a parent domain of it, never an IP address.
func (rp RelyingParty) Validate() error {
	u, err := url.Parse(rp.Origin)
	if err != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil ||
		u.Scheme+"://"+u.Host != rp.Origin {
		return errors.New("webauthn: origin must be scheme://host[:port]")
	}
	host := u.Hostname()
	if net.ParseIP(host) != nil || host != strings.ToLower(host) {
		return errors.New("webauthn: origin host must be a lower-case domain name")
	}
	local := host == "localhost" || strings.HasSuffix(host, ".localhost")
	if u.Scheme != "https" && (u.Scheme != "http" || !local) {
		return errors.New("webauthn: origin must use https (http only for localhost)")
	}
	if rp.ID == "" || (host != rp.ID && !strings.HasSuffix(host, "."+rp.ID)) {
		return errors.New("webauthn: rp id must be the origin's host or a parent domain of it")
	}
	return nil
}

// User is the account a credential is created for. Handle is the opaque user handle (no personal data).
type User struct {
	Handle      []byte
	Name        string
	DisplayName string
}

// Credential is a registered public key credential.
type Credential struct {
	ID         []byte
	PublicKey  []byte // COSE_Key
	Alg        int32  // COSE algorithm
	SignCount  uint32
	AAGUID     []byte
	Transports []string
	// BackupEligible (BE) is fixed for the life of a credential: an assertion with another value is refused.
	// BackupState (BS) may change; Verified reports the current one.
	BackupEligible bool
	BackupState    bool
}

// Descriptor is a credential as listed in allowCredentials or excludeCredentials.
type Descriptor struct {
	ID         []byte
	Transports []string
}

// NewChallenge is a fresh random challenge from crypto/rand.
func NewChallenge() []byte {
	b := make([]byte, ChallengeBytes)
	randRead(b)
	return b
}

// CreationOptions returns PublicKeyCredentialCreationOptionsJSON (WebAuthn L3) for a registration ceremony.
func (rp RelyingParty) CreationOptions(challenge []byte, u User, exclude []Descriptor, timeoutMS int) (json.RawMessage, error) {
	if len(challenge) < 16 || len(u.Handle) == 0 || len(u.Handle) > 64 {
		return nil, errors.New("webauthn: creation options need a challenge of 16+ bytes and a 1-64 byte user handle")
	}
	name := rp.Name
	if name == "" {
		name = "kelso"
	}
	o := protocol.PublicKeyCredentialCreationOptions{
		RelyingParty: protocol.RelyingPartyEntity{CredentialEntity: protocol.CredentialEntity{Name: name}, ID: rp.ID},
		User: protocol.UserEntity{
			CredentialEntity: protocol.CredentialEntity{Name: u.Name},
			DisplayName:      u.DisplayName,
			ID:               protocol.URLEncodedBase64(u.Handle),
		},
		Challenge:             protocol.URLEncodedBase64(challenge),
		Parameters:            credParams(),
		Timeout:               timeoutMS,
		CredentialExcludeList: descriptors(exclude),
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			RequireResidentKey: protocol.ResidentKeyRequired(),
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			UserVerification:   protocol.VerificationRequired,
		},
		Attestation: protocol.PreferNoAttestation,
	}
	return json.Marshal(o)
}

// RequestOptions returns PublicKeyCredentialRequestOptionsJSON for an assertion. An empty allow list asks for a
// discoverable credential (sign-in); step-up lists the user's own credentials.
func (rp RelyingParty) RequestOptions(challenge []byte, allow []Descriptor, timeoutMS int) (json.RawMessage, error) {
	if len(challenge) < 16 {
		return nil, errors.New("webauthn: request options need a challenge of 16+ bytes")
	}
	o := protocol.PublicKeyCredentialRequestOptions{
		Challenge:          protocol.URLEncodedBase64(challenge),
		Timeout:            timeoutMS,
		RelyingPartyID:     rp.ID,
		AllowedCredentials: descriptors(allow),
		UserVerification:   protocol.VerificationRequired,
	}
	return json.Marshal(o)
}

func credParams() []protocol.CredentialParameter {
	return []protocol.CredentialParameter{
		{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
		{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgEd25519},
		{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgEdDSA},
	}
}

func descriptors(ds []Descriptor) []protocol.CredentialDescriptor {
	out := make([]protocol.CredentialDescriptor, 0, len(ds))
	for _, d := range ds {
		cd := protocol.CredentialDescriptor{Type: protocol.PublicKeyCredentialType, CredentialID: d.ID}
		for _, t := range d.Transports {
			cd.Transport = append(cd.Transport, protocol.AuthenticatorTransport(t))
		}
		out = append(out, cd)
	}
	return out
}

// VerifyRegistration verifies a RegistrationResponseJSON (PublicKeyCredential.toJSON() of a create() call) against
// the challenge and returns the new credential.
func (rp RelyingParty) VerifyRegistration(challenge []byte, response []byte) (Credential, error) {
	if err := rp.Validate(); err != nil {
		return Credential{}, err
	}
	if len(response) > MaxResponseBytes {
		return Credential{}, refused(ReasonMalformed)
	}
	pcc, err := parseCreation(response)
	if err != nil {
		return Credential{}, refused(ReasonMalformed)
	}
	if err := rp.checkClientData(pcc.Response.CollectedClientData, protocol.CreateCeremony, challenge); err != nil {
		return Credential{}, err
	}
	ad := pcc.Response.AttestationObject.AuthData
	if err := rp.checkAuthData(ad); err != nil {
		return Credential{}, err
	}
	if len(ad.AttData.CredentialID) == 0 || len(ad.AttData.CredentialID) > MaxCredentialIDBytes {
		return Credential{}, refused(ReasonMalformed)
	}
	alg, err := keyAlg(ad.AttData.CredentialPublicKey)
	if err != nil {
		return Credential{}, err
	}
	// kelso asks for attestation "none"; a packed self-attestation is checked. Other formats (TPM, Android, Apple,
	// SafetyNet, FIDO U2F, compound) would only add third-party verifiers to the attack surface.
	switch pcc.Response.AttestationObject.Format {
	case "none", "packed":
	default:
		return Credential{}, refused(ReasonAttestation)
	}
	// The library re-checks client data and authenticator data (equal results) and verifies the attestation
	// statement and the credential id against rawId.
	if _, err := pcc.Verify(b64(challenge), rp.ID, []string{rp.Origin}, nil, nil, protocol.TopOriginExplicitVerificationMode,
		false, true, true, nil, credParams(), protocol.AttestationPolicy{}, protocol.SignaturePolicy{}); err != nil {
		return Credential{}, refused(ReasonSignature)
	}
	c := Credential{
		ID:        bytes.Clone(ad.AttData.CredentialID),
		PublicKey: bytes.Clone(ad.AttData.CredentialPublicKey),
		Alg:       alg,
		SignCount: ad.Counter,
		AAGUID:    bytes.Clone(ad.AttData.AAGUID),

		BackupEligible: ad.Flags.HasBackupEligible(),
		BackupState:    ad.Flags.HasBackupState(),
	}
	for _, t := range pcc.Response.Transports {
		if s := string(t); len(s) <= 32 && len(c.Transports) < 8 {
			c.Transports = append(c.Transports, s)
		}
	}
	return c, nil
}

func parseCreation(response []byte) (p *protocol.ParsedCredentialCreationData, err error) {
	defer func() {
		// The parser is third-party code on untrusted input: a panic there must not take the request down.
		if r := recover(); r != nil {
			p, err = nil, errors.New("webauthn: parser panic")
		}
	}()
	return protocol.ParseCredentialCreationResponseBytes(response)
}

// Assertion is the raw parts of an assertion (an AuthenticationResponseJSON, or the Kelso-Step-Up header).
type Assertion struct {
	CredentialID      []byte
	AuthenticatorData []byte
	ClientDataJSON    []byte
	Signature         []byte
	UserHandle        []byte // optional; set by discoverable credentials
}

// authenticationResponseJSON is the subset of AuthenticationResponseJSON kelso reads.
type authenticationResponseJSON struct {
	ID       string `json:"id"`
	RawID    string `json:"rawId"`
	Type     string `json:"type"`
	Response struct {
		ClientDataJSON    string `json:"clientDataJSON"`
		AuthenticatorData string `json:"authenticatorData"`
		Signature         string `json:"signature"`
		UserHandle        string `json:"userHandle"`
	} `json:"response"`
}

// ParseAssertion parses an AuthenticationResponseJSON (PublicKeyCredential.toJSON() of a get() call). It checks
// shape only; [RelyingParty.VerifyAssertion] checks content.
func ParseAssertion(response []byte) (Assertion, error) {
	if len(response) > MaxResponseBytes {
		return Assertion{}, refused(ReasonMalformed)
	}
	var j authenticationResponseJSON
	if err := json.Unmarshal(response, &j); err != nil || j.Type != "public-key" || j.ID == "" || j.ID != j.RawID {
		return Assertion{}, refused(ReasonMalformed)
	}
	var a Assertion
	var err error
	for _, f := range []struct {
		dst      *[]byte
		src      string
		optional bool
	}{
		{&a.CredentialID, j.ID, false},
		{&a.ClientDataJSON, j.Response.ClientDataJSON, false},
		{&a.AuthenticatorData, j.Response.AuthenticatorData, false},
		{&a.Signature, j.Response.Signature, false},
		{&a.UserHandle, j.Response.UserHandle, true},
	} {
		if f.src == "" && f.optional {
			continue
		}
		if *f.dst, err = unb64(f.src); err != nil || len(*f.dst) == 0 {
			return Assertion{}, refused(ReasonMalformed)
		}
	}
	if err := a.checkSizes(); err != nil {
		return Assertion{}, err
	}
	return a, nil
}

func (a Assertion) checkSizes() error {
	if len(a.CredentialID) == 0 || len(a.CredentialID) > MaxCredentialIDBytes || len(a.ClientDataJSON) == 0 ||
		len(a.ClientDataJSON) > maxClientDataBytes || len(a.AuthenticatorData) < 37 ||
		len(a.AuthenticatorData) > MaxResponseBytes || len(a.Signature) == 0 || len(a.Signature) > 1024 ||
		len(a.UserHandle) > 64 {
		return refused(ReasonMalformed)
	}
	return nil
}

// Verified is the result of a successful assertion.
type Verified struct {
	SignCount   uint32
	BackupState bool // BS of this assertion
}

// VerifyAssertion verifies an assertion made with credential c against the challenge: client data (type, challenge,
// exact origin, no cross-origin), authenticator data (RP ID hash, UP, UV), the signature with c's public key and the
// sign counter, and that the backup eligibility (BE) is the registered one. It doesn't look at the user handle; the
// caller matches it to the credential's owner.
func (rp RelyingParty) VerifyAssertion(challenge []byte, a Assertion, c Credential) (Verified, error) {
	if err := rp.Validate(); err != nil {
		return Verified{}, err
	}
	if err := a.checkSizes(); err != nil {
		return Verified{}, err
	}
	if !bytes.Equal(a.CredentialID, c.ID) {
		return Verified{}, refused(ReasonCredential)
	}
	if _, err := keyAlg(c.PublicKey); err != nil {
		return Verified{}, err
	}
	par, err := parseAssertion(a)
	if err != nil {
		return Verified{}, refused(ReasonMalformed)
	}
	if err := rp.checkClientData(par.Response.CollectedClientData, protocol.AssertCeremony, challenge); err != nil {
		return Verified{}, err
	}
	ad := par.Response.AuthenticatorData
	if err := rp.checkAuthData(ad); err != nil {
		return Verified{}, err
	}
	if ad.Flags.HasBackupEligible() != c.BackupEligible {
		return Verified{}, refused(ReasonBackup)
	}
	if err := par.Verify(b64(challenge), rp.ID, "", []string{rp.Origin}, nil, nil, protocol.TopOriginExplicitVerificationMode,
		false, true, true, c.PublicKey, protocol.SignaturePolicy{}); err != nil {
		return Verified{}, refused(ReasonSignature)
	}
	if (ad.Counter != 0 || c.SignCount != 0) && ad.Counter <= c.SignCount {
		return Verified{}, refused(ReasonCounter)
	}
	return Verified{SignCount: ad.Counter, BackupState: ad.Flags.HasBackupState()}, nil
}

func parseAssertion(a Assertion) (p *protocol.ParsedCredentialAssertionData, err error) {
	defer func() {
		if r := recover(); r != nil {
			p, err = nil, errors.New("webauthn: parser panic")
		}
	}()
	car := protocol.CredentialAssertionResponse{
		PublicKeyCredential: protocol.PublicKeyCredential{
			Credential: protocol.Credential{ID: b64(a.CredentialID), Type: string(protocol.PublicKeyCredentialType)},
			RawID:      a.CredentialID,
		},
		AssertionResponse: protocol.AuthenticatorAssertionResponse{
			AuthenticatorResponse: protocol.AuthenticatorResponse{ClientDataJSON: a.ClientDataJSON},
			AuthenticatorData:     a.AuthenticatorData,
			Signature:             a.Signature,
			UserHandle:            a.UserHandle,
		},
	}
	return car.Parse()
}

// checkClientData applies kelso's own strict client data rules before the library's: exact type, constant-time
// challenge comparison, byte-exact origin, and no cross-origin use.
func (rp RelyingParty) checkClientData(cd protocol.CollectedClientData, ceremony protocol.CeremonyType, challenge []byte) error {
	if cd.Type != ceremony {
		return refused(ReasonType)
	}
	got, err := unb64(cd.Challenge)
	if err != nil || len(challenge) == 0 || !constantTimeEqual(got, challenge) {
		return refused(ReasonChallenge)
	}
	if cd.Origin != rp.Origin || cd.CrossOrigin || cd.TopOrigin != "" {
		return refused(ReasonOrigin)
	}
	return nil
}

func (rp RelyingParty) checkAuthData(ad protocol.AuthenticatorData) error {
	want := sha256.Sum256([]byte(rp.ID))
	if !constantTimeEqual(ad.RPIDHash, want[:]) {
		return refused(ReasonRPID)
	}
	if !ad.Flags.UserPresent() {
		return refused(ReasonUserPresence)
	}
	if !ad.Flags.UserVerified() {
		return refused(ReasonUserVerified)
	}
	// WebAuthn L3 §7.1 step 17 / §7.2 step 20: a backed-up credential must be backup eligible.
	if ad.Flags.HasBackupState() && !ad.Flags.HasBackupEligible() {
		return refused(ReasonBackup)
	}
	return nil
}

// keyAlg checks that a COSE key is one kelso accepts and returns its algorithm.
func keyAlg(cose []byte) (int32, error) {
	var pk webauthncose.PublicKeyData
	if len(cose) == 0 || len(cose) > 1024 {
		return 0, refused(ReasonMalformed)
	}
	if err := webauthncbor.Unmarshal(cose, &pk); err != nil {
		return 0, refused(ReasonMalformed)
	}
	key, err := parseKey(cose)
	if err != nil {
		return 0, refused(ReasonAlgorithm)
	}
	switch k := key.(type) {
	case webauthncose.EC2PublicKeyData:
		if pk.Algorithm == AlgES256 && k.Curve == int64(webauthncose.P256) {
			return AlgES256, nil
		}
	case webauthncose.OKPPublicKeyData:
		if (pk.Algorithm == AlgEdDSA || pk.Algorithm == AlgEd25519) && k.Curve == int64(webauthncose.Ed25519) {
			return int32(pk.Algorithm), nil //nolint:gosec // G115: pk.Algorithm is -8 or -19 here
		}
	}
	return 0, refused(ReasonAlgorithm)
}

func parseKey(cose []byte) (k any, err error) {
	defer func() {
		if r := recover(); r != nil {
			k, err = nil, errors.New("webauthn: key parser panic")
		}
	}()
	return webauthncose.ParsePublicKey(cose)
}

// ClientDataChallenge returns the challenge of a clientDataJSON, so a caller can find the ceremony a response
// belongs to before verifying it. It doesn't verify anything.
func ClientDataChallenge(clientDataJSON []byte) ([]byte, error) {
	if len(clientDataJSON) == 0 || len(clientDataJSON) > maxClientDataBytes {
		return nil, refused(ReasonMalformed)
	}
	var cd struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(clientDataJSON, &cd); err != nil {
		return nil, refused(ReasonMalformed)
	}
	c, err := unb64(cd.Challenge)
	if err != nil || len(c) == 0 {
		return nil, refused(ReasonMalformed)
	}
	return c, nil
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// unb64 decodes base64url without padding; padded input is accepted too (some clients pad).
func unb64(s string) ([]byte, error) {
	s = strings.TrimRight(s, "=")
	if strings.ContainsAny(s, "\r\n") {
		return nil, fmt.Errorf("webauthn: line breaks in base64url")
	}
	return base64.RawURLEncoding.DecodeString(s)
}
