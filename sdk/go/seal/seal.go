// Package seal seals a credential to a broker's X25519 key on the client (06 Putting a credential in, "Token pasted
// in the CLI"). The gateway only relays the sealed blob; it can't open it.
//
// The gateway supplies the seal target, so nothing it says is trusted on its own. Before sealing, Verify checks
// that:
//
//  1. the broker id is brk_<base32(SHA-256(identity_pub))[:26]>, so the id names exactly this identity key;
//  2. the identity key signed the sealing key (sas.SealingKeyMessage), so the sealing key belongs to that broker;
//  3. the target names the connection the user asked for (a gateway can't redirect the credential to another
//     connection on the same broker, which may have a wider broker-local ceiling);
//  4. the gateway identity the broker joined under (join_gid) is the identity the client pinned, or an ancestor of
//     it on the rotation chain the client verified (pkg/gatewayid.VerifyChain; ADR-0025), so a broker enrolled
//     against another gateway is refused;
//  5. the short authentication string recomputed here from both keys, join_gid and the join token id equals the
//     string the operator read from `kelso-broker join` (or the keys, join token and join_gid equal a pin made that
//     way earlier).
//
// Only then does Seal encrypt, with the HPKE info bound to the target's number, workspace, broker, connection, slot and the
// target's destination. The number is good for a few minutes, so a caller fetches the target again once the credential is
// typed (Again). The caller shows Target.Servers and Target.FileServers before it asks for the credential: the broker refuses the blob once the
// connection goes anywhere else, so the credential reaches only servers the person saw.
package seal

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/hpke"
	"viakelso.com/kelso/pkg/sas"
	"viakelso.com/kelso/sdk/go/api"
)

// Suite is the only HPKE suite a target may name.
const Suite = "DHKEM(X25519,HKDF-SHA256)/HKDF-SHA256/AES-256-GCM"

// Funcs are the primitives Verify and Seal use: pkg/sas.Derive and pkg/hpke.SealEntry by default. Tests may replace them.
type Funcs struct {
	Derive func(identityPub, sealingPub, gatewayIdentitySHA256 []byte, joinTokenID string) (string, error)
	HPKE   func(recipientPub, number []byte, wsp, brk, con, slot string, destination []string, plaintext []byte) ([]byte, error)
}

// Default uses the real primitives.
var Default = Funcs{Derive: sas.Derive, HPKE: hpke.SealEntry}

// Pin is what a client remembers about a broker after the operator compared its short authentication string. A
// later seal to the same broker id with different keys is refused.
type Pin struct {
	Broker      string `json:"broker"`
	IdentityPub string `json:"identity_pub"` // base64url
	SealingPub  string `json:"sealing_pub"`  // base64url
	JoinTokenID string `json:"join_token_id"`
	JoinGID     string `json:"join_gid,omitempty"` // base64url; empty in pins made before ADR-0025
}

// Gateway is what the client itself knows about the gateway's identity: the gid it pinned and, from the
// /.well-known/kelso it verified on its own connection, the current identity key (whose gid is Pinned) and the
// identity chain. Nothing here may come from the seal target's response.
type Gateway struct {
	Pinned      []byte            // gid the client pinned
	IdentityPub ed25519.PublicKey // the verified current identity key; may be nil when the chain isn't needed
	Chain       [][]byte          // identity_chain from the same verified document
}

// checkJoinGID accepts join_gid if it is the pinned identity, or an ancestor of it on the verified chain.
func (g Gateway) checkJoinGID(join []byte) error {
	if len(g.Pinned) != sha256.Size {
		return errors.New("seal: no pinned gateway identity")
	}
	if gatewayid.EqualGID(join, g.Pinned) {
		return nil
	}
	if len(g.IdentityPub) != ed25519.PublicKeySize || !gatewayid.EqualGID(gatewayid.GID(g.IdentityPub), g.Pinned) {
		return fmt.Errorf("%w: the broker joined another gateway identity, and no verified chain is at hand", ErrMismatch)
	}
	if err := gatewayid.VerifyChain(join, g.Chain, g.IdentityPub); err != nil {
		return fmt.Errorf("%w: the broker joined a gateway identity that the pinned identity doesn't descend from", ErrMismatch)
	}
	return nil
}

// Target is a verified seal target.
type Target struct {
	Workspace, Broker, Connection string
	Number                        []byte   // the broker's, for one credential
	Destination                   []string // brokerlocal.ConnectionRecord.Destination, as the gateway gave it
	IdentityPub, SealingPub       []byte
	JoinTokenID                   string
	JoinGID                       []byte // the gateway identity hash the broker joined under, checked against the pin
	SAS                           string // recomputed by the client
}

// Servers are the URL prefixes the connection sends slot's credential to, by the target's destination: the slot's own
// fence entries (the token endpoint's for an OAuth app), or all of them for a slot that has none. FileServers are what it
// sends the credential to besides these.
func (t *Target) Servers(slot string) []string {
	servers, _ := brokerlocal.DestinationServers(t.Destination, slot)
	return servers
}

// FileServers are the URL prefixes of the service's file hosts that get slot's credential too, for uploads and
// downloads. A caller shows them with Servers.
func (t *Target) FileServers(slot string) []string {
	_, files := brokerlocal.DestinationServers(t.Destination, slot)
	return files
}

// checkDestination refuses a target without a server to show, and one whose servers can't be shown as they are.
func checkDestination(lines []string) error {
	servers := 0
	for _, l := range lines {
		kind, rest, _ := strings.Cut(l, " ")
		if kind != "fence" && kind != "files" {
			continue
		}
		_, url, _ := strings.Cut(rest, " ")
		if url == "" || strings.ContainsFunc(url, func(r rune) bool { return r <= ' ' || r > '~' }) {
			return fmt.Errorf("%w: malformed destination", ErrMismatch)
		}
		if kind == "fence" {
			servers++
		}
	}
	if servers == 0 {
		return fmt.Errorf("%w: the target names no server", ErrMismatch)
	}
	return nil
}

// Pin returns the pin for this target.
func (t *Target) Pin() Pin {
	return Pin{
		Broker:      t.Broker,
		IdentityPub: b64.EncodeToString(t.IdentityPub),
		SealingPub:  b64.EncodeToString(t.SealingPub),
		JoinTokenID: t.JoinTokenID,
		JoinGID:     b64.EncodeToString(t.JoinGID),
	}
}

var (
	b64     = base64.RawURLEncoding
	b32     = base32.StdEncoding.WithPadding(base32.NoPadding)
	errSAS  = errors.New("seal: the short authentication string does not match; do not seal to this broker")
	errPin  = errors.New("seal: the broker's keys differ from the pinned keys; do not seal to this broker")
	errNoID = errors.New("seal: no short authentication string and no pin to check the broker against")
)

// ErrMismatch reports a target that failed verification. Errors never carry key bytes or secrets.
var ErrMismatch = errors.New("seal: seal target failed verification")

// ErrJoinedAgain reports a pinned broker with the pinned keys that has joined again since: the pin is of its first join. The
// operator compares the short authentication string its host printed this time, and Verify with it gives the new pin.
var ErrJoinedAgain = errors.New("seal: the broker joined again since it was pinned; compare the string that join printed this time")

// BrokerID derives the broker id from its identity key.
func BrokerID(identityPub []byte) string {
	sum := sha256.Sum256(identityPub)
	return "brk_" + strings.ToLower(b32.EncodeToString(sum[:]))[:26]
}

// Verify checks a gateway-supplied target. gw is the client's own pinned gateway identity and the identity chain it
// verified itself (never values from the same response). wantConnection is the connection id the user named
// (resolved by the caller); the target must be for exactly that connection. At least one of wantSAS (what
// `kelso-broker join` printed, compared with sas.Equal) and pin must be given; with both, both must match, except that the pin of a broker that joined again
// may name another join than wantSAS proves. Without wantSAS such a broker is ErrJoinedAgain.
func (f Funcs) Verify(t api.SealTarget, gw Gateway, wantConnection, wantSAS string, pin *Pin) (*Target, error) {
	if t.Suite != Suite {
		return nil, fmt.Errorf("%w: unsupported suite", ErrMismatch)
	}
	if len(gw.Pinned) != sha256.Size {
		return nil, errors.New("seal: no pinned gateway identity")
	}
	idPub, sealPub, err := brokerKeys(t.Broker, t.IdentityPub, t.SealingPub, t.SealingPubSig)
	if err != nil {
		return nil, err
	}
	if t.Workspace == "" || t.Connection == "" || t.JoinTokenId == "" {
		return nil, fmt.Errorf("%w: incomplete target", ErrMismatch)
	}
	if wantConnection == "" || subtle.ConstantTimeCompare([]byte(t.Connection), []byte(wantConnection)) != 1 {
		return nil, fmt.Errorf("%w: the target is for another connection than the one named", ErrMismatch)
	}
	if err := checkDestination(t.Destination); err != nil {
		return nil, err
	}
	number, err := b64.DecodeString(t.Number)
	if err != nil || len(number) != hpke.NumberSize {
		return nil, fmt.Errorf("%w: malformed number", ErrMismatch)
	}
	joinGID, got, err := f.joined(idPub, sealPub, t.JoinGid, t.JoinTokenId, gw)
	if err != nil {
		return nil, err
	}
	if wantSAS == "" && pin == nil {
		return nil, errNoID
	}
	if wantSAS != "" && !sas.Equal(got, wantSAS) {
		return nil, errSAS
	}
	if pin != nil {
		if pin.Broker != t.Broker || pin.IdentityPub != t.IdentityPub || pin.SealingPub != t.SealingPub {
			return nil, errPin
		}
		again := pin.JoinTokenID != "" && pin.JoinTokenID != t.JoinTokenId
		if pin.JoinGID != "" {
			pg, err := b64.DecodeString(pin.JoinGID)
			if err != nil {
				return nil, errPin
			}
			again = again || !bytes.Equal(pg, joinGID)
		}
		if again && wantSAS == "" {
			return nil, ErrJoinedAgain
		}
	}
	return &Target{
		Workspace: t.Workspace, Broker: t.Broker, Connection: t.Connection, Number: number, Destination: slices.Clone(t.Destination),
		IdentityPub: idPub, SealingPub: sealPub, JoinTokenID: t.JoinTokenId, JoinGID: joinGID, SAS: got,
	}, nil
}

// ErrChanged reports a target fetched again that isn't the one the person saw, but for its number.
var ErrChanged = errors.New("seal: the connection's server or broker changed since it was shown; nothing was sent")

// Again verifies a target fetched again for a fresh number. Everything else must be as in was, which the person saw.
func (f Funcs) Again(was *Target, t api.SealTarget, gw Gateway) (*Target, error) {
	pin := was.Pin()
	got, err := f.Verify(t, gw, was.Connection, "", &pin)
	if errors.Is(err, errPin) || errors.Is(err, ErrJoinedAgain) ||
		err == nil && (got.Workspace != was.Workspace || !slices.Equal(got.Destination, was.Destination)) {
		return nil, ErrChanged
	}
	return got, err
}

// VerifyBroker checks a broker the gateway lists (a pending one, before it is approved) as Verify checks a seal
// target, without a connection: its id derives from its identity key (1), the identity key signed its sealing key
// (2), it joined the pinned gateway identity or an ancestor of it (4), and the short authentication string
// recomputed here equals wantSAS, what `kelso-broker join` printed on its host (5). The returned target has no
// workspace or connection; its Pin is what the client remembers about the broker.
func (f Funcs) VerifyBroker(b api.Broker, gw Gateway, wantSAS string) (*Target, error) {
	if len(gw.Pinned) != sha256.Size {
		return nil, errors.New("seal: no pinned gateway identity")
	}
	idPub, sealPub, err := brokerKeys(b.Id, b.IdentityPub, b.SealingPub, b.SealingPubSig)
	if err != nil {
		return nil, err
	}
	if b.JoinTokenId == "" {
		return nil, fmt.Errorf("%w: no join token id", ErrMismatch)
	}
	joinGID, got, err := f.joined(idPub, sealPub, b.JoinGid, b.JoinTokenId, gw)
	if err != nil {
		return nil, err
	}
	if wantSAS == "" {
		return nil, errNoID
	}
	if !sas.Equal(got, wantSAS) {
		return nil, errSAS
	}
	return &Target{Broker: b.Id, IdentityPub: idPub, SealingPub: sealPub, JoinTokenID: b.JoinTokenId, JoinGID: joinGID, SAS: got}, nil
}

// brokerKeys decodes a broker's keys and checks that its id derives from the identity key and that the identity key
// signed the sealing key.
func brokerKeys(broker, identityPub, sealingPub, sealingPubSig string) (idPub, sealPub []byte, err error) {
	idPub, err1 := b64.DecodeString(identityPub)
	sealPub, err2 := b64.DecodeString(sealingPub)
	sig, err3 := b64.DecodeString(sealingPubSig)
	if err1 != nil || err2 != nil || err3 != nil || len(idPub) != ed25519.PublicKeySize || len(sealPub) != 32 ||
		len(sig) != ed25519.SignatureSize {
		return nil, nil, fmt.Errorf("%w: malformed keys", ErrMismatch)
	}
	if subtle.ConstantTimeCompare([]byte(BrokerID(idPub)), []byte(broker)) != 1 {
		return nil, nil, fmt.Errorf("%w: broker id does not derive from its identity key", ErrMismatch)
	}
	if !ed25519.Verify(idPub, sas.SealingKeyMessage(sealPub), sig) {
		return nil, nil, fmt.Errorf("%w: sealing key not signed by the identity key", ErrMismatch)
	}
	return idPub, sealPub, nil
}

// joined checks the gateway identity the broker joined under against gw and recomputes its short authentication
// string.
func (f Funcs) joined(idPub, sealPub []byte, joinGIDB64, joinTokenID string, gw Gateway) (joinGID []byte, code string, err error) {
	joinGID, err = b64.DecodeString(joinGIDB64)
	if err != nil || len(joinGID) != sha256.Size {
		return nil, "", fmt.Errorf("%w: malformed join_gid", ErrMismatch)
	}
	if err := gw.checkJoinGID(joinGID); err != nil {
		return nil, "", err
	}
	code, err = f.Derive(idPub, sealPub, joinGID, joinTokenID)
	if err != nil {
		return nil, "", fmt.Errorf("seal: short authentication string: %w", err)
	}
	return joinGID, code, nil
}

// SealApp encrypts an OAuth app's client id and client secret for slot ("app" or "mcp_app") of the verified target, sealed
// together (an app-credential, api/cddl/broker-local.cddl) so the gateway can't pair the secret with another app.
func (f Funcs) SealApp(t *Target, slot, clientID string, secret []byte) ([]byte, error) {
	if !brokerlocal.IsAppSlot(slot) {
		return nil, fmt.Errorf("seal: slot %q takes no app credential", slot)
	}
	pt, err := brokerlocal.MarshalAppCredential(brokerlocal.AppCredential{ClientID: clientID, Secret: secret})
	if err != nil {
		return nil, fmt.Errorf("seal: %w", err)
	}
	defer clear(pt)
	return f.Seal(t, slot, pt)
}

// Seal encrypts secret for slot of the verified target.
func (f Funcs) Seal(t *Target, slot string, secret []byte) ([]byte, error) {
	if t == nil {
		return nil, errors.New("seal: unverified target")
	}
	if slot == "" {
		return nil, errors.New("seal: no slot")
	}
	if brokerlocal.IsAppSlot(slot) {
		// The app slot's plaintext is the OAuth app's client id and secret together (SealApp builds it).
		a, err := brokerlocal.DecodeAppCredential(secret)
		if err != nil {
			return nil, errors.New(`seal: an app slot takes an app credential (use SealApp)`)
		}
		clear(a.Secret)
	}
	blob, err := f.HPKE(t.SealingPub, t.Number, t.Workspace, t.Broker, t.Connection, slot, t.Destination, secret)
	if err != nil {
		return nil, fmt.Errorf("seal: %w", err)
	}
	return blob, nil
}
