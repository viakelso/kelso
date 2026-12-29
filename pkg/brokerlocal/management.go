package brokerlocal

import (
	"crypto/sha256"
	"slices"
	"strings"
)

// Management modes and locks (27 Broker management modes and locks, ADR-0039): how much of a broker the gateway may
// manage. Only the broker host's operator sets them.
const (
	// ModeRemote is today's rules: the gateway creates within the creation cap and changes credentials.
	ModeRemote = "remote"
	// ModeConfirmed: every create over the tunnel needs an owner confirmation (26), for every connector.
	ModeConfirmed = "confirmed"
	// ModeLocal: the tunnel may only narrow, disable and re-authorise an account a connection already pins;
	// creation and first credentials are host commands.
	ModeLocal = "local"
)

// ManagementID is the change-log id of the management object (kind "settings").
const ManagementID = "management"

// MaxLocks bounds the locked connections of one broker (the decoder takes at most 1024 map pairs).
const MaxLocks = 1000

// Change codes of the management rules.
const (
	// CodeModeLocal: the broker's mode forbids the change; the host makes it.
	CodeModeLocal = "mode_local"
	// CodeCeilingLocked: the change exceeds the connection's lock (a full lock: anything beyond narrowing and
	// disabling).
	CodeCeilingLocked = "ceiling_locked"
	// CodeConfirmationRequired: the broker is in confirmed mode and the create carries no owner confirmation.
	CodeConfirmationRequired = "confirmation_required"
)

// Lock is a ceiling-shaped maximum on one connection, set on the host. No change from the tunnel takes the ceiling
// above Max, and the host lifts it only with `kelso-broker lock clear`. A full lock also freezes the credential:
// the tunnel may only narrow and disable the connection.
type Lock struct {
	Max  Ceiling `cbor:"max"`
	Full bool    `cbor:"full,omitempty"`
}

// Management is the broker-local management object (api/cddl/broker-local.cddl management). The zero value is not
// valid; DefaultManagement is what a broker without one follows.
type Management struct {
	V     uint            `cbor:"v"`
	Mode  string          `cbor:"mode"`
	Locks map[string]Lock `cbor:"locks"` // by connection id
}

// DefaultManagement is the management of a broker whose host never set one: remote, nothing locked.
func DefaultManagement() Management {
	return Management{V: Version, Mode: ModeRemote, Locks: map[string]Lock{}}
}

// ValidMode reports whether m is a management mode.
func ValidMode(m string) bool {
	return m == ModeRemote || m == ModeConfirmed || m == ModeLocal
}

// ValidateManagement checks a management object: version, mode, and locks on valid connection ids with valid
// ceilings.
func ValidateManagement(m Management) error {
	switch {
	case m.V != Version:
		return invalid("v", "1")
	case !ValidMode(m.Mode):
		return invalid("mode", "remote, confirmed or local")
	case len(m.Locks) > MaxLocks:
		return invalid("locks", "at most %d", MaxLocks)
	}
	for id, l := range m.Locks {
		if !validID(id, "con_") {
			return invalid("locks", "connection ids")
		}
		if err := validateCeiling("locks.max", l.Max); err != nil {
			return err
		}
	}
	return nil
}

// MarshalManagement validates and encodes a management object (dCBOR).
func MarshalManagement(m Management) ([]byte, error) {
	if m.Locks == nil {
		m.Locks = map[string]Lock{}
	}
	if err := ValidateManagement(m); err != nil {
		return nil, err
	}
	return Marshal(m)
}

// DecodeManagement decodes a management object strictly and validates it.
func DecodeManagement(b []byte) (Management, error) {
	var m Management
	if err := decodeStrict(b, &m); err != nil {
		return Management{}, err
	}
	if m.Locks == nil {
		m.Locks = map[string]Lock{}
	}
	return m, ValidateManagement(m)
}

// ManagementDigest is the SHA-256 of a management object's encoding, for the change log.
func ManagementDigest(m Management) ([]byte, error) {
	b, err := MarshalManagement(m)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(b)
	return h[:], nil
}

// Lock returns the lock on connection con.
func (m Management) Lock(con string) (Lock, bool) {
	l, ok := m.Locks[con]
	return l, ok
}

// LockedIDs lists the locked connections, sorted.
func (m Management) LockedIDs() []string {
	out := make([]string, 0, len(m.Locks))
	for id := range m.Locks {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// WithinLock reports whether ceiling c stays within lock l; reason names the first field above it.
func WithinLock(l Lock, c Ceiling) (bool, string) {
	return CeilingNarrowing(l.Max, c)
}

// RemoteCredential decides a credential change over the tunnel (a sealed put or rotate, or an OAuth sign-in the
// gateway begins) on connection con, whose account pin is account, for a slot whose credential is or isn't checked
// against that pin (pinChecked: the identity probe runs with it and must name the pinned account). It refuses
// (ceiling_locked) under a full lock, and in local mode (mode_local) unless the connection already pins an account
// and the slot is pin-checked: re-authorising that account, which the pin keeps the same. A slot that isn't
// pin-checked (the OAuth app's client, a socket-mode app-level token) would let the gateway swap in its own app or
// stream, so a local broker keeps it for the host. It returns the refusal code and a reason for people, or "" when
// allowed.
func (m Management) RemoteCredential(con, account string, pinChecked bool) (code, reason string) {
	if l, ok := m.Locks[con]; ok && l.Full {
		return CodeCeilingLocked, "the connection is locked on the broker host: its credential is set there"
	}
	if m.Mode != ModeLocal {
		return "", ""
	}
	switch {
	case strings.TrimSpace(account) == "":
		return CodeModeLocal, "the broker is managed on its host: a connection's first credential is set there"
	case !pinChecked:
		return CodeModeLocal, "the broker is managed on its host: this slot names no account the pin could hold, so it is set there"
	}
	return "", ""
}

// DecodeCeiling decodes a ceiling strictly and validates it: a lock's maximum as StateReport carries it.
func DecodeCeiling(b []byte) (Ceiling, error) {
	var c Ceiling
	if err := decodeStrict(b, &c); err != nil {
		return Ceiling{}, err
	}
	return c, validateCeiling("ceiling", c)
}
