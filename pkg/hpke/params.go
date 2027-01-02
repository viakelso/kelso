// Package hpke seals credentials to a broker's X25519 sealing key (06 Putting a credential in).
//
// params.go is a public contract (docs/design/36-contracts.md, How a contract may change). The suite and
// the info binding. Seal and Open are in hpke.go; TypeScript (the web apps) and Go (the CLI, the broker) must
// produce identical info bytes, checked by vectors in api/testvectors/.
package hpke

import "encoding/binary"

// The fixed HPKE suite (RFC 9180): DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, base mode.
const (
	KEM  uint16 = 0x0020 // DHKEM(X25519, HKDF-SHA256)
	KDF  uint16 = 0x0001 // HKDF-SHA256
	AEAD uint16 = 0x0002 // AES-256-GCM
)

// SuiteName names the suite where a target for sealing is handed out (OpenAPI SealTarget.suite).
const SuiteName = "DHKEM(X25519,HKDF-SHA256)/HKDF-SHA256/AES-256-GCM"

// InfoTag is the domain-separation prefix of the info string of a blob that goes to no broker (a keyring export).
const InfoTag = "kelso-seal-v1"

// EntryTag is the prefix for a credential, which is sealed to a broker with a number of its own.
const EntryTag = "kelso-entry-v1"

// NumberSize is the size of such a number.
const NumberSize = 16

// EntryInfo returns the HPKE info for a sealed credential: Info under EntryTag, with the broker's number in the first frame.
// So whoever relays the blob can't pass it off as sealed later than it was, and one kind never opens as the other. The broker
// computes it from the ChangeProposal (number, connection_id, slot), its own workspace and broker id and its own record's
// destination (brokerlocal.ConnectionRecord.Destination), and refuses a mismatch (seal_mismatch).
func EntryInfo(number []byte, wsp, brk, con, slot string, destination ...string) []byte {
	return framed(EntryTag, append([]string{string(number), wsp, brk, con, slot}, destination...))
}

// Info returns the HPKE info for a blob sealed without a number:
//
//	info = "kelso-seal-v1" ‖ frame(ten) ‖ frame(brk) ‖ frame(con) ‖ frame(slot) ‖ frame(line) for each destination line
//	frame(x) = uint32_be(len(x)) ‖ x
//
// A blob sealed for one workspace, broker, connection, slot or destination fails to open under any other.
func Info(wsp, brk, con, slot string, destination ...string) []byte {
	return framed(InfoTag, append([]string{wsp, brk, con, slot}, destination...))
}

func framed(tag string, frames []string) []byte {
	n := len(tag)
	for _, s := range frames {
		n += 4 + len(s)
	}
	b := make([]byte, 0, n)
	b = append(b, tag...)
	for _, s := range frames {
		b = binary.BigEndian.AppendUint32(b, uint32(len(s))) //nolint:gosec // ids, hosts and paths are short; len fits in uint32
		b = append(b, s...)
	}
	return b
}
