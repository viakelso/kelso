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

// InfoTag is the domain-separation prefix of the info string.
const InfoTag = "kelso-seal-v1"

// Info returns the HPKE info for a sealed credential:
//
//	info = "kelso-seal-v1" ‖ frame(ten) ‖ frame(brk) ‖ frame(con) ‖ frame(slot) ‖ frame(line) for each destination line
//	frame(x) = uint32_be(len(x)) ‖ x
//
// A blob sealed for one workspace, broker, connection, slot or destination fails to open under any other. The broker
// computes Info from the ChangeProposal (connection_id, slot), its own workspace and broker id and its own record's
// destination (brokerlocal.ConnectionRecord.Destination), and refuses a mismatch (seal_mismatch). A credential always
// has a destination; only a blob that goes to no service (a keyring export) has none.
func Info(wsp, brk, con, slot string, destination ...string) []byte {
	frames := append([]string{wsp, brk, con, slot}, destination...)
	n := len(InfoTag)
	for _, s := range frames {
		n += 4 + len(s)
	}
	b := make([]byte, 0, n)
	b = append(b, InfoTag...)
	for _, s := range frames {
		b = binary.BigEndian.AppendUint32(b, uint32(len(s))) //nolint:gosec // ids, hosts and paths are short; len fits in uint32
		b = append(b, s...)
	}
	return b
}
