package grant

// Receipt v3 (api/cddl/receipt.cddl, docs/design/25-files.md#receipt-v3): the receipt of a file step. It is v2
// with hosts, the host of every hop in order. Brokers emit it only for file steps, which only gateways with
// Hello.file_protocol >= 1 request; every other receipt stays v2. receipt-v2 is decoded strictly, so hosts
// could not be added to it without breaking every verifier built before file support.

import (
	"errors"
	"fmt"
	"strings"

	"github.com/fxamacker/cbor/v2"
)

// ReceiptV3 is the receipt version of file steps.
const ReceiptV3 = 3

// MaxReceiptHosts bounds hosts: the first hop and at most MaxFileHops redirects.
const MaxReceiptHosts = 1 + MaxFileHops

// ErrUnknownReceiptVersion: a receipt whose signature verified carries a version this verifier doesn't know.
// Reconcile skips such a receipt and raises an alert instead of stopping (25 Receipt v3), so the next format
// change doesn't need a lock-step upgrade of every verifier.
var ErrUnknownReceiptVersion = errors.New("grant: unknown receipt version")

// KnownReceiptVersion reports whether v is a receipt version this package verifies.
func KnownReceiptVersion(v uint64) bool { return v == ReceiptV1 || v == ReceiptV2 || v == ReceiptV3 }

// validateReceiptV3 checks a v3 receipt: op and con, no src (a file step is never a poll), and 1 to
// MaxReceiptHosts hosts, each a lower-case host name or address with an optional port and nothing else.
func validateReceiptV3(r Receipt) error {
	switch {
	case r.Op == "" || r.Con == "":
		return errors.New("grant: v3 receipt without op or con")
	case r.Src != "" || r.Call == ReceiptCallPoll:
		return errors.New("grant: v3 receipt of a poll")
	case r.Out == "unknown":
		return errors.New("grant: v3 receipt with out unknown (a download is a read: never an unknown outcome)")
	case len(r.Hosts) == 0 || len(r.Hosts) > MaxReceiptHosts:
		return errors.New("grant: v3 receipt without hosts or with too many")
	}
	for _, h := range r.Hosts {
		if !ReceiptHostOK(h) {
			return errors.New("grant: v3 receipt host is not a bare host")
		}
	}
	// The common fields are checked as for v1 and v2.
	common := r
	common.V, common.Hosts, common.Op, common.Con = ReceiptV1, nil, "", ""
	return ValidateReceipt(common)
}

// ReceiptHostOK reports whether h may appear in a receipt's hosts: 1 to 253 bytes of lower-case letters, digits,
// '.', '-', ':' (a port, or an IPv6 address) and '[' ']', so a path, a query, userinfo or a fragment never can.
func ReceiptHostOK(h string) bool {
	if h == "" || len(h) > 253+8 {
		return false
	}
	return strings.IndexFunc(h, func(c rune) bool {
		return (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '-' && c != ':' && c != '[' && c != ']'
	}) < 0
}

// versionMode reads only v from a receipt payload, ignoring every other key, so an unknown version is told apart
// from a malformed receipt before the strict decode. The options are constant, so versionModeErr is nil; were it
// not, checkReceiptVersion would leave every payload to the strict decode.
var versionMode, versionModeErr = cbor.DecOptions{MaxNestedLevels: 8, MaxArrayElements: 1024, MaxMapPairs: 64,
	DupMapKey: cbor.DupMapKeyEnforcedAPF}.DecMode() // a duplicate v is malformed, never an unknown version

// checkReceiptVersion fails with ErrUnknownReceiptVersion for a payload whose v is present and not a known
// version. A payload without v, or that doesn't decode at all, is left to the strict decode, which refuses it as
// malformed: only a well-formed receipt of a newer version is skipped.
func checkReceiptVersion(payload []byte) error {
	var head struct {
		V *uint64 `cbor:"v"`
	}
	if versionModeErr != nil || versionMode.Unmarshal(payload, &head) != nil || head.V == nil {
		return nil
	}
	if !KnownReceiptVersion(*head.V) {
		return fmt.Errorf("%w %d", ErrUnknownReceiptVersion, *head.V)
	}
	return nil
}
