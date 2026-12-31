package grant

// Receipt v4 (api/cddl/receipt.cddl, docs/design/12-audit-log.md#the-receipt): a receipt without open hashes of content.
// One salted commitment, C, stands for the hashes of the request and the answer, the account and the hosts of a file step.
// The broker sends what C commits to beside the receipt, as its opening, and keeps neither the values nor the salt: once
// the gateway deletes the opening, nobody can test a guess against the receipt.

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/grant/dcbor"
)

// ReceiptV4 is the version of receipts with a commitment.
const ReceiptV4 = 4

// ReceiptContentTag separates a receipt's commitment from every other SHA-256 use.
const ReceiptContentTag = "kelso-receipt-content-v1"

// ReceiptSaltSize is the size of an opening's salt. Another length is refused: a short one could be guessed.
const ReceiptSaltSize = 16

// MaxAccountID is the most bytes an account id has.
const MaxAccountID = 512

// AccountIDOK reports whether id can be the id of a service's account. The broker pins no other (its identity probe) and an
// opening names no other: were the format stricter than the probe, the receipts of an accepted account would be lost.
func AccountIDOK(id string) bool {
	return id != "" && len(id) <= MaxAccountID && utf8.ValidString(id) && !strings.ContainsFunc(id, unicode.IsControl)
}

// ReceiptOpening is what a v4 receipt's commitment opens to.
type ReceiptOpening struct {
	Salt  []byte
	RH    []byte   // the request hash, as Receipt.RH of earlier versions
	RespD []byte   // SHA-256 of the answer, as Receipt.RespD
	Acct  string   // the service account used, where known
	Hosts []string // the host of every hop of a file step, in order; none for any other request
}

// receiptContent is the committed part of an opening.
type receiptContent struct {
	RH    []byte   `cbor:"rh"`
	RespD []byte   `cbor:"respd"`
	Acct  string   `cbor:"acct,omitempty"`
	Hosts []string `cbor:"hosts,omitempty"`
}

// ErrReceiptOpening: an opening is malformed, or isn't the receipt's.
var ErrReceiptOpening = errors.New("grant: the opening is not the receipt's")

// Commitment returns SHA-256(ReceiptContentTag ‖ salt ‖ dCBOR({rh, respd, ? acct, ? hosts})).
func (o ReceiptOpening) Commitment() ([]byte, error) {
	if len(o.Salt) != ReceiptSaltSize || len(o.RH) != 32 || len(o.RespD) != 32 || len(o.Hosts) > MaxReceiptHosts ||
		o.Acct != "" && !AccountIDOK(o.Acct) {
		return nil, ErrReceiptOpening
	}
	for _, h := range o.Hosts {
		if !ReceiptHostOK(h) {
			return nil, ErrReceiptOpening
		}
	}
	enc, err := dcbor.Marshal(receiptContent{RH: o.RH, RespD: o.RespD, Acct: o.Acct, Hosts: o.Hosts})
	if err != nil {
		return nil, ErrReceiptOpening
	}
	h := sha256.New()
	h.Write([]byte(ReceiptContentTag))
	h.Write(o.Salt)
	h.Write(enc)
	return h.Sum(nil), nil
}

// Opens checks that o is the opening of the verified receipt r. A file step's names its hosts, and only a file step's.
func (o ReceiptOpening) Opens(r Receipt) error {
	c, err := o.Commitment()
	if err != nil {
		return err
	}
	if r.V != ReceiptV4 || len(r.C) != sha256.Size || subtle.ConstantTimeCompare(c, r.C) != 1 || r.File != (len(o.Hosts) > 0) {
		return ErrReceiptOpening
	}
	return nil
}

// OpensSigned is Opens for a signed receipt. It doesn't check the signature: that needs the broker's key (VerifyReceipt).
func (o ReceiptOpening) OpensSigned(signed []byte) error {
	if len(signed) > MaxReceiptBytes {
		return ErrReceiptOpening
	}
	m, err := cose.Parse(signed, ReceiptContentType)
	if err != nil {
		return ErrReceiptOpening
	}
	var r Receipt
	if dcbor.Unmarshal(m.Payload, &r) != nil {
		return ErrReceiptOpening
	}
	return o.Opens(r)
}

// Seal returns a receipt of version 2 or 3 as version 4, and the opening of its commitment under salt. A poll's has
// neither commitment nor opening. An account id that an opening can't name is left out: a broker may have pinned one before
// AccountIDOK was the rule, and what happened needs its receipt all the same.
func (r Receipt) Seal(salt []byte) (Receipt, *ReceiptOpening, error) {
	o := &ReceiptOpening{Salt: salt, RH: r.RH, RespD: r.RespD, Acct: r.Acct, Hosts: r.Hosts}
	if !AccountIDOK(o.Acct) {
		o.Acct = ""
	}
	r.V, r.RH, r.RespD, r.Acct, r.Hosts = ReceiptV4, nil, nil, "", nil
	if r.Call == ReceiptCallPoll {
		r.Consumer = ""
		return r, nil, nil
	}
	c, err := o.Commitment()
	if err != nil {
		return Receipt{}, nil, err
	}
	r.C, r.File, r.Empty = c, len(o.Hosts) > 0, false
	return r, o, nil
}

// validateReceiptV4 checks a v4 receipt: op and con, none of the values the commitment stands for, and a commitment on
// every receipt but a poll's. A poll says only whether it returned no pages.
func validateReceiptV4(r Receipt) error {
	poll := r.Call == ReceiptCallPoll
	switch {
	case r.Op == "" || r.Con == "":
		return errors.New("grant: v4 receipt without op or con")
	case r.RH != nil || r.RespD != nil || r.Acct != "" || r.Hosts != nil:
		return errors.New("grant: v4 receipt with an open value")
	case poll && (r.C != nil || r.File):
		return errors.New("grant: v4 receipt of a poll with a commitment")
	case !poll && len(r.C) != sha256.Size:
		return errors.New("grant: v4 receipt without a commitment")
	case !poll && r.Empty:
		return errors.New("grant: v4 receipt of a call that says empty")
	case r.Consumer != "" && (poll || !validConsumer(r.Consumer)):
		return errors.New("grant: v4 receipt with a consumer that a grant can't name")
	case r.File && r.Out == "unknown":
		return errors.New("grant: v4 receipt of a file step with out unknown")
	}
	// What it has in common with v2 is checked as v2.
	common := r
	common.V, common.C, common.File, common.Empty, common.Consumer = ReceiptV2, nil, false, false, ""
	common.RH, common.RespD = make([]byte, 32), make([]byte, 32)
	return ValidateReceipt(common)
}
