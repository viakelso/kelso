package audit

import (
	"crypto/sha256"
	"encoding/hex"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/tlog"
)

// SignedAnswer is a broker's answer to a grant: an ExecResult, or the ExecTrailer of a streamed one.
type SignedAnswer interface {
	GetReceipt() []byte
	GetReceiptOpening() *brokerv1.ReceiptOpening
}

// Openings returns the opening of an answer's receipt as an entry's content keeps it (12 The receipt). There is none for a
// receipt without a commitment, and none is kept that doesn't open the receipt: reconciliation then reports it as missing.
// The receipt's signature isn't checked here.
func Openings(a SignedAnswer) []tlog.Opening {
	o := ReceiptOpening(a)
	if o == nil || o.OpensSigned(a.GetReceipt()) != nil {
		return nil
	}
	h := sha256.Sum256(a.GetReceipt())
	return []tlog.Opening{{Receipt: hex.EncodeToString(h[:]), Salt: hex.EncodeToString(o.Salt), RH: hex.EncodeToString(o.RH),
		RespD: hex.EncodeToString(o.RespD), Acct: o.Acct, Hosts: o.Hosts}}
}

// ReceiptOpening is the opening a broker sent beside its receipt, unchecked; nil for none.
func ReceiptOpening(a SignedAnswer) *grant.ReceiptOpening {
	o := a.GetReceiptOpening()
	if o == nil {
		return nil
	}
	return &grant.ReceiptOpening{Salt: o.GetSalt(), RH: o.GetRh(), RespD: o.GetRespd(), Acct: o.GetAcct(), Hosts: o.GetHosts()}
}

// AddExecution sets on an entry's fields for whom its grants were signed and the openings of its receipts, where there are any.
func AddExecution(f map[string]any, consumer string, openings []tlog.Opening) {
	if consumer != "" {
		f["consumer"] = consumer
	}
	if len(openings) > 0 {
		f[tlog.MemberOpenings] = openings
	}
}
