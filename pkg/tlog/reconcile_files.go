package tlog

// Reconciliation of file steps (docs/design/25-files.md#audit-and-receipts): a download's file step gets a
// receipt v3 naming the host of every hop, and the gateway's call entry carries a file object with the hosts and
// the hash of the bytes the broker streamed (sha256_source, which equals the receipt's respd). An upload step (25
// Uploads, Audit) gets a receipt v3 naming its one hop, whose rh binds the file through the upload digest, and the call
// entry's file object (direction "upload") lists the host of every upload step of the call. Its respd is the digest of
// the service's answer, not of the file, so it is not compared with the file object. ReconcileFiles compares the two
// for every v3 receipt the broker logged, after Reconcile matched receipts to entries by grant.

import (
	"bytes"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"slices"
)

// File finding kinds.
const (
	// FindingFileMismatch: a file step's receipt (v3) is logged on an entry without a file object, or the entry's
	// hosts or sha256_source differ from the receipt's hosts or respd: the gateway described a download otherwise
	// than the broker executed it; or an upload step's receipt names a host the entry's upload file object doesn't
	// list.
	FindingFileMismatch = "file_mismatch"
	// FindingReceiptVersionUnknown: the export holds signed receipts of a version this verifier doesn't know. They
	// are skipped, with their grants, instead of stopping the comparison (25 Receipt v3); upgrade to compare them.
	FindingReceiptVersionUnknown = "receipt_version_unknown"
)

// FileObject is what reconciliation reads from the file object of a call entry (25 Audit and receipts): the hosts
// of the file step and the SHA-256 of the bytes the broker streamed, lower-case hex; for an upload (Direction
// "upload") the host of every upload step. Name, size and type are never compared here.
type FileObject struct {
	Direction    string   `json:"direction"`
	Hosts        []string `json:"hosts"`
	SHA256Source string   `json:"sha256_source"`
	Binding      string   `json:"binding"`
}

// ParseFileObject reads the file object of a call entry body. ok is false when the body has none or doesn't
// parse.
func ParseFileObject(body []byte) (FileObject, bool) {
	var e struct {
		File *FileObject `json:"file"`
	}
	if json.Unmarshal(body, &e) != nil || e.File == nil {
		return FileObject{}, false
	}
	return *e.File, true
}

// FileCall is one gateway entry's file step as reconciliation compares it: the grant that carries the entry's
// receipt (the last one sent), every grant the entry lists (an upload's steps may be any of them), and the entry's
// file object, if any.
type FileCall struct {
	Seq    uint64
	Grant  []byte
	Grants [][]byte
	File   *FileObject
}

// FileDirectionUpload is the direction of an upload's file object.
const FileDirectionUpload = "upload"

func (c FileCall) upload() bool { return c.File != nil && c.File.Direction == FileDirectionUpload }

// FileReceipt is the part of a v3 receipt reconciliation compares.
type FileReceipt struct {
	Grant   []byte
	Hosts   []string
	RespD   []byte
	Outcome string
}

// ReconcileFiles compares every v3 receipt with the entry that logged its grant (calls, as Reconcile matched
// them): the entry must carry a file object whose hosts equal the receipt's in order (a v3 receipt always names at
// least one), and for a receipt with outcome ok, whose sha256_source equals the receipt's respd. The entry is the
// audited party's own record, so an entry that leaves either out doesn't pass. An upload step's receipt
// may be on any grant of an entry whose file object is an upload: every host it names must be one the entry lists,
// whatever the outcome (a service that refused the file answered all the same). A v3 receipt on any grant of an
// entry without a file object is a mismatch too, so a file step can't hide among the earlier grants of another call. A v3 receipt without an entry is
// already receipt_without_entry in Reconcile and isn't reported again. Findings are ordered by grant id.
func ReconcileFiles(calls []FileCall, receipts []FileReceipt) []Finding {
	byGrant := make(map[string]FileCall, len(calls))
	for _, c := range calls {
		if _, dup := byGrant[string(c.Grant)]; !dup {
			byGrant[string(c.Grant)] = c
		}
	}
	// Any other grant of an entry: an upload's steps are compared below; an earlier grant of a download (an earlier
	// attempt) isn't, as before; one of an entry without a file object is a file step the entry doesn't describe.
	earlier := map[string]FileCall{}
	for _, c := range calls {
		for _, g := range c.Grants {
			if _, last := byGrant[string(g)]; last {
				continue
			}
			if _, dup := earlier[string(g)]; !dup {
				earlier[string(g)] = c
			}
		}
	}
	var out []Finding
	for _, r := range receipts {
		c, ok := byGrant[string(r.Grant)]
		if !ok {
			if c, ok = earlier[string(r.Grant)]; !ok || c.File != nil && !c.upload() {
				continue
			}
		}
		f := Finding{Kind: FindingFileMismatch, Grant: hex.EncodeToString(r.Grant), Seq: c.Seq}
		switch {
		case c.File == nil:
			out = append(out, f)
		case c.upload():
			if len(r.Hosts) == 0 || slices.ContainsFunc(r.Hosts, func(h string) bool { return !slices.Contains(c.File.Hosts, h) }) {
				out = append(out, f)
			}
		case !slices.Equal(c.File.Hosts, r.Hosts):
			out = append(out, f)
		case r.Outcome == "ok" && !sameHexHash(c.File.SHA256Source, r.RespD):
			out = append(out, f)
		case c.File.SHA256Source != "" && !sameHexHash(c.File.SHA256Source, r.RespD):
			out = append(out, f)
		}
	}
	slices.SortStableFunc(out, func(a, b Finding) int { return bytes.Compare([]byte(a.Grant), []byte(b.Grant)) })
	return out
}

func sameHexHash(h string, want []byte) bool {
	b, err := hex.DecodeString(h)
	return err == nil && len(b) == 32 && len(want) == 32 && subtle.ConstantTimeCompare(b, want) == 1
}
