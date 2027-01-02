package tlog

import (
	"bytes"
	"cmp"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"viakelso.com/kelso/pkg/evidence"
)

// Approval evidence (12 Verification, `kelso audit verify-approval`): an approval decision is checked from the
// signed checkpoint down to the passkey signature, trusting nothing the gateway serves on its own.
//
//	pinned log key → checkpoint → inclusion proof → leaf → commitment → entry body (+ salt)
//	  → evidence member with the statement it signs → WebAuthn assertion → passkey.registered entry (included the same way)
//
// A decision a client app made ends at the app's key instead: the app's JWS → the key the entry records → an
// app.keys_seen entry of the app, earlier in the log, that logged that key (included the same way).

// Members of the entries approval evidence relies on.
const (
	EventApprovalDecided   = "approval.decided"
	EventPasskeyRegistered = "passkey.registered"
	EventAppKeysSeen       = "app.keys_seen"
	KindApproval           = "approval"
	KindAuth               = "auth"
)

// IncludedRecord is a log entry with its inclusion proof in the tree of the bundle's checkpoint.
type IncludedRecord struct {
	Record Record
	Proof  []Hash
}

// ApprovalBundle is what the gateway serves for one approval (GET /v1/audit/approvals/{approval}), in pkg/tlog
// types: the signed checkpoint the proofs are against, the approval.decided entries, the passkey.registered
// entries of the credentials they used and, for decisions client apps made, those apps' app.keys_seen entries.
type ApprovalBundle struct {
	Approval   string
	Workspace  string
	Checkpoint string // signed note
	Decisions  []IncludedRecord
	Passkeys   []IncludedRecord
	AppKeys    []IncludedRecord
}

// VerifiedDecision is one approval decision whose whole evidence chain checked.
type VerifiedDecision struct {
	Seq      uint64
	Decider  string // the entry's decider, equal to the evidence's who and the passkey's user
	Decision string
	Passkey  uint64 // the seq of the passkey.registered entry the assertion verified against; 0 for a client decision
	Verified evidence.Verified
	// Client is set for a decision a client app made (via: client, docs/design/35-client-approvals.md): the app's
	// JWS verified with the key the entry records. Its step-up (AMR, AuthTime) is the app's claim.
	Client *evidence.ClientDecision
	App    string // the client app, for a client decision
	// AppKeys is the seq of the app.keys_seen entry that logged the decision's key for the app before it, for a
	// client decision.
	AppKeys uint64
	// KeyReplacedBy is the seq of the app's latest app.keys_seen entry before the decision when that set no longer
	// held the decision's key (0 otherwise): the key had been rotated out, and the decision verified with a set kelso
	// still had cached. Worth a look, not a failure.
	KeyReplacedBy uint64
}

// ErrApprovalEvidence wraps every VerifyApprovalBundle failure; the reason never quotes entry bodies.
var ErrApprovalEvidence = errors.New("tlog: approval evidence invalid")

func evidenceErr(seq uint64, reason string, err error) error {
	if err != nil {
		return fmt.Errorf("%w: entry %d: %s: %w", ErrApprovalEvidence, seq, reason, err)
	}
	return fmt.Errorf("%w: entry %d: %s", ErrApprovalEvidence, seq, reason)
}

// VerifyApprovalBundle checks an approval bundle against pinned log keys and returns every decision, all of
// which verified: the checkpoint opens under keys (with their windows); each decision and passkey entry is
// present, hashes to its commitment and leaf, and is included in the checkpoint's tree; the decision entry names
// the approval and the workspace; a statement the entry names is the evidence's; that statement names the approval and the
// workspace; and the WebAuthn assertion verifies against the public key of a passkey.registered entry of the decider
// for that credential. It fails on the first problem.
func VerifyApprovalBundle(b ApprovalBundle, keys *KeyPins) ([]VerifiedDecision, error) {
	if keys == nil {
		return nil, fmt.Errorf("%w: no pinned log keys", ErrApprovalEvidence)
	}
	o, err := OpenPinned(b.Checkpoint, keys)
	if err != nil {
		return nil, fmt.Errorf("%w: checkpoint: %w", ErrApprovalEvidence, err)
	}
	if len(b.Decisions) == 0 {
		return nil, fmt.Errorf("%w: no decision", ErrApprovalEvidence)
	}
	type passkey struct {
		seq  uint64
		user string
		key  evidence.Key
	}
	passkeys := map[string][]passkey{}
	for _, p := range b.Passkeys {
		r := p.Record
		if err := included(r, p.Proof, o.Checkpoint, KindAuth, EventPasskeyRegistered, b.Workspace); err != nil {
			return nil, err
		}
		var f struct {
			User         string `json:"user"`
			CredentialID string `json:"credential_id"`
			PublicKey    []byte `json:"public_key"`
			Alg          int    `json:"alg"`
			RPID         string `json:"rp_id"`
			Origin       string `json:"origin"`
		}
		if err := r.decode(&f); err != nil {
			return nil, evidenceErr(r.Seq, "passkey entry members", err)
		}
		cred, err := base64.RawURLEncoding.DecodeString(f.CredentialID)
		if err != nil || len(cred) == 0 {
			return nil, evidenceErr(r.Seq, "passkey credential id", err)
		}
		passkeys[string(cred)] = append(passkeys[string(cred)], passkey{seq: r.Seq, user: f.User, key: evidence.Key{
			CredentialID: cred, COSEKey: f.PublicKey, Alg: f.Alg, RPID: f.RPID, Origin: f.Origin,
		}})
	}
	appKeys, err := loggedAppKeys(b, o.Checkpoint)
	if err != nil {
		return nil, err
	}
	out := make([]VerifiedDecision, 0, len(b.Decisions))
	for _, d := range b.Decisions {
		r := d.Record
		if err := included(r, d.Proof, o.Checkpoint, KindApproval, EventApprovalDecided, b.Workspace); err != nil {
			return nil, err
		}
		var f struct {
			Approval     string `json:"approval"`
			Decider      string `json:"decider"`
			Decision     string `json:"decision"`
			Statement    []byte `json:"statement"`
			Evidence     []byte `json:"evidence"`
			CredentialID string `json:"credential_id"`
		}
		if err := r.decode(&f); err != nil {
			return nil, evidenceErr(r.Seq, "decision entry members", err)
		}
		if f.Approval != b.Approval {
			return nil, evidenceErr(r.Seq, "the entry names another approval", nil)
		}
		if r.field("via") == "client" {
			v, err := verifyClientEntry(r, f.Decider, f.Decision, f.Statement, b, appKeys)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
			continue
		}
		ev, err := evidence.DecodeEvidence(f.Evidence)
		if err != nil {
			return nil, evidenceErr(r.Seq, "evidence", err)
		}
		// The gateway logs the statement once, inside the evidence that signs it. An entry that names it beside the
		// evidence must name the same one.
		if len(f.Statement) != 0 && !bytes.Equal(ev.ST, f.Statement) {
			return nil, evidenceErr(r.Seq, "the evidence signs other statement bytes than the entry records", nil)
		}
		cred, err := base64.RawURLEncoding.DecodeString(f.CredentialID)
		if err != nil || subtle.ConstantTimeCompare(cred, ev.Cred) != 1 {
			return nil, evidenceErr(r.Seq, "the entry's credential differs from the evidence's", err)
		}
		if ev.Who != f.Decider {
			return nil, evidenceErr(r.Seq, "the entry's decider differs from the evidence's", nil)
		}
		var (
			verified evidence.Verified
			used     uint64
		)
		lastErr := errors.New("no passkey.registered entry of the decider for this credential")
		for _, pk := range passkeys[string(cred)] {
			if pk.user != f.Decider || pk.seq > r.Seq {
				continue
			}
			v, err := evidence.VerifyAssertion(ev, pk.key)
			if err != nil {
				lastErr = err
				continue
			}
			verified, used, lastErr = v, pk.seq, nil
			break
		}
		if lastErr != nil {
			return nil, evidenceErr(r.Seq, "assertion", lastErr)
		}
		if verified.Statement.Aid != b.Approval || verified.Statement.Wsp != b.Workspace {
			return nil, evidenceErr(r.Seq, "the statement names another approval or workspace", nil)
		}
		if verified.Statement.Dec != f.Decision {
			return nil, evidenceErr(r.Seq, "the entry records another decision than the statement", nil)
		}
		out = append(out, VerifiedDecision{Seq: r.Seq, Decider: f.Decider, Decision: f.Decision, Passkey: used, Verified: verified})
	}
	return out, nil
}

// loggedSet is one app.keys_seen entry: the app and the thumbprints of the keys it logged.
type loggedSet struct {
	seq  uint64
	app  string
	keys []string
}

// loggedAppKeys checks the bundle's app.keys_seen entries and returns the sets they logged, in log order. A key's
// thumbprint is computed from its logged JWK, and must equal the entry's jkt.
func loggedAppKeys(b ApprovalBundle, c Checkpoint) ([]loggedSet, error) {
	var out []loggedSet
	for _, k := range b.AppKeys {
		r := k.Record
		if err := included(r, k.Proof, c, KindAdmin, EventAppKeysSeen, b.Workspace); err != nil {
			return nil, err
		}
		var f struct {
			App  string `json:"app"`
			Keys []struct {
				JKT string          `json:"jkt"`
				JWK json.RawMessage `json:"jwk"`
			} `json:"keys"`
		}
		if err := r.decode(&f); err != nil || f.App == "" {
			return nil, evidenceErr(r.Seq, "app.keys_seen members", err)
		}
		set := loggedSet{seq: r.Seq, app: f.App}
		for _, lk := range f.Keys {
			pub, err := evidence.ParseUpstreamKey(lk.JWK)
			if err != nil {
				return nil, evidenceErr(r.Seq, "app.keys_seen key", err)
			}
			if pub.Thumbprint() != lk.JKT {
				return nil, evidenceErr(r.Seq, "an app.keys_seen thumbprint isn't its key's", nil)
			}
			set.keys = append(set.keys, lk.JKT)
		}
		out = append(out, set)
	}
	slices.SortFunc(out, func(a, b loggedSet) int { return cmp.Compare(a.seq, b.seq) })
	return out, nil
}

// anchorKey returns the latest set of app logged before seq that holds the key jkt (0: none), and the app's latest
// set before seq when that one no longer holds it (0 otherwise): the key had been replaced when the decision was
// made, which a set cached for up to its lifetime still allows.
func anchorKey(sets []loggedSet, app, jkt string, seq uint64) (anchor, replacedBy uint64) {
	var latest *loggedSet
	for i := range sets {
		s := &sets[i]
		if s.app != app || s.seq >= seq {
			continue
		}
		latest = s
		if slices.Contains(s.keys, jkt) {
			anchor = s.seq
		}
	}
	if anchor != 0 && latest != nil && latest.seq != anchor {
		replacedBy = latest.seq
	}
	return anchor, replacedBy
}

// verifyClientEntry checks a client decision entry (35 Audit): the JWS verifies with the JWK the entry records (whose
// thumbprint it also records) and is the entry's decision over the entry's statement, which names the approval and
// the workspace (a reject may have none); and that key is one an app.keys_seen entry logged for the entry's app before the entry.
func verifyClientEntry(r Record, decider, decision string, statement []byte, b ApprovalBundle, appKeys []loggedSet) (VerifiedDecision, error) {
	var f struct {
		App            string `json:"app"`
		ClientDecision string `json:"client_decision"`
		ClientKey      struct {
			JKT string          `json:"jkt"`
			JWK json.RawMessage `json:"jwk"`
		} `json:"client_key"`
	}
	if err := r.decode(&f); err != nil || len(f.ClientKey.JWK) == 0 {
		return VerifiedDecision{}, evidenceErr(r.Seq, "client decision members", err)
	}
	d, err := evidence.VerifyClientDecisionFor(f.ClientDecision, f.ClientKey.JWK, evidence.ClientDecisionWant{
		App: f.App, Decider: decider, Approval: b.Approval, Decision: decision, Statement: statement,
		JKT: f.ClientKey.JKT, At: r.Time})
	if err != nil {
		return VerifiedDecision{}, evidenceErr(r.Seq, "client decision", err)
	}
	var st evidence.Statement // zero for a reject that names no statement
	if d.STHash != nil {
		if st, err = evidence.DecodeStatement(statement); err != nil {
			return VerifiedDecision{}, evidenceErr(r.Seq, "statement", err)
		}
		if st.Aid != b.Approval || st.Wsp != b.Workspace {
			return VerifiedDecision{}, evidenceErr(r.Seq, "the statement names another approval or workspace", nil)
		}
		if decision != "deny" && st.Dec != decision {
			return VerifiedDecision{}, evidenceErr(r.Seq, "the entry records another decision than the statement", nil)
		}
	}
	anchor, replaced := anchorKey(appKeys, f.App, d.Thumbprint, r.Seq)
	if anchor == 0 {
		return VerifiedDecision{}, evidenceErr(r.Seq, "no app.keys_seen entry of the app logged the decision's key before it", nil)
	}
	return VerifiedDecision{Seq: r.Seq, Decider: decider, Decision: decision, Verified: evidence.Verified{Statement: st, Who: decider},
		Client: &d, App: f.App, AppKeys: anchor, KeyReplacedBy: replaced}, nil
}

// decode reads members of both parts of a checked record into v.
func (r Record) decode(v any) error {
	b, err := r.Body()
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// field is EntryField over both parts of a checked record.
func (r Record) field(name string) string {
	b, err := r.Body()
	if err != nil {
		return ""
	}
	return EntryField(b, name)
}

// included checks one bundle entry: present, of the expected kind, event and workspace, and included in c.
func included(r Record, proof []Hash, c Checkpoint, kind, event, workspace string) error {
	if r.State != StatePresent && r.State != "" {
		return evidenceErr(r.Seq, "the entry was "+string(r.State), nil)
	}
	if err := VerifyIncluded(r, proof, c); err != nil {
		return evidenceErr(r.Seq, "inclusion", err)
	}
	if EntryField(r.Entry, "kind") != kind || EntryField(r.Entry, "event") != event {
		return evidenceErr(r.Seq, "not a "+event+" entry", nil)
	}
	if EntryField(r.Entry, "tenant") != workspace {
		return evidenceErr(r.Seq, "the entry names another workspace", nil)
	}
	return nil
}
