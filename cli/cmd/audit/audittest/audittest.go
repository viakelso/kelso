// Package audittest is a test double of a gateway's audit log for the CLI's tests: an in-memory log written the way
// the gateway writes one (salted commitments, the chain, stored tree hashes, checkpoints signed with Ed25519 log
// keys), passkeys that register and decide approvals into it, and an HTTP handler serving the audit routes of the
// OpenAPI document in its wire format, with hooks to tamper with what it serves. It holds test keys only.
package audittest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"viakelso.com/kelso/cli/cmd/audit"
	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/tlog"
)

// Defaults of a test log.
const (
	Host      = "kelso.test"
	Workspace = "wsp_testwspace0000000000000"
	RPID      = "kelso.test"
	WebOri    = "https://kelso.test"
)

// Origin is the test log's origin.
var Origin = tlog.Origin(Host, Workspace)

// Key is a log signing key.
type Key struct {
	Pub    ed25519.PublicKey
	Signer note.Signer
}

// NewKey returns a fresh log key for origin.
func NewKey(t testing.TB, origin string) Key {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := tlog.NewSigner(origin, pub, func(m []byte) ([]byte, error) { return ed25519.Sign(priv, m), nil })
	if err != nil {
		t.Fatal(err)
	}
	return Key{Pub: pub, Signer: s}
}

// VKey returns the key's note verifier key.
func (k Key) VKey(t testing.TB) string {
	t.Helper()
	v, err := tlog.VerifierKey(k.Signer.Name(), k.Pub)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// Log is an in-memory audit log. Its methods are safe for concurrent use.
type Log struct {
	t         testing.TB
	Origin    string
	Workspace string

	mu      sync.Mutex
	recs    []tlog.Record
	stored  map[int64]tlog.Hash
	chain   tlog.Hash
	notes   []string // signed checkpoints, in the order signed
	signers []Key
	served  []audit.ServedKey // after Rotate: the keys discovery serves
	clock   time.Time
}

// New returns an empty log for Origin with one signing key.
func New(t testing.TB) *Log { return NewFor(t, Host, Workspace) }

// NewFor returns an empty log of a workspace on a gateway host, with one signing key.
func NewFor(t testing.TB, host, workspace string) *Log {
	origin := tlog.Origin(host, workspace)
	return &Log{t: t, Origin: origin, Workspace: workspace, stored: map[int64]tlog.Hash{},
		signers: []Key{NewKey(t, origin)}, clock: time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)}
}

// Keys returns the signing keys.
func (l *Log) Keys() []Key {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.signers)
}

// SetSigners replaces the keys that sign the next checkpoints (a rotation signs with two).
func (l *Log) SetSigners(keys ...Key) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.signers = keys
}

// Pins returns the pins discovery serves: those of the current signing keys, each valid from size 1, or after
// Rotate the windows of the old and new keys.
func (l *Log) Pins() []tlog.KeyPin { return audit.Pins(l.Served()) }

// Served returns the keys as discovery serves them (Pins, with the rotation checkpoint of a key that joined by
// Rotate).
func (l *Log) Served() []audit.ServedKey {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.served != nil {
		return slices.Clone(l.served)
	}
	out := make([]audit.ServedKey, 0, len(l.signers))
	for _, k := range l.signers {
		out = append(out, audit.ServedKey{KeyPin: tlog.KeyPin{VKey: k.VKey(l.t), From: 1}})
	}
	return out
}

// Rotate rotates the log key the way the gateway does: a checkpoint of the current size is signed by the current
// keys and next, and kept; the current keys' windows end at that size and next's starts there, served with that
// checkpoint. Next then signs alone. It returns the dual-signed checkpoint.
func (l *Log) Rotate(next Key) string {
	served := l.Served()
	l.mu.Lock()
	defer l.mu.Unlock()
	size := uint64(len(l.recs))
	if size == 0 {
		l.t.Fatal("audittest: rotate an empty log")
	}
	l.signers = append(l.signers, next)
	n := l.signLocked(size, l.rootLocked(size))
	l.notes = append(l.notes, n)
	for i := range served {
		if served[i].Until == 0 {
			served[i].Until = size
		}
	}
	l.served = append(served, audit.ServedKey{KeyPin: tlog.KeyPin{VKey: next.VKey(l.t), From: size}, Checkpoint: n})
	l.signers = []Key{next}
	return n
}

func (l *Log) reader() tlog.HashReader {
	return tlog.HashReaderFunc(func(idx []int64) ([]tlog.Hash, error) {
		out := make([]tlog.Hash, len(idx))
		for i, x := range idx {
			h, ok := l.stored[x]
			if !ok {
				return nil, fmt.Errorf("no stored hash %d", x)
			}
			out[i] = h
		}
		return out, nil
	})
}

// Append adds an entry with the given members over the defaults (v, kind "call", workspace, time).
func (l *Log) Append(fields map[string]any) tlog.Record {
	return l.append(fields, nil, nil)
}

// AppendV2 adds an entry of version 2: fields is its first part, content its second.
func (l *Log) AppendV2(fields, content map[string]any) tlog.Record {
	l.t.Helper()
	c, err := json.Marshal(content)
	if err != nil {
		l.t.Fatal(err)
	}
	salt := make([]byte, tlog.SaltSize)
	_, _ = rand.Read(salt)
	h, err := tlog.ContentCommit(salt, c)
	if err != nil {
		l.t.Fatal(err)
	}
	fields = maps.Clone(fields)
	fields["v"], fields[tlog.MemberContentCommit] = 2, hex.EncodeToString(h[:])
	return l.append(fields, c, salt)
}

func (l *Log) append(fields map[string]any, content, contentSalt []byte) tlog.Record {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.clock = l.clock.Add(1500 * time.Millisecond)
	body := map[string]any{"v": 1, "kind": "call", "tenant": l.Workspace, "time": l.clock.Format(time.RFC3339Nano)}
	maps.Copy(body, fields)
	entry, err := json.Marshal(body)
	if err != nil {
		l.t.Fatal(err)
	}
	entry, err = tlog.Canonical(entry)
	if err != nil {
		l.t.Fatal(err)
	}
	salt := make([]byte, tlog.SaltSize)
	_, _ = rand.Read(salt)
	return l.appendLocked(tlog.Record{Kind: body["kind"].(string), Time: l.clock, Entry: entry, Salt: salt, State: tlog.StatePresent,
		Content: content, ContentSalt: contentSalt})
}

func (l *Log) appendLocked(r tlog.Record) tlog.Record {
	commit, err := tlog.Commit(r.Salt, r.Entry)
	if err != nil {
		l.t.Fatal(err)
	}
	r.Seq = uint64(len(l.recs) + 1)
	leaf := tlog.Leaf(commit)
	first, hs, err := tlog.StoredHashes(r.Seq, leaf, l.reader())
	if err != nil {
		l.t.Fatal(err)
	}
	for i, h := range hs {
		l.stored[first+int64(i)] = h
	}
	l.chain = tlog.Chain(l.chain, commit)
	r.Commit, r.Leaf, r.Prev = commit[:], leaf[:], bytes.Clone(l.chain[:])
	l.recs = append(l.recs, r)
	return r
}

// AppendN adds n call entries.
func (l *Log) AppendN(n int) {
	for i := range n {
		l.Append(map[string]any{"summary": fmt.Sprintf("entry %d", i), "big": uint64(1<<53 - 1), "note": "<\u2028>"})
	}
}

// Erase removes the body and salt of entry seq, as an erasure does (its commitment stays), and appends the admin
// audit.erased entry that names it.
func (l *Log) Erase(seq uint64) {
	l.mu.Lock()
	r := &l.recs[seq-1]
	r.Entry, r.Salt, r.State, r.Content, r.ContentSalt = nil, nil, tlog.StateErased, nil, nil
	l.mu.Unlock()
	l.Append(map[string]any{"kind": tlog.KindAdmin, "event": tlog.EventErased, tlog.MemberErasedSeq: seq})
}

// Size is the number of entries.
func (l *Log) Size() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return uint64(len(l.recs))
}

// Records returns a copy of the entries.
func (l *Log) Records() []tlog.Record {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.recs)
}

// Root is the tree root at size.
func (l *Log) Root(size uint64) tlog.Hash {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rootLocked(size)
}

func (l *Log) rootLocked(size uint64) tlog.Hash {
	if size == 0 {
		return tlog.EmptyRoot
	}
	r, err := tlog.TreeRoot(size, l.reader())
	if err != nil {
		l.t.Fatal(err)
	}
	return r
}

// Checkpoint signs a checkpoint of the whole log, keeps it and returns it.
func (l *Log) Checkpoint() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	size := uint64(len(l.recs))
	n := l.signLocked(size, l.rootLocked(size))
	l.notes = append(l.notes, n)
	return n
}

// Sign signs any checkpoint with the current keys without keeping it (forged roots, for tests).
func (l *Log) Sign(size uint64, root tlog.Hash) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.signLocked(size, root)
}

func (l *Log) signLocked(size uint64, root tlog.Hash) string {
	signers := make([]note.Signer, len(l.signers))
	for i, k := range l.signers {
		signers[i] = k.Signer
	}
	n, err := tlog.Sign(tlog.Checkpoint{Origin: l.Origin, Size: size, Root: root}, signers...)
	if err != nil {
		l.t.Fatal(err)
	}
	return n
}

// Latest is the last checkpoint kept ("" before the first).
func (l *Log) Latest() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.notes) == 0 {
		return ""
	}
	return l.notes[len(l.notes)-1]
}

// Fork returns a log with the same keys and the first n entries of l (same salts and hashes), which then diverges
// as entries are appended to it.
func (l *Log) Fork(n uint64) *Log {
	l.mu.Lock()
	defer l.mu.Unlock()
	f := &Log{t: l.t, Origin: l.Origin, Workspace: l.Workspace, stored: map[int64]tlog.Hash{}, signers: slices.Clone(l.signers),
		served: slices.Clone(l.served), clock: l.clock}
	for _, r := range l.recs[:n] {
		f.appendLocked(tlog.Record{Kind: r.Kind, Time: r.Time, Entry: r.Entry, Salt: r.Salt, State: r.State})
	}
	return f
}

// Proof is an inclusion proof of seq in the tree of size.
func (l *Log) Proof(seq, size uint64) []tlog.Hash {
	l.mu.Lock()
	defer l.mu.Unlock()
	p, err := tlog.ProveInclusion(seq, size, l.reader())
	if err != nil {
		l.t.Fatal(err)
	}
	return p
}

// Consistency is a consistency proof from size from to size to.
func (l *Log) Consistency(from, to uint64) ([]tlog.Hash, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return tlog.ProveConsistency(from, to, l.reader())
}

// Export writes the export of entries from seq on, each kept checkpoint right after the entry it covers.
func (l *Log) Export(w io.Writer, from uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	ew := tlog.NewExportWriter(w)
	if from > 1 {
		var r tlog.Range
		for _, rec := range l.recs[:from-1] {
			leaf, _ := tlog.HashFrom(rec.Leaf)
			r.Append(leaf)
		}
		chain, _ := tlog.HashFrom(l.recs[from-2].Prev)
		if err := ew.Start(from, chain, r.Frontier()); err != nil {
			l.t.Fatal(err)
		}
	}
	bySize := map[uint64][]string{}
	for _, n := range l.notes {
		c, err := tlog.ParseCheckpoint(n[:bytes.Index([]byte(n), []byte("\n\n"))+1])
		if err != nil {
			l.t.Fatal(err)
		}
		bySize[c.Size] = append(bySize[c.Size], n)
	}
	for _, rec := range l.recs[from-1:] {
		if err := ew.Entry(rec); err != nil {
			l.t.Fatal(err)
		}
		for _, n := range bySize[rec.Seq] {
			if err := ew.Checkpoint(tlog.CheckpointLine{SignedNote: n}); err != nil {
				l.t.Fatal(err)
			}
		}
	}
}

// Passkey is a test Ed25519 passkey.
type Passkey struct {
	priv ed25519.PrivateKey
	COSE []byte
	Cred []byte
}

// NewPasskey returns a fresh passkey.
func NewPasskey(t testing.TB) Passkey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cose, err := dcbor.Marshal(map[int]any{1: 1, 3: evidence.AlgEdDSA, -1: 6, -2: []byte(pub)})
	if err != nil {
		t.Fatal(err)
	}
	cred := make([]byte, 16)
	_, _ = rand.Read(cred)
	return Passkey{priv: priv, COSE: cose, Cred: cred}
}

// CredID is the credential id as entries carry it.
func (p Passkey) CredID() string { return base64.RawURLEncoding.EncodeToString(p.Cred) }

// Register appends the passkey.registered entry of user.
func (p Passkey) Register(l *Log, user string) tlog.Record {
	return l.Append(map[string]any{"kind": tlog.KindAuth, "event": tlog.EventPasskeyRegistered, "user": user,
		"credential_id": p.CredID(), "public_key": p.COSE, "alg": evidence.AlgEdDSA, "rp_id": RPID, "origin": WebOri})
}

// Assert signs st as a browser and authenticator would, naming who; cred overrides the credential id.
func (p Passkey) Assert(t testing.TB, st []byte, who string) []byte {
	t.Helper()
	cdj := []byte(`{"type":"webauthn.get","challenge":"` + base64.RawURLEncoding.EncodeToString(evidence.Challenge(st)) +
		`","origin":"` + WebOri + `"}`)
	rp := sha256.Sum256([]byte(RPID))
	ad := binary.BigEndian.AppendUint32(append(rp[:], evidence.FlagUP|evidence.FlagUV), 7)
	cdh := sha256.Sum256(cdj)
	ev := evidence.Evidence{ST: st, Who: who, Cred: p.Cred, WA: evidence.Assertion{
		AD: ad, CDJ: cdj, Sig: ed25519.Sign(p.priv, append(bytes.Clone(ad), cdh[:]...)),
	}}
	b, err := ev.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Decide appends an approval.decided entry for approval by user, with the evidence ev over st (from Assert, or
// forged) and the credential of p.
func (p Passkey) Decide(l *Log, approval, user string, st, ev []byte) tlog.Record {
	return p.DecideAs(l, evidence.DecisionApprove, approval, user, st, ev)
}

// DecideAs is Decide with the decision the entry records.
func (p Passkey) DecideAs(l *Log, decision, approval, user string, st, ev []byte) tlog.Record {
	return l.Append(map[string]any{"kind": tlog.KindApproval, "event": tlog.EventApprovalDecided, "approval": approval,
		"decider": user, "decision": decision, "statement": st, "evidence": ev, "credential_id": p.CredID()})
}

// Statement is an approval statement of the log's workspace for approval, live for the first ten minutes of the
// log's clock (New starts it at 2026-12-05T10:00:00Z).
func Statement(t testing.TB, workspace, approval string) []byte {
	t.Helper()
	return statement(t, workspace, approval, evidence.DecisionApprove, map[string]string{})
}

// Answer is Statement for the answer to a service's question, choice as evidence.AnswerChoice names it.
func Answer(t testing.TB, workspace, approval, choice string) []byte {
	t.Helper()
	return statement(t, workspace, approval, evidence.DecisionAnswer, map[string]string{evidence.AnswerBind + "1": choice})
}

func statement(t testing.TB, workspace, approval, decision string, bind map[string]string) []byte {
	t.Helper()
	h := sha256.Sum256([]byte("h"))
	st, err := evidence.Statement{
		V: evidence.Version, Wsp: workspace, Aid: approval, Nonce: bytes.Repeat([]byte{1}, 16), Iat: 1_796_464_740,
		Exp: 1_796_465_340, Brk: "brk_x", Con: "con_x", Op: "github.issue.comment.create@1", Eff: []string{"outward"},
		Root: "usr_alice", Ch: h[:], DH: h[:], Bind: bind, N: 1, Dec: decision,
	}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// ClientApp is a test client app (docs/design/35-client-approvals.md) with an Ed25519 key.
type ClientApp struct {
	ID   string
	priv ed25519.PrivateKey
	JWK  map[string]string
	JKT  string
}

// NewClientApp returns a client app with a fresh key.
func NewClientApp(t testing.TB, id string) ClientApp {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x := base64.RawURLEncoding.EncodeToString(pub)
	tp := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`))
	return ClientApp{ID: id, priv: priv, JWK: map[string]string{"kty": "OKP", "crv": "Ed25519", "x": x},
		JKT: base64.RawURLEncoding.EncodeToString(tp[:])}
}

// Sign is the app's decision JWS for user on approval over st, valid for the first ten minutes of the log's clock;
// mod changes the claims.
func (a ClientApp) Sign(t testing.TB, approval, user string, st []byte, mod func(map[string]any)) string {
	t.Helper()
	iat := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	sum := sha256.Sum256(st)
	c := map[string]any{"iss": a.ID, "aud": "https://" + Host, "sub": user, "aid": approval,
		"st_hash": base64.RawURLEncoding.EncodeToString(sum[:]), "decision": "approve", "amr": []string{"totp"},
		"auth_time": iat.Unix(), "iat": iat.Unix(), "exp": iat.Add(10 * time.Minute).Unix(), "jti": "j-" + approval}
	if mod != nil {
		mod(c)
	}
	h, _ := json.Marshal(map[string]string{"alg": "EdDSA", "typ": evidence.ClientDecisionType, "kid": "k1"})
	cb, _ := json.Marshal(c)
	in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(cb)
	return in + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(a.priv, []byte(in)))
}

// KeysSeen appends the app.keys_seen entry that logs the app's key (35 Audit).
func (a ClientApp) KeysSeen(l *Log) tlog.Record {
	return l.Append(map[string]any{"kind": tlog.KindAdmin, "event": tlog.EventAppKeysSeen, "app": a.ID, "client_id": a.ID,
		"source": "jwks", "keys": []map[string]any{{"kid": "k1", "jkt": a.JKT, "jwk": a.JWK}}})
}

// Decide appends the approval.decided entry of a client decision jws, recording key as the verifying key. Without a
// statement it is a reject that names none.
func (a ClientApp) Decide(l *Log, approval, user string, st []byte, jws string, key ClientApp) tlog.Record {
	decision := "approve"
	if st == nil {
		decision = "deny"
	}
	return l.Append(map[string]any{"kind": tlog.KindApproval, "event": tlog.EventApprovalDecided, "approval": approval,
		"decider": user, "decision": decision, "statement": st, "evidence": []byte{}, "credential_id": "",
		"via": "client", "app": a.ID, "client_decision": jws, "amr": []string{"totp"},
		"client_key": map[string]any{"kid": "k1", "jkt": key.JKT, "jwk": key.JWK}})
}
