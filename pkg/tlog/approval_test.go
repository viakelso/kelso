package tlog_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"slices"
	"testing"

	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/tlog"
)

const (
	workspace = "wsp_testwspace0000000000000"
	rpID      = "kelso.test"
	webOri    = "https://kelso.test"
)

// authenticator is a test Ed25519 passkey.
type authenticator struct {
	priv ed25519.PrivateKey
	cose []byte
	cred []byte
}

func newAuthenticator(t *testing.T) authenticator {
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
	return authenticator{priv: priv, cose: cose, cred: cred}
}

// assert signs st as a browser and authenticator would, for who.
func (a authenticator) assert(t *testing.T, st []byte, who string) []byte {
	t.Helper()
	cdj := []byte(`{"type":"webauthn.get","challenge":"` + base64.RawURLEncoding.EncodeToString(evidence.Challenge(st)) +
		`","origin":"` + webOri + `"}`)
	rp := sha256.Sum256([]byte(rpID))
	ad := binary.BigEndian.AppendUint32(append(rp[:], evidence.FlagUP|evidence.FlagUV), 1)
	cdh := sha256.Sum256(cdj)
	ev := evidence.Evidence{ST: st, Who: who, Cred: a.cred, WA: evidence.Assertion{
		AD: ad, CDJ: cdj, Sig: ed25519.Sign(a.priv, append(bytes.Clone(ad), cdh[:]...)),
	}}
	b, err := ev.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func statement(t *testing.T, apr string) []byte {
	t.Helper()
	return statementOf(t, apr, evidence.DecisionApprove, map[string]string{})
}

func statementOf(t *testing.T, apr, decision string, bind map[string]string) []byte {
	t.Helper()
	h := sha256.Sum256([]byte("h"))
	st, err := evidence.Statement{
		V: evidence.Version, Wsp: workspace, Aid: apr, Nonce: bytes.Repeat([]byte{1}, 16), Iat: 1_760_000_000,
		Exp: 1_760_000_300, Brk: "brk_x", Con: "con_x", Op: "github.issue.comment.create@1", Eff: []string{"outward"},
		Root: "usr_alice", Ch: h[:], DH: h[:], Bind: bind, N: 1, Dec: decision,
	}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestVerifyApprovalBundle(t *testing.T) {
	const apr = "apr_01"
	alice, mallory := newAuthenticator(t), newAuthenticator(t)
	l := newMemLog(t)
	cred := base64.RawURLEncoding.EncodeToString
	pk := l.append(map[string]any{"kind": tlog.KindAuth, "event": tlog.EventPasskeyRegistered, "user": "usr_alice",
		"credential_id": cred(alice.cred), "public_key": alice.cose, "alg": evidence.AlgEdDSA, "rp_id": rpID, "origin": webOri})
	l.appendN(3)
	st := statement(t, apr)
	dec := l.append(map[string]any{"kind": tlog.KindApproval, "event": tlog.EventApprovalDecided, "approval": apr,
		"decider": "usr_alice", "decision": "approve", "statement": st, "evidence": alice.assert(t, st, "usr_alice"),
		"credential_id": cred(alice.cred)})
	// An entry with the same statement but another key's assertion (a forged decision).
	forged := l.append(map[string]any{"kind": tlog.KindApproval, "event": tlog.EventApprovalDecided, "approval": apr,
		"decider": "usr_alice", "decision": "approve", "statement": st, "evidence": mallory.assert(t, st, "usr_alice"),
		"credential_id": cred(mallory.cred)})
	// As the gateway writes it: the statement only inside the evidence. One that names another beside it is refused.
	once := l.append(map[string]any{"kind": tlog.KindApproval, "event": tlog.EventApprovalDecided, "approval": apr,
		"decider": "usr_alice", "decision": "approve", "evidence": alice.assert(t, st, "usr_alice"),
		"credential_id": cred(alice.cred)})
	twoStatements := l.append(map[string]any{"kind": tlog.KindApproval, "event": tlog.EventApprovalDecided, "approval": apr,
		"decider": "usr_alice", "decision": "approve", "statement": statement(t, "apr_02"),
		"evidence": alice.assert(t, st, "usr_alice"), "credential_id": cred(alice.cred)})
	said := statementOf(t, apr, evidence.DecisionAnswer, map[string]string{evidence.AnswerBind + "1": evidence.AnswerChoice(2)})
	record := func(decision string, st []byte) tlog.Record {
		return l.append(map[string]any{"kind": tlog.KindApproval, "event": tlog.EventApprovalDecided, "approval": apr,
			"decider": "usr_alice", "decision": decision, "evidence": alice.assert(t, st, "usr_alice"), "credential_id": cred(alice.cred)})
	}
	answer, answerAsApproval, approvalAsAnswer := record("answer", said), record("approve", said), record("answer", st)
	other := l.append(map[string]any{"summary": "unrelated"})
	cp := l.checkpoint()
	size := uint64(len(l.recs))
	prove := func(r tlog.Record) []tlog.Hash {
		p, err := tlog.ProveInclusion(r.Seq, size, l.reader())
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	vk, _ := tlog.VerifierKey(origin, l.pubs[0])
	keys, err := tlog.NewKeyPins(origin, []tlog.KeyPin{{VKey: vk, From: 1}})
	if err != nil {
		t.Fatal(err)
	}
	bundle := func() tlog.ApprovalBundle {
		return tlog.ApprovalBundle{Approval: apr, Workspace: workspace, Checkpoint: cp,
			Decisions: []tlog.IncludedRecord{{Record: dec, Proof: prove(dec)}},
			Passkeys:  []tlog.IncludedRecord{{Record: pk, Proof: prove(pk)}}}
	}
	got, err := tlog.VerifyApprovalBundle(bundle(), keys)
	if err != nil || len(got) != 1 || got[0].Seq != dec.Seq || got[0].Passkey != pk.Seq || got[0].Decider != "usr_alice" {
		t.Fatalf("%+v %v", got, err)
	}
	b := bundle()
	b.Decisions = append(b.Decisions, tlog.IncludedRecord{Record: once, Proof: prove(once)})
	if got, err := tlog.VerifyApprovalBundle(b, keys); err != nil || len(got) != 2 || got[1].Verified.Statement.Aid != apr {
		t.Fatalf("the statement only in the evidence: %+v %v", got, err)
	}
	b = bundle()
	b.Decisions[0] = tlog.IncludedRecord{Record: answer, Proof: prove(answer)}
	if got, err := tlog.VerifyApprovalBundle(b, keys); err != nil || got[0].Decision != "answer" || !slices.Equal(got[0].Verified.Statement.ServiceAnswers(), []string{"choice 2"}) {
		t.Fatalf("an answer to a service's question: %+v %v", got, err)
	}
	cases := map[string]func(b *tlog.ApprovalBundle){
		"an answer recorded as an approval": func(b *tlog.ApprovalBundle) {
			b.Decisions[0] = tlog.IncludedRecord{Record: answerAsApproval, Proof: prove(answerAsApproval)}
		},
		"an approval recorded as an answer": func(b *tlog.ApprovalBundle) {
			b.Decisions[0] = tlog.IncludedRecord{Record: approvalAsAnswer, Proof: prove(approvalAsAnswer)}
		},
		"another statement beside the evidence": func(b *tlog.ApprovalBundle) {
			b.Decisions[0] = tlog.IncludedRecord{Record: twoStatements, Proof: prove(twoStatements)}
		},
		"statement swapped": func(b *tlog.ApprovalBundle) {
			b.Decisions[0].Record.Entry = bytes.Replace(b.Decisions[0].Record.Entry, []byte("approve"), []byte("Approve"), 1)
		},
		"proof of another":   func(b *tlog.ApprovalBundle) { b.Decisions[0].Proof = prove(other) },
		"leaf of another":    func(b *tlog.ApprovalBundle) { b.Decisions[0].Record = other; b.Decisions[0].Proof = prove(other) },
		"no passkey":         func(b *tlog.ApprovalBundle) { b.Passkeys = nil },
		"passkey not proven": func(b *tlog.ApprovalBundle) { b.Passkeys[0].Proof = nil },
		"forged assertion": func(b *tlog.ApprovalBundle) {
			b.Decisions[0] = tlog.IncludedRecord{Record: forged, Proof: prove(forged)}
		},
		"other approval":      func(b *tlog.ApprovalBundle) { b.Approval = "apr_02" },
		"other workspace":     func(b *tlog.ApprovalBundle) { b.Workspace = "wsp_other" },
		"erased":              func(b *tlog.ApprovalBundle) { b.Decisions[0].Record.State = tlog.StateErased },
		"no decisions":        func(b *tlog.ApprovalBundle) { b.Decisions = nil },
		"checkpoint tampered": func(b *tlog.ApprovalBundle) { b.Checkpoint = b.Checkpoint[:len(b.Checkpoint)-3] + "AA\n" },
	}
	for name, mutate := range cases {
		b := bundle()
		mutate(&b)
		if _, err := tlog.VerifyApprovalBundle(b, keys); !errors.Is(err, tlog.ErrApprovalEvidence) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// An unpinned log key: nothing verifies.
	stranger, _ := newKey(t)
	svk, _ := tlog.VerifierKey(origin, stranger)
	skeys, _ := tlog.NewKeyPins(origin, []tlog.KeyPin{{VKey: svk, From: 1}})
	if _, err := tlog.VerifyApprovalBundle(bundle(), skeys); !errors.Is(err, tlog.ErrApprovalEvidence) {
		t.Fatal(err)
	}
	if _, err := tlog.VerifyApprovalBundle(bundle(), nil); err == nil {
		t.Fatal("no keys")
	}
}
