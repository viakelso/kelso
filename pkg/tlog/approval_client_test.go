package tlog_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/tlog"
)

// clientKey is a test app key (Ed25519) and its public JWK.
type clientKey struct {
	priv ed25519.PrivateKey
	jwk  map[string]string
	jkt  string
}

func newClientKey(t *testing.T) clientKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x := base64.RawURLEncoding.EncodeToString(pub)
	tp := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`))
	return clientKey{priv: priv, jwk: map[string]string{"kty": "OKP", "crv": "Ed25519", "x": x},
		jkt: base64.RawURLEncoding.EncodeToString(tp[:])}
}

// sign is the app's decision JWS; mod changes the claims.
func (k clientKey) sign(t *testing.T, claims map[string]any, mod func(map[string]any)) string {
	t.Helper()
	if mod != nil {
		mod(claims)
	}
	h, _ := json.Marshal(map[string]string{"alg": "EdDSA", "typ": evidence.ClientDecisionType, "kid": "k1"})
	c, _ := json.Marshal(claims)
	in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	return in + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(k.priv, []byte(in)))
}

// keysSeen is an app.keys_seen entry: the app's key set as the gateway logged it.
func keysSeen(app string, keys ...clientKey) map[string]any {
	set := make([]map[string]any, len(keys))
	for i, k := range keys {
		set[i] = map[string]any{"kid": "k" + string(rune('1'+i)), "jkt": k.jkt, "jwk": k.jwk}
	}
	return map[string]any{"kind": tlog.KindAdmin, "event": tlog.EventAppKeysSeen, "app": app, "source": "jwks", "keys": set}
}

// A decision a client app made (docs/design/35-client-approvals.md) verifies offline with the JWK its entry
// records: signature, issuer, subject, approval, verdict, statement hash, key thumbprint and the entry's time; and
// that key is one an app.keys_seen entry of the app logged before the decision.
func TestVerifyApprovalBundleClientDecision(t *testing.T) {
	const apr, app = "apr_01", "app_board"
	key, other := newClientKey(t), newClientKey(t)
	at := time.Date(2026, 12, 5, 10, 41, 7, 0, time.UTC) // the memLog's entry time
	st := statement(t, apr)
	sum := sha256.Sum256(st)
	claims := func() map[string]any {
		return map[string]any{"iss": app, "aud": "https://kelso.test", "sub": "usr_alice", "aid": apr,
			"st_hash": base64.RawURLEncoding.EncodeToString(sum[:]), "decision": "approve", "amr": []string{"passkey"},
			"auth_time": at.Add(-20 * time.Second).Unix(), "iat": at.Add(-5 * time.Second).Unix(),
			"exp": at.Add(time.Minute).Unix(), "jti": "j1"}
	}
	entry := func(jws string, k clientKey, mod func(map[string]any)) map[string]any {
		e := map[string]any{"kind": tlog.KindApproval, "event": tlog.EventApprovalDecided, "approval": apr,
			"decider": "usr_alice", "decision": "approve", "statement": st, "evidence": []byte{}, "credential_id": "",
			"via": "client", "app": app, "client_decision": jws, "amr": []string{"passkey"},
			"client_key": map[string]any{"kid": "k1", "jkt": k.jkt, "jwk": k.jwk}}
		if mod != nil {
			mod(e)
		}
		return e
	}
	l := newMemLog(t)
	unlogged := newClientKey(t)
	logged := l.append(keysSeen(app, other, key))
	foreign := l.append(keysSeen("app_other", unlogged))
	good := l.append(entry(key.sign(t, claims(), nil), key, nil))
	notLogged := l.append(entry(unlogged.sign(t, claims(), nil), unlogged, nil))
	late := newClientKey(t)
	loggedLate := l.append(entry(late.sign(t, claims(), nil), late, nil))
	lateKeys := l.append(keysSeen(app, late))
	// key, after the app's latest set (late) replaced the one that held it: still a logged key, flagged.
	afterRotation := l.append(entry(key.sign(t, claims(), nil), key, nil))
	// An app.keys_seen entry whose jkt isn't its JWK's thumbprint.
	badThumb := keysSeen(app, key)
	badThumb["keys"].([]map[string]any)[0]["jkt"] = other.jkt
	misprinted := l.append(badThumb)
	rejectNone := func(c map[string]any) { c["decision"] = "reject"; delete(c, "st_hash") }
	denied := func(e map[string]any) { e["decision"], e["statement"] = "deny", nil }
	noStatement := l.append(entry(key.sign(t, claims(), rejectNone), key, denied))
	bad := map[string]tlog.Record{
		"an approve that signs no statement": l.append(entry(key.sign(t, claims(), func(c map[string]any) { delete(c, "st_hash") }), key,
			func(e map[string]any) { e["statement"] = nil })),
		"a reject that signs no statement, with one logged": l.append(entry(key.sign(t, claims(), rejectNone), key,
			func(e map[string]any) { e["decision"] = "deny" })),
		"a reject whose statement isn't logged": l.append(entry(key.sign(t, claims(), func(c map[string]any) { c["decision"] = "reject" }), key, denied)),
		"another key":                           l.append(entry(other.sign(t, claims(), nil), key, nil)),
		"key swapped":                           l.append(entry(key.sign(t, claims(), nil), other, nil)),
		"thumbprint of other":                   l.append(entry(key.sign(t, claims(), nil), key, func(e map[string]any) { e["client_key"].(map[string]any)["jkt"] = other.jkt })),
		"another statement": l.append(entry(key.sign(t, claims(), func(c map[string]any) {
			h := sha256.Sum256([]byte("x"))
			c["st_hash"] = base64.RawURLEncoding.EncodeToString(h[:])
		}), key, nil)),
		"another person":   l.append(entry(key.sign(t, claims(), func(c map[string]any) { c["sub"] = "usr_bob" }), key, nil)),
		"another app":      l.append(entry(key.sign(t, claims(), func(c map[string]any) { c["iss"] = "app_other" }), key, nil)),
		"another approval": l.append(entry(key.sign(t, claims(), func(c map[string]any) { c["aid"] = "apr_02" }), key, nil)),
		"a reject":         l.append(entry(key.sign(t, claims(), func(c map[string]any) { c["decision"] = "reject" }), key, nil)),
		"expired when logged": l.append(entry(key.sign(t, claims(), func(c map[string]any) {
			c["exp"] = at.Add(-time.Second).Unix()
		}), key, nil)),
		"no jwk": l.append(entry(key.sign(t, claims(), nil), key, func(e map[string]any) { delete(e["client_key"].(map[string]any), "jwk") })),
	}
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
	appKeys := []tlog.IncludedRecord{{Record: logged, Proof: prove(logged)}, {Record: foreign, Proof: prove(foreign)},
		{Record: lateKeys, Proof: prove(lateKeys)}}
	bundle := func(r tlog.Record) tlog.ApprovalBundle {
		return tlog.ApprovalBundle{Approval: apr, Workspace: workspace, Checkpoint: cp,
			Decisions: []tlog.IncludedRecord{{Record: r, Proof: prove(r)}}, AppKeys: appKeys}
	}
	if got, err := tlog.VerifyApprovalBundle(bundle(noStatement), keys); err != nil || got[0].Decision != "deny" || got[0].Client == nil {
		t.Fatalf("a reject without a statement: %+v %v", got, err)
	}
	got, err := tlog.VerifyApprovalBundle(bundle(good), keys)
	if err != nil || len(got) != 1 || got[0].Client == nil || got[0].App != app || got[0].Client.Thumbprint != key.jkt ||
		got[0].Passkey != 0 || got[0].Verified.Statement.Aid != apr || got[0].Client.AMR[0] != "passkey" {
		t.Fatalf("%+v %v", got, err)
	}
	for name, r := range bad {
		if _, err := tlog.VerifyApprovalBundle(bundle(r), keys); !errors.Is(err, tlog.ErrApprovalEvidence) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The JWS and the entry agree, but nothing ties the key to the app: a key no app.keys_seen entry logged, one
	// logged for another app only, or one logged after the decision.
	for name, r := range map[string]tlog.Record{"key never logged for the app": notLogged, "key logged after": loggedLate} {
		if _, err := tlog.VerifyApprovalBundle(bundle(r), keys); !errors.Is(err, tlog.ErrApprovalEvidence) {
			t.Errorf("%s: %v", name, err)
		}
	}
	noKeys := bundle(good)
	noKeys.AppKeys = nil
	if _, err := tlog.VerifyApprovalBundle(noKeys, keys); !errors.Is(err, tlog.ErrApprovalEvidence) {
		t.Errorf("no app.keys_seen entry: %v", err)
	}
	// An app.keys_seen entry that isn't one, or isn't in the checkpoint's tree, fails the bundle.
	forged := bundle(good)
	forged.AppKeys = []tlog.IncludedRecord{{Record: good, Proof: prove(good)}}
	if _, err := tlog.VerifyApprovalBundle(forged, keys); !errors.Is(err, tlog.ErrApprovalEvidence) {
		t.Errorf("a decision entry as app.keys_seen: %v", err)
	}
	unproved := bundle(good)
	unproved.AppKeys = []tlog.IncludedRecord{{Record: logged, Proof: prove(foreign)}}
	if _, err := tlog.VerifyApprovalBundle(unproved, keys); !errors.Is(err, tlog.ErrApprovalEvidence) {
		t.Errorf("app.keys_seen without a valid proof: %v", err)
	}
	if got, _ := tlog.VerifyApprovalBundle(bundle(good), keys); got[0].AppKeys != logged.Seq || got[0].KeyReplacedBy != 0 {
		t.Errorf("anchoring entry %d (replaced by %d), want %d", got[0].AppKeys, got[0].KeyReplacedBy, logged.Seq)
	}
	// A decision whose key the app's latest set no longer held verifies, and says which set replaced it.
	if got, err := tlog.VerifyApprovalBundle(bundle(afterRotation), keys); err != nil || got[0].AppKeys != logged.Seq ||
		got[0].KeyReplacedBy != lateKeys.Seq {
		t.Errorf("after rotation: %+v %v", got, err)
	}
	// A thumbprint that isn't its key's fails the bundle, whichever decision it carries.
	mis := bundle(good)
	mis.AppKeys = append(mis.AppKeys, tlog.IncludedRecord{Record: misprinted, Proof: prove(misprinted)})
	if _, err := tlog.VerifyApprovalBundle(mis, keys); !errors.Is(err, tlog.ErrApprovalEvidence) ||
		!strings.Contains(err.Error(), "thumbprint") {
		t.Errorf("misprinted app.keys_seen: %v", err)
	}
}
