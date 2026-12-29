package releaseverify

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
)

// maxProofHashes bounds an inclusion proof (a tree of 2^64 leaves needs 64).
const maxProofHashes = 64

// verifyTlogEntry checks a Rekor v1 entry: its body records exactly this signature, certificate and content, it is
// included in a checkpoint the log signed, and (when given) the signed entry timestamp. It returns the integrated
// time when the signed entry timestamp proves it, else zero.
func verifyTlogEntry(e *jsonTlogEntry, s signed, certPEM []byte, root *TrustedRoot) (time.Time, error) {
	if e.KindVersion.Kind != s.kind || e.KindVersion.Version != "0.0.1" {
		return time.Time{}, fmt.Errorf("tlog: entry kind %s %s, want %s 0.0.1 (a Rekor v1 entry)", e.KindVersion.Kind,
			e.KindVersion.Version, s.kind)
	}
	id, err := base64.StdEncoding.DecodeString(e.LogID.KeyID)
	if err != nil {
		return time.Time{}, errors.New("tlog: malformed log id")
	}
	log, ok := root.log(id)
	if !ok {
		return time.Time{}, errors.New("tlog: the entry is from a log outside the trusted root")
	}
	body, err := base64.StdEncoding.DecodeString(e.CanonicalizedBody)
	if err != nil || len(body) == 0 {
		return time.Time{}, errors.New("tlog: malformed entry body")
	}
	if err := s.body(body, certPEM); err != nil {
		return time.Time{}, err
	}

	// Inclusion: the leaf is in the tree of a checkpoint the log signed.
	p := e.InclusionProof
	if p == nil {
		return time.Time{}, errors.New("tlog: no inclusion proof")
	}
	if p.LogIndex < 0 || p.TreeSize <= 0 || p.LogIndex >= p.TreeSize || len(p.Hashes) > maxProofHashes {
		return time.Time{}, errors.New("tlog: malformed inclusion proof")
	}
	// Bytes are base64 in a bundle (protobuf JSON), not hex as in Rekor's own API.
	rootHash, err := base64.StdEncoding.DecodeString(p.RootHash)
	if err != nil || len(rootHash) != sha256.Size {
		return time.Time{}, errors.New("tlog: malformed root hash")
	}
	hashes := make([][]byte, len(p.Hashes))
	for i, h := range p.Hashes {
		if hashes[i], err = base64.StdEncoding.DecodeString(h); err != nil || len(hashes[i]) != sha256.Size {
			return time.Time{}, errors.New("tlog: malformed inclusion proof hash")
		}
	}
	leaf := rfc6962.DefaultHasher.HashLeaf(body)
	if err := proof.VerifyInclusion(rfc6962.DefaultHasher, uint64(p.LogIndex), uint64(p.TreeSize), leaf, hashes, rootHash); err != nil {
		return time.Time{}, fmt.Errorf("tlog: the entry is not included in the tree: %w", err)
	}
	size, cpRoot, err := verifyCheckpoint(p.Checkpoint.Envelope, log)
	if err != nil {
		return time.Time{}, err
	}
	if size != uint64(p.TreeSize) || !bytes.Equal(cpRoot, rootHash) {
		return time.Time{}, errors.New("tlog: the checkpoint is not of the tree the inclusion proof is for")
	}

	// The signed entry timestamp proves the integrated time (Rekor v1 only).
	if e.InclusionPromise == nil {
		return time.Time{}, nil
	}
	set, err := base64.StdEncoding.DecodeString(e.InclusionPromise.SignedEntryTimestamp)
	if err != nil {
		return time.Time{}, errors.New("tlog: malformed signed entry timestamp")
	}
	payload := fmt.Appendf(nil, `{"body":%q,"integratedTime":%d,"logID":%q,"logIndex":%d}`,
		e.CanonicalizedBody, int64(e.IntegratedTime), hex.EncodeToString(id), int64(e.LogIndex))
	if !verifyLogSignature(log.Key, payload, set) {
		return time.Time{}, errors.New("tlog: the signed entry timestamp does not verify")
	}
	t := time.Unix(int64(e.IntegratedTime), 0).UTC()
	if !log.ValidFor.Contains(t) {
		return time.Time{}, errors.New("tlog: the log's key was not valid at the integrated time")
	}
	return t, nil
}

// verifyCheckpoint checks a signed note (origin, tree size, base64 root hash, then a signature line per signer)
// signed by the log, and returns the size and root.
func verifyCheckpoint(note string, log *TransparencyLog) (uint64, []byte, error) {
	text, sigs, ok := strings.Cut(note, "\n\n")
	if !ok {
		return 0, nil, errors.New("tlog: malformed checkpoint")
	}
	text += "\n"
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(lines) < 3 || lines[0] == "" {
		return 0, nil, errors.New("tlog: malformed checkpoint")
	}
	size, err := strconv.ParseUint(lines[1], 10, 64)
	if err != nil {
		return 0, nil, errors.New("tlog: malformed checkpoint size")
	}
	root, err := base64.StdEncoding.DecodeString(lines[2])
	if err != nil || len(root) != sha256.Size {
		return 0, nil, errors.New("tlog: malformed checkpoint root")
	}
	for _, line := range strings.Split(strings.TrimSuffix(sigs, "\n"), "\n") {
		// "— <name> <base64(4-byte key hint || signature)>"
		rest, ok := strings.CutPrefix(line, "— ")
		if !ok {
			return 0, nil, errors.New("tlog: malformed checkpoint signature line")
		}
		_, b64, ok := strings.Cut(rest, " ")
		if !ok {
			return 0, nil, errors.New("tlog: malformed checkpoint signature line")
		}
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(raw) < 5 {
			return 0, nil, errors.New("tlog: malformed checkpoint signature")
		}
		if !bytes.Equal(raw[:4], log.ID[:4]) {
			continue // another signer (a witness)
		}
		if verifyLogSignature(log.Key, []byte(text), raw[4:]) {
			return size, root, nil
		}
	}
	return 0, nil, errors.New("tlog: the checkpoint is not signed by the log")
}

func verifyLogSignature(key crypto.PublicKey, msg, sig []byte) bool {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		sum := sha256.Sum256(msg)
		return ecdsa.VerifyASN1(k, sum[:], sig)
	case ed25519.PublicKey:
		return ed25519.Verify(k, msg, sig)
	}
	return false
}

func pemCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// sameCert reports whether a body's base64 PEM names the bundle's certificate.
func sameCert(b64PEM string, certPEM []byte) bool {
	raw, err := base64.StdEncoding.DecodeString(b64PEM)
	if err != nil {
		return false
	}
	got, _ := pem.Decode(raw)
	want, _ := pem.Decode(certPEM)
	return got != nil && want != nil && got.Type == "CERTIFICATE" && bytes.Equal(got.Bytes, want.Bytes)
}

type hashedRekord struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Spec       struct {
		Data struct {
			Hash struct {
				Algorithm string `json:"algorithm"`
				Value     string `json:"value"`
			} `json:"hash"`
		} `json:"data"`
		Signature struct {
			Content   string `json:"content"`
			PublicKey struct {
				Content string `json:"content"`
			} `json:"publicKey"`
		} `json:"signature"`
	} `json:"spec"`
}

func checkHashedRekord(body, digest, sig, certPEM []byte) error {
	var r hashedRekord
	if err := json.Unmarshal(body, &r); err != nil {
		return errors.New("tlog: malformed hashedrekord body")
	}
	gotSig, err := base64.StdEncoding.DecodeString(r.Spec.Signature.Content)
	switch {
	case r.APIVersion != "0.0.1" || r.Kind != "hashedrekord":
		return errors.New("tlog: the body is not a hashedrekord 0.0.1")
	case r.Spec.Data.Hash.Algorithm != "sha256" || r.Spec.Data.Hash.Value != hex.EncodeToString(digest):
		return errors.New("tlog: the entry records another artefact digest")
	case err != nil || !bytes.Equal(gotSig, sig):
		return errors.New("tlog: the entry records another signature")
	case !sameCert(r.Spec.Signature.PublicKey.Content, certPEM):
		return errors.New("tlog: the entry records another certificate")
	}
	return nil
}

type dsseRekord struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Spec       struct {
		PayloadHash struct {
			Algorithm string `json:"algorithm"`
			Value     string `json:"value"`
		} `json:"payloadHash"`
		Signatures []struct {
			Signature string `json:"signature"`
			Verifier  string `json:"verifier"`
		} `json:"signatures"`
	} `json:"spec"`
}

func checkDSSERekord(body, payload, sig, certPEM []byte) error {
	var r dsseRekord
	if err := json.Unmarshal(body, &r); err != nil {
		return errors.New("tlog: malformed dsse body")
	}
	sum := sha256.Sum256(payload)
	if r.APIVersion != "0.0.1" || r.Kind != "dsse" {
		return errors.New("tlog: the body is not a dsse 0.0.1")
	}
	if r.Spec.PayloadHash.Algorithm != "sha256" || r.Spec.PayloadHash.Value != hex.EncodeToString(sum[:]) {
		return errors.New("tlog: the entry records another payload")
	}
	if len(r.Spec.Signatures) != 1 {
		return errors.New("tlog: the entry records another set of signatures")
	}
	gotSig, err := base64.StdEncoding.DecodeString(r.Spec.Signatures[0].Signature)
	if err != nil || !bytes.Equal(gotSig, sig) {
		return errors.New("tlog: the entry records another signature")
	}
	if !sameCert(r.Spec.Signatures[0].Verifier, certPEM) {
		return errors.New("tlog: the entry records another certificate")
	}
	return nil
}
