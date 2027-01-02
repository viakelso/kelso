package evidence

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"viakelso.com/kelso/pkg/grant/dcbor"
)

// MaxBatchItems bounds the statements in one batch.
const MaxBatchItems = 100

// MaxStatementBytes bounds an encoded statement or batch.
const MaxStatementBytes = 256 << 10

var effects = []string{"outward", "money", "destructive", "security", "irreversible", "cost"}

// ErrInvalidStatement is returned for a statement or batch that doesn't match api/cddl/approval.cddl.
var ErrInvalidStatement = errors.New("evidence: invalid approval statement")

func invalidf(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalidStatement}, a...)...)
}

// Validate checks s against api/cddl/approval.cddl and the lifetime limit.
func (s Statement) Validate() error {
	switch {
	case s.V != Version:
		return invalidf("unsupported version")
	case s.Wsp == "" || s.Aid == "" || s.Brk == "" || s.Con == "" || s.Op == "" || s.Root == "":
		return invalidf("missing identifier")
	case len(s.Nonce) != 16:
		return invalidf("nonce must be 16 bytes")
	case s.Exp < s.Iat || s.Exp-s.Iat > MaxLifetimeSeconds:
		return invalidf("bad lifetime")
	case len(s.Ch) != 32 || len(s.DH) != 32 || (s.RH != nil && len(s.RH) != 32):
		return invalidf("bad hash size")
	case s.N == 0:
		return invalidf("n must be at least 1")
	case s.Dec != DecisionApprove && s.Dec != DecisionAnswer:
		return invalidf("dec must be approve or answer")
	case s.BH != nil && len(s.BH) == 0:
		return invalidf("bh must not be empty when present")
	}
	for i, e := range s.Eff {
		if !slices.Contains(effects, e) || slices.Contains(s.Eff[:i], e) {
			return invalidf("bad or repeated effect")
		}
	}
	for _, h := range s.BH {
		if len(h) != 32 {
			return invalidf("bad bh hash size")
		}
	}
	return nil
}

// Encode returns the deterministic CBOR statement bytes (st) after validating s.
func (s Statement) Encode() ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return dcbor.Marshal(s)
}

// Challenge returns the WebAuthn challenge for s: SHA-256("kelso-approval-v2" || st).
func (s Statement) Challenge() ([]byte, error) {
	st, err := s.Encode()
	if err != nil {
		return nil, err
	}
	return Challenge(st), nil
}

// Validate checks a batch: version, 1 to MaxBatchItems valid items.
func (b Batch) Validate() error {
	if b.V != Version || len(b.Items) == 0 || len(b.Items) > MaxBatchItems {
		return invalidf("bad batch")
	}
	for _, s := range b.Items {
		if err := s.Validate(); err != nil {
			return err
		}
		if s.Dec != DecisionApprove {
			return invalidf("a service's question is answered on its own")
		}
	}
	return nil
}

// ServiceAnswers returns what an answer's statement says was chosen, in the questions' order; nil for an approval.
func (s Statement) ServiceAnswers() []string {
	if s.Dec != DecisionAnswer {
		return nil
	}
	var out []string
	for n := 1; ; n++ {
		a, ok := s.Bind[AnswerBind+strconv.Itoa(n)]
		if !ok {
			return out
		}
		out = append(out, a)
	}
}

// Encode returns the deterministic CBOR batch bytes (st) after validating b.
func (b Batch) Encode() ([]byte, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	return dcbor.Marshal(b)
}

// Challenge returns the WebAuthn challenge for b.
func (b Batch) Challenge() ([]byte, error) {
	st, err := b.Encode()
	if err != nil {
		return nil, err
	}
	return Challenge(st), nil
}

// Challenge returns SHA-256(ChallengeTag || st) for encoded statement or batch bytes st.
func Challenge(st []byte) []byte {
	h := sha256.New()
	h.Write([]byte(ChallengeTag))
	h.Write(st)
	return h.Sum(nil)
}

// DecodeStatement strictly decodes and validates encoded statement bytes.
func DecodeStatement(st []byte) (Statement, error) {
	var s Statement
	if len(st) > MaxStatementBytes {
		return Statement{}, invalidf("too large")
	}
	if err := dcbor.Unmarshal(st, &s); err != nil {
		return Statement{}, fmt.Errorf("%w: %w", ErrInvalidStatement, err)
	}
	if err := s.Validate(); err != nil {
		return Statement{}, err
	}
	return s, nil
}

// DecodeBatch strictly decodes and validates encoded batch bytes.
func DecodeBatch(st []byte) (Batch, error) {
	var b Batch
	if len(st) > MaxStatementBytes {
		return Batch{}, invalidf("too large")
	}
	if err := dcbor.Unmarshal(st, &b); err != nil {
		return Batch{}, fmt.Errorf("%w: %w", ErrInvalidStatement, err)
	}
	if err := b.Validate(); err != nil {
		return Batch{}, err
	}
	return b, nil
}

// Encode returns the deterministic CBOR of the evidence (an item of a grant's appr, and the audit record).
func (e Evidence) Encode() ([]byte, error) {
	if len(e.ST) == 0 || e.Who == "" || len(e.Cred) == 0 || len(e.WA.AD) == 0 || len(e.WA.CDJ) == 0 || len(e.WA.Sig) == 0 {
		return nil, errors.New("evidence: incomplete evidence")
	}
	return dcbor.Marshal(e)
}

// DecodeEvidence strictly decodes encoded evidence. It doesn't verify it; see VerifyAssertion.
func DecodeEvidence(b []byte) (Evidence, error) {
	var e Evidence
	if len(b) > MaxStatementBytes+MaxClientDataBytes+MaxAuthDataBytes+1024 {
		return Evidence{}, errors.New("evidence: too large")
	}
	if err := dcbor.Unmarshal(b, &e); err != nil {
		return Evidence{}, fmt.Errorf("evidence: %w", err)
	}
	if _, err := e.Encode(); err != nil {
		return Evidence{}, err
	}
	return e, nil
}
