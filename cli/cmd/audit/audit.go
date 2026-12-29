// Package audit is the verification behind `kelso audit verify` and `kelso audit verify-approval` (12 Verification):
// it checks a workspace's audit log, or one approval's evidence, from the signed checkpoint down, with pkg/tlog and
// pkg/evidence, trusting nothing the gateway serves on its own.
//
// Trust rests on two things the CLI keeps outside the gateway's database:
//
//   - the log keys pinned at login (config.Config.AuditKeys, from discovery's public_keys.audit_log over the
//     identity-verified connection), each with the window of checkpoint sizes it may sign (tlog.KeyPin). Every
//     checkpoint opens with tlog.OpenPinned under them;
//   - the last checkpoint the CLI verified (config.AuditState). Every checkpoint fetched later must extend it: the
//     gateway's consistency proof from the stored size to the new one is checked on every fetch (Advance). A smaller
//     tree is a rollback, another root for the same size or a failing proof a fork.
//
// The gateway's responses are decoded by the SDK with each entry body kept as the exact bytes sent
// (kelso.AuditRecord), so commitments are recomputed over what the gateway committed, not over a re-encoding.
//
// Nothing in this package panics on untrusted input, and its errors never quote entry bodies.
package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"viakelso.com/kelso/pkg/tlog"
	kelso "viakelso.com/kelso/sdk/go"
)

// Source is what the online commands read from the gateway; *kelso.Client implements it.
type Source interface {
	AuditCheckpoint(ctx context.Context) (*kelso.AuditCheckpoint, error)
	AuditConsistencyProof(ctx context.Context, from, to uint64) ([]tlog.Hash, error)
	AuditEntries(ctx context.Context, sinceSeq uint64, limit int) (*kelso.AuditEntryPage, error)
	AuditApprovalEvidence(ctx context.Context, approval string) ([]byte, error)
	AuditInclusionProof(ctx context.Context, seq, size uint64) ([]tlog.Hash, error)
}

var _ Source = (*kelso.Client)(nil)

// Log is one audit log and the keys pinned for it.
type Log struct {
	Origin    string // "<host>/t/<workspace>"
	Workspace string // from the origin; every present entry must name it
	Keys      *tlog.KeyPins
}

// Errors.
var (
	// ErrNoKeys: no log keys are pinned for this gateway.
	ErrNoKeys = errors.New("audit: no audit log keys are pinned")
	// ErrPinsChanged: discovery serves log keys that don't extend the pinned ones (a key removed, a window widened or
	// moved, another origin). The pins are kept.
	ErrPinsChanged = errors.New("audit: the gateway's audit log keys don't extend the pinned ones")
	// ErrCheckpoint: a checkpoint doesn't open under the pinned keys and their windows.
	ErrCheckpoint = errors.New("audit: the checkpoint doesn't verify under the pinned audit log keys")
	// ErrRollback: the gateway's checkpoint is smaller than the last one verified.
	ErrRollback = errors.New("audit: ALARM: the gateway's log is shorter than the checkpoint verified before (rollback)")
	// ErrFork: the gateway's checkpoint doesn't extend the last one verified.
	ErrFork = errors.New("audit: ALARM: the gateway's log doesn't extend the checkpoint verified before (fork)")
	// ErrState: the stored checkpoint no longer opens under the pinned keys. Like ErrFork it is an alarm: the pins
	// MergePins accepts always keep the stored checkpoint valid, so this means config.json or audit.json changed
	// outside the CLI.
	ErrState = errors.New("audit: ALARM: the checkpoint verified before doesn't verify under the pinned audit log keys")
	// ErrOrigin: the log origin isn't "<gateway host>/t/<workspace>" of the signed-in workspace.
	ErrOrigin = errors.New("audit: the audit log origin is not this gateway's log of the signed-in workspace")
)

// WorkspaceOf returns the workspace of a log origin ("<host>/t/<workspace>"), or "" when the origin has no workspace part.
func WorkspaceOf(origin string) string {
	i := strings.LastIndex(origin, "/t/")
	if i < 0 || i+3 == len(origin) || strings.Contains(origin[i+3:], "/") {
		return ""
	}
	return origin[i+3:]
}

// CheckOrigin checks a log origin a gateway announces before it is pinned (12 Structure: "<host>/t/<workspace>"):
// the host must be the gateway's (its URL host, with or without the port) and the workspace the signed-in one.
func CheckOrigin(origin, gatewayURL, workspace string) error {
	u, err := url.Parse(gatewayURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%w: invalid gateway URL", ErrOrigin)
	}
	t := WorkspaceOf(origin)
	if t == "" || workspace == "" || t != workspace {
		return fmt.Errorf("%w: the origin names another workspace than the signed-in one", ErrOrigin)
	}
	host := strings.TrimSuffix(origin, "/t/"+t)
	if !strings.EqualFold(host, u.Host) && !strings.EqualFold(host, u.Hostname()) {
		return fmt.Errorf("%w: the origin names another host than the gateway", ErrOrigin)
	}
	return nil
}

// NewLog returns the log of origin with its pinned keys. It fails with ErrNoKeys when pins is empty and with
// ErrOrigin for an origin without a workspace (every present entry must name the log's workspace).
func NewLog(origin string, pins []tlog.KeyPin) (Log, error) {
	if len(pins) == 0 {
		return Log{}, ErrNoKeys
	}
	workspace := WorkspaceOf(origin)
	if workspace == "" {
		return Log{}, fmt.Errorf("%w: the origin %q has no /t/<workspace>", ErrOrigin, origin)
	}
	ks, err := tlog.NewKeyPins(origin, pins)
	if err != nil {
		return Log{}, fmt.Errorf("audit: pinned keys: %w", err)
	}
	return Log{Origin: origin, Workspace: workspace, Keys: ks}, nil
}

// maxPins bounds the keys discovery may list.
const maxPins = 64

// ServedKey is one audit log key as discovery serves it (OpenAPI AuditLogKey): the pin and, for a key that joined
// by rotation, the dual-signed checkpoint of size From.
type ServedKey struct {
	tlog.KeyPin
	Checkpoint string `json:"checkpoint,omitempty"`
}

// Pins returns the pins of served keys.
func Pins(served []ServedKey) []tlog.KeyPin {
	out := make([]tlog.KeyPin, len(served))
	for i, s := range served {
		out[i] = s.KeyPin
	}
	return out
}

// KeyHash returns the note key hash of a verifier key ("<name>+<hash>+<key>"), for display; "" when malformed. The
// name has no '+', but the standard base64 key often does: split into three parts only.
func KeyHash(vkey string) string {
	parts := strings.SplitN(vkey, "+", 3)
	if len(parts) != 3 {
		return ""
	}
	return parts[1]
}

// ParsePublicKeys reads the audit log keys from discovery's public_keys object: its audit_log member, an array of
// AuditLogKey. A missing public_keys or audit_log is no keys (a gateway before its first checkpoint).
func ParsePublicKeys(raw json.RawMessage) ([]ServedKey, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var pk struct {
		AuditLog []ServedKey `json:"audit_log"`
	}
	if err := json.Unmarshal(raw, &pk); err != nil {
		return nil, errors.New("audit: discovery's public_keys.audit_log is malformed")
	}
	if len(pk.AuditLog) > maxPins {
		return nil, errors.New("audit: discovery lists too many audit log keys")
	}
	for _, k := range pk.AuditLog {
		if len(k.Checkpoint) > tlog.MaxNoteBytes {
			return nil, errors.New("audit: a rotation checkpoint in discovery is too large")
		}
	}
	return pk.AuditLog, nil
}

// PinChange says what MergePins changed.
type PinChange struct {
	First    bool          // nothing was pinned for this origin before
	Added    []tlog.KeyPin // keys pinned now
	Narrowed []tlog.KeyPin // pinned keys whose window got an end (retired or disabled)
}

// Changed reports whether the pins changed.
func (c PinChange) Changed() bool { return c.First || len(c.Added) > 0 || len(c.Narrowed) > 0 }

// MergePins merges the keys discovery serves for origin into the pinned ones (11 Rotation, pkg/tlog pins). The
// first pin for an origin takes the served keys as they are (the caller confirms them with the user). After that,
// served keys may only extend the pins the way the gateway's own pin advances:
//
//   - a new key joins only through its rotation checkpoint: a checkpoint of size From that opens under the pins
//     held before (a pinned key whose window contains From signed it) and that the new key signed too, with From at
//     least the size of the checkpoint verified before (stored, may be ""). A key only discovery vouches for is not
//     pinned;
//   - a pinned key's window may get an end or an earlier one (retired or disabled), but the merged pins must still
//     verify the stored checkpoint: a window cut below a checkpoint the CLI already holds is a rewrite;
//   - a pinned key the gateway no longer lists, a window that moves or reopens, or another origin is refused.
//
// Every refusal is ErrPinsChanged, and the caller keeps the old pins. Served keys must be valid Ed25519 note keys
// named origin.
func MergePins(pinnedOrigin string, pinned []tlog.KeyPin, origin string, served []ServedKey, stored string) ([]tlog.KeyPin, PinChange, error) {
	var ch PinChange
	if _, err := tlog.NewKeyPins(origin, Pins(served)); err != nil {
		return nil, ch, fmt.Errorf("audit: discovery's audit log keys: %w", err)
	}
	if len(pinned) == 0 {
		ch.First = len(served) > 0
		return Pins(served), ch, nil
	}
	if pinnedOrigin != origin {
		return nil, ch, fmt.Errorf("%w: the log origin changed", ErrPinsChanged)
	}
	before, err := tlog.NewKeyPins(origin, pinned)
	if err != nil {
		return nil, ch, fmt.Errorf("%w: the pinned keys are malformed", ErrState)
	}
	storedSize := uint64(0)
	if stored != "" {
		if o, err := tlog.OpenPinned(stored, before); err == nil {
			storedSize = o.Size
		} else {
			stored = "" // already invalid: Advance reports it
		}
	}
	same := func(a, b tlog.KeyPin) bool { return a.VKey == b.VKey && a.From == b.From }
	out := make([]tlog.KeyPin, 0, len(pinned)+len(served))
	for _, p := range pinned {
		i := slices.IndexFunc(served, func(s ServedKey) bool { return same(s.KeyPin, p) })
		if i < 0 {
			return nil, ch, fmt.Errorf("%w: a pinned key or its window start is gone", ErrPinsChanged)
		}
		s := served[i].KeyPin
		switch {
		case s.Until == p.Until:
		case s.Until != 0 && (p.Until == 0 || s.Until < p.Until):
			ch.Narrowed = append(ch.Narrowed, s)
		default:
			return nil, ch, fmt.Errorf("%w: a pinned key's window would grow", ErrPinsChanged)
		}
		out = append(out, s)
	}
	for _, s := range served {
		if slices.ContainsFunc(out, func(p tlog.KeyPin) bool { return same(p, s.KeyPin) }) {
			continue
		}
		if err := rotationCheckpoint(origin, before, s, storedSize); err != nil {
			return nil, ch, err
		}
		out = append(out, s.KeyPin)
		ch.Added = append(ch.Added, s.KeyPin)
	}
	if stored != "" {
		after, err := tlog.NewKeyPins(origin, out)
		if err != nil {
			return nil, ch, fmt.Errorf("%w: %w", ErrPinsChanged, err)
		}
		if _, err := tlog.OpenPinned(stored, after); err != nil {
			return nil, ch, fmt.Errorf("%w: the new windows would no longer cover the checkpoint verified before (size %d)", ErrPinsChanged, storedSize)
		}
	}
	return out, ch, nil
}

// rotationCheckpoint checks the checkpoint that vouches for a key joining the pins.
func rotationCheckpoint(origin string, before *tlog.KeyPins, s ServedKey, storedSize uint64) error {
	if s.Checkpoint == "" {
		return fmt.Errorf("%w: a new key comes without the checkpoint a pinned key co-signed (key %s)", ErrPinsChanged, KeyHash(s.VKey))
	}
	if s.From < storedSize || s.From == 0 {
		return fmt.Errorf("%w: a new key's window starts at %d, before the checkpoint verified before (size %d)", ErrPinsChanged, s.From, storedSize)
	}
	o, err := tlog.OpenPinned(s.Checkpoint, before)
	if err != nil || o.Size != s.From {
		return fmt.Errorf("%w: a new key's rotation checkpoint isn't signed by a pinned key for size %d", ErrPinsChanged, s.From)
	}
	alone, err := tlog.NewKeyPins(origin, []tlog.KeyPin{{VKey: s.VKey, From: s.From, Until: s.From}})
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPinsChanged, err)
	}
	if _, err := tlog.OpenPinned(s.Checkpoint, alone); err != nil {
		return fmt.Errorf("%w: the new key didn't sign its rotation checkpoint", ErrPinsChanged)
	}
	return nil
}
