package approvals

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/keywrap"
)

// sealedInput is what an approval keeps of the held call until it ends: the op input as sent and the descriptor
// the policy decided (its args are input values, so it is sealed too, never stored in the clear).
type sealedInput struct {
	Input      json.RawMessage `json:"input"`
	Descriptor core.Descriptor `json:"descriptor"`
	// File keeps a download's file fields the descriptor's JSON leaves out: the declared type, so the re-decision at
	// claim applies files.types, and the bind, so the execution compares fresh metadata with what the approver saw.
	File *sealedFile `json:"file,omitempty"`
	// Actor keeps the connection's in-process account fields the descriptor's JSON leaves out: the
	// re-decision at claim applies "Send as you" to a call that speaks as a person, so a narrowed setting fails an
	// approval made before it.
	Actor *sealedActor `json:"actor,omitempty"`
	// Slots keeps Descriptor.Slots, which its JSON leaves out.
	Slots []string `json:"slots,omitempty"`
}

// sealedActor is the gateway-only part of core.ConnectionRef.
type sealedActor struct {
	Kind     string `json:"kind,omitempty"`
	AsPerson bool   `json:"as_person,omitempty"`
}

// sealedFile is the gateway-only part of core.FileDescriptor.
type sealedFile struct {
	Type  string             `json:"type,omitempty"`
	Bind  map[string]string  `json:"bind,omitempty"`
	Stage *core.StageFacts   `json:"stage,omitempty"` // an upload's stage facts
	More  []*core.StageFacts `json:"more,omitempty"`  // the further files of an upload of several
}

// newSealedInput is the sealed form of a held call.
func newSealedInput(input json.RawMessage, d core.Descriptor) sealedInput {
	in := sealedInput{Input: input, Descriptor: d, Slots: d.Slots}
	if d.File != nil {
		in.File = &sealedFile{Type: d.File.Type, Bind: d.File.Bind, Stage: d.File.Stage, More: d.File.More}
	}
	if d.Connection.AccountKind != "" || d.Connection.AsPerson {
		in.Actor = &sealedActor{Kind: d.Connection.AccountKind, AsPerson: d.Connection.AsPerson}
	}
	return in
}

// descriptor is the sealed descriptor with what its JSON leaves out restored.
func (in sealedInput) descriptor() core.Descriptor {
	d := in.Descriptor
	d.Slots = in.Slots
	if d.File != nil && in.File != nil {
		f := *d.File
		f.Type, f.Bind, f.Stage, f.More = in.File.Type, in.File.Bind, in.File.Stage, in.File.More
		d.File = &f
	}
	if in.Actor != nil {
		d.Connection.AccountKind, d.Connection.AsPerson = in.Actor.Kind, in.Actor.AsPerson
	}
	return d
}

// sealAAD binds a sealed input to its approval (08 Record): workspace, approval id, connection, op and descriptor
// hash, in the length-framed layout of pkg/aead under the data purpose and the approvals.input_enc field. A
// ciphertext or wrapped DEK copied to another approval, or to an approval of another op, connection or request,
// fails to open.
func sealAAD(wsp core.WorkspaceID, id core.ApprovalID, con core.ConnectionID, op string, dh []byte) []byte {
	return aead.Frame(string(keywrap.PurposeData), string(wsp), "approvals", string(id), "input_enc", "1",
		string(con), op, hex.EncodeToString(dh))
}

// errSealedInput is the internal cause when a sealed input doesn't open; it never says why.
var errSealedInput = errors.New("approvals: sealed input does not open")

// seal encrypts the held call under a fresh DEK wrapped by the workspace's data key.
func (s *Service) seal(ctx context.Context, wsp core.WorkspaceID, aad []byte, in sealedInput) (ct []byte, w keys.Wrapped, err error) {
	pt, err := json.Marshal(in)
	if err != nil {
		return nil, keys.Wrapped{}, err
	}
	defer clear(pt)
	dek, w, err := s.cfg.Keys.NewDEK(ctx, wsp, aad)
	if err != nil {
		return nil, keys.Wrapped{}, err
	}
	defer clear(dek)
	ct, err = aead.SealWithKey(dek, pt, aad)
	if err != nil {
		return nil, keys.Wrapped{}, err
	}
	return ct, w, nil
}

// open reverses seal. Any failure is errSealedInput (wrapping the key error, which names no material).
func (s *Service) open(ctx context.Context, wsp core.WorkspaceID, aad, ct []byte, w keys.Wrapped) (sealedInput, error) {
	var out sealedInput
	if len(ct) == 0 || len(w.DEK) == 0 || w.KeyRef == "" {
		return out, errSealedInput
	}
	dek, err := s.cfg.Keys.OpenDEK(ctx, wsp, w, aad)
	if err != nil {
		return out, errors.Join(errSealedInput, err)
	}
	defer clear(dek)
	pt, err := aead.OpenWithKey(dek, ct, aad)
	if err != nil {
		return out, errSealedInput
	}
	defer clear(pt)
	if err := json.Unmarshal(pt, &out); err != nil {
		return sealedInput{}, errSealedInput
	}
	return out, nil
}
