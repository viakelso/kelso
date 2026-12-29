package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/keys/rewrap"
	"viakelso.com/kelso/pkg/keywrap"
)

// FilePins is the re-wrap job's one data key outside the database (rewrap.Local, ADR-0053): each pin is sealed under
// a data key wrapped by the workspace's data KEK, so the job may retire an older KEK version only once the pin is
// sealed under the active one. Every checkpoint reseals the pin anyway; Reseal does it at once.
var _ rewrap.Local = (*FilePins)(nil)

// Name implements rewrap.Local.
func (f *FilePins) Name() string { return "the audit pin" }

// Purpose implements rewrap.Local.
func (f *FilePins) Purpose() keywrap.Purpose { return keywrap.PurposeData }

// keyRef reads the key reference the pin's data key is wrapped under; "" when there is no pin. It opens nothing.
func (f *FilePins) keyRef(wsp core.WorkspaceID) (string, error) {
	p, err := f.path(wsp)
	if err != nil {
		return "", err
	}
	raw, err := os.ReadFile(p) // #nosec G304 -- the name is a checked workspace id under the configured directory
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("audit: read pin: %w", err)
	}
	var pf pinFile
	if json.Unmarshal(raw, &pf) != nil || pf.V != 1 || pf.Workspace != string(wsp) || pf.KeyRef == "" {
		return "", ErrBadPin
	}
	return pf.KeyRef, nil
}

// Current implements rewrap.Local: whether the pin is sealed under keep, or there is none.
func (f *FilePins) Current(_ context.Context, wsp core.WorkspaceID, keep string) (bool, error) {
	ref, err := f.keyRef(wsp)
	if err != nil {
		return false, err
	}
	return ref == "" || ref == keep, nil
}

// Reseal implements rewrap.Local: under the pin's lock, a pin sealed under an older data KEK version is opened (which
// checks it as Load always does) and saved again under the active one. Only the gateway process that owns the pin
// directory may call it: the lock is the process's own.
func (f *FilePins) Reseal(ctx context.Context, wsp core.WorkspaceID) error {
	defer f.Lock(wsp)()
	ref, err := f.keyRef(wsp)
	if err != nil || ref == "" {
		return err
	}
	k, err := f.km.Current(ctx, ids.WorkspaceID(wsp), keywrap.PurposeData)
	if err != nil {
		return err
	}
	if ref == keys.FormatRef(k.Ref) {
		return nil
	}
	pin, ok, err := f.Load(ctx, wsp)
	if err != nil || !ok {
		return err
	}
	return f.Save(ctx, wsp, pin)
}
