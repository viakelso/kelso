//go:build kelso_e2e

package main

import (
	"context"
	"encoding/json"
	"errors"
)

// Managed-workspace callbacks arrive with connect sessions. This local test bridge keeps the exchange,
// account probe, provenance and credential commit in the real broker until the public callback replaces it.
func init() {
	handlers["e2e.oauth.complete"] = handler{daemon: true, run: func(ctx context.Context, a *app, raw json.RawMessage) (any, error) {
		var in struct {
			Connection string `json:"connection"`
			State      string `json:"state"`
			Code       string `json:"code"`
			Issuer     string `json:"issuer"`
		}
		if err := decode(raw, &in); err != nil {
			return nil, err
		}
		if !a.oauth.LocalFlow(in.Connection, "", in.State) {
			return nil, errors.New("not a pending local sign-in")
		}
		_, err := a.oauth.Complete(ctx, in.Connection, "", in.State, in.Code, in.Issuer)
		return struct{}{}, err
	}}
}
