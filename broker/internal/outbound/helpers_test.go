package outbound_test

import (
	"errors"
	"net/http"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/tunnelwire"
)

// callFor builds the Call verify would hand the outbound for r on the default slot.
func callFor(rec brokerlocal.ConnectionRecord, m *state.Manifest, r httpReq) verify.Call {
	h := r.header.Clone()
	if h == nil {
		h = http.Header{}
	}
	return verify.Call{Record: rec, Manifest: m, Slot: brokerlocal.SlotDefault, Method: r.method, URL: r.url,
		Header: h, Body: r.body, Write: r.method != http.MethodGet, MaxResponseBytes: tunnelwire.DefaultMaxResponse}
}

func code(err error) string {
	var oe *verify.OutboundError
	if errors.As(err, &oe) {
		return oe.Code
	}
	if err == nil {
		return ""
	}
	return "?"
}

func sent(err error) bool {
	var oe *verify.OutboundError
	return errors.As(err, &oe) && oe.Sent
}

// typed is a token typed for the servers of rec, not stored yet.
func typed(rec brokerlocal.ConnectionRecord, m *state.Manifest, token []byte) store.Credential {
	return store.Credential{Kind: store.KindToken, Slot: brokerlocal.SlotDefault, Secret: store.NewSecret(token),
		Servers: rec.Servers(brokerlocal.SlotDefault, manifest.InjectHosts(m.Manifest, rec.Config))}
}
