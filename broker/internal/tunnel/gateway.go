package tunnel

import "viakelso.com/kelso/pkg/gatewaydial"

// Gateway dials the pinned gateway, and Conn is one verified connection to it (pkg/gatewaydial).
type (
	Gateway = gatewaydial.Gateway
	Conn    = gatewaydial.Conn
)

// Errors of the gateway connection (pkg/gatewaydial).
var (
	ErrBindingMissing  = gatewaydial.ErrBindingMissing
	ErrIdentityChanged = gatewaydial.ErrIdentityChanged
	ErrNotHTTP2        = gatewaydial.ErrNotHTTP2
)
