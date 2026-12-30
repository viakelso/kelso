package main

import (
	"fmt"
	"net/http"

	"viakelso.com/kelso/api/gen/kelso/broker/v1/brokerv1connect"
	"viakelso.com/kelso/api/openapi"
	"viakelso.com/kelso/gateway/internal/downloads"
	"viakelso.com/kelso/gateway/internal/mcpserver"
)

// tunnelDiscovery is the discovery document on the tunnel's own listener.
const tunnelDiscovery = "GET /.well-known/kelso"

// routeClasses is the workspace class of every route mounted outside the OpenAPI document, by its pattern: what
// x-kelso-workspace is for the operations in it.
var routeClasses = map[string]openapi.WorkspaceClass{
	downloads.Prefix:                       openapi.WorkspaceAny,        // public release binaries
	"/" + brokerv1connect.TunnelName + "/": openapi.WorkspaceCredential, // the broker's certificate or join token
	tunnelDiscovery:                        openapi.WorkspaceHome,
	mcpserver.Path:                         openapi.WorkspaceHome,
	// The API, whose operations each have a class of their own, and the web admin's static files.
	"/": openapi.WorkspaceAny,
}

// classedMux mounts only routes that have a workspace class: the first one without fails handler, so the gateway
// doesn't start.
type classedMux struct {
	mux *http.ServeMux
	err error
}

func newClassedMux() *classedMux { return &classedMux{mux: http.NewServeMux()} }

func (m *classedMux) handle(pattern string, h http.Handler) {
	if !routeClasses[pattern].Valid() {
		if m.err == nil {
			m.err = fmt.Errorf("route %q has no workspace class (routeClasses)", pattern)
		}
		return
	}
	m.mux.Handle(pattern, h)
}

func (m *classedMux) handler() (http.Handler, error) {
	if m.err != nil {
		return nil, m.err
	}
	return m.mux, nil
}
