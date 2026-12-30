module viakelso.com/kelso/browser

go 1.27.0

toolchain go1.27.5

require (
	github.com/coder/websocket v1.8.15
	golang.org/x/sys v0.50.0
	viakelso.com/kelso/pkg v0.0.0
)

replace viakelso.com/kelso/pkg => ../pkg
