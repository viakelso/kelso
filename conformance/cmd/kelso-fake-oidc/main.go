// Command kelso-fake-oidc runs the fake OpenID provider of conformance/fakes on its own, for a gateway in a container
// (the compose install test): the provider in a container on the gateway's network, under the name that network
// gives it, so the gateway reaches it with no traffic from a container to the host. The test drives it through the
// control address (fakes.OIDC.ControlHandler), published on the host's loopback only.
//
//	kelso-fake-oidc -name idp -listen :8443 -control :8080
package main

import (
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"viakelso.com/kelso/conformance/fakes"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "kelso-fake-oidc:", err)
		os.Exit(1)
	}
}

func run() error {
	name := flag.String("name", "idp", "the issuer's host name (the certificate names it)")
	listen := flag.String("listen", ":8443", "the issuer's listen address")
	control := flag.String("control", ":8080", "the control address (no authentication: publish it on loopback only)")
	flag.Parse()
	o, err := fakes.NewOIDC(fakes.OIDCOptions{Name: *name, Listen: *listen})
	if err != nil {
		return err
	}
	defer o.Close()
	srv := &http.Server{Addr: *control, Handler: o.ControlHandler(), ReadHeaderTimeout: 5 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	fmt.Println("issuer", o.Issuer)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-sig:
	}
	return srv.Close()
}
