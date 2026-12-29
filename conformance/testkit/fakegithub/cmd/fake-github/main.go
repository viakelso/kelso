// Command fake-github runs fakegithub as a service of its own, for make e2e-install (scripts/e2e-install.sh): a
// container on the test network that the installed release broker reaches as api.github.com.
//
//	fake-github cert DIR                         write DIR/cert.pem (also the CA to trust) and DIR/key.pem
//	fake-github serve CERT KEY LOG [ADDR]        serve HTTPS on ADDR (default :443), logging "METHOD PATH" to LOG
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"viakelso.com/kelso/conformance/testkit/fakegithub"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "fake-github:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	switch {
	case len(args) == 2 && args[0] == "cert":
		cert, caPEM, err := fakegithub.Cert()
		if err != nil {
			return err
		}
		der, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(args[1], "cert.pem"), caPEM, 0o644); err != nil { //nolint:gosec // a public certificate
			return err
		}
		// #nosec G703 -- the test script names the directory
		return os.WriteFile(filepath.Join(args[1], "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
	case (len(args) == 4 || len(args) == 5) && args[0] == "serve":
		cert, err := tls.LoadX509KeyPair(args[1], args[2])
		if err != nil {
			return err
		}
		log, err := os.OpenFile(args[3], os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644) //nolint:gosec // the suite reads it
		if err != nil {
			return err
		}
		addr := ":443"
		if len(args) == 5 {
			addr = args[4]
		}
		srv := &http.Server{Addr: addr, ReadHeaderTimeout: 10 * time.Second, Handler: fakegithub.Handler(log),
			TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}}
		return srv.ListenAndServeTLS("", "")
	default:
		return fmt.Errorf("usage: fake-github cert DIR | fake-github serve CERT KEY LOG [ADDR]")
	}
}
