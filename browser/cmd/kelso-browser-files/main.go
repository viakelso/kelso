// Command kelso-browser-files serves the transfer folder of one browser container (38 Files), next to the browser and as
// its user: it can do nothing that code in the browser couldn't. kelso-browserd reaches it over a socket, like the other
// ports in the container.
package main

import (
	"fmt"
	"net/http"
	"os"
	"time"

	"viakelso.com/kelso/browser/internal/transfer"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "kelso-browser-files:", err)
		os.Exit(1)
	}
}

func run() error {
	root, err := os.OpenRoot(transfer.Dir)
	if err != nil {
		return err
	}
	s := http.Server{Addr: transfer.Address, Handler: transfer.Handler(root), ReadHeaderTimeout: 10 * time.Second}
	return s.ListenAndServe()
}
