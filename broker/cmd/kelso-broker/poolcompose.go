package main

import (
	"io"
	"regexp"
	"strings"
)

// With Docker Compose kelso-broker is only in the pool's container. Its host has the script kelso-pool and the file pool.yaml in the
// install folder (docs/setup/product.md, Put a broker pool beside the gateway), and pool.yaml sets KELSO_COMPOSE. There the pool's
// messages name what runs in that folder. They are written for kelso-broker on the host, and changed on their way out.

// composeFile is docker compose with the pool's files, in the install folder.
const composeFile = "docker compose -f compose.yaml -f pool.yaml "

var (
	poolCommandRE = regexp.MustCompile(`\bkelso-broker pool( (?:setup|status|repin|managing-app|ordinary|host-list|sign-in-servers|oauth-app|limits|store)\b|[,.)]|$)`)
	// Messages also leave the program's name out. Then only the whole command tells it from a sentence about a pool.
	poolShortRE = regexp.MustCompile(`(^|[ (])pool ((?:managing-app|ordinary) (?:allow|refuse)|(?:host-list|sign-in-servers) (?:show|apply)|` +
		`oauth-app (?:set|allow|refuse|forget-previous|remove|list)|limits (?:show|set)|store (?:accept|adopt|reset|remove-credential)|repin)\b`)
)

// readsJSONRE matches a command in the pool's container that reads JSON from standard input. Docker gives it a terminal unless -T is
// there, and then refuses a pipe. With -T the JSON can still be typed.
var readsJSONRE = regexp.MustCompile(`exec pool( /usr/local/bin/kelso --state-dir \S+ (?:ceiling apply --connection ID|settings apply))([,.]|\s*$|\n)`)

// fitCompose is a message with the commands for Docker Compose. dir is the pool's folder in its container.
func fitCompose(text, dir string) string {
	text = strings.NewReplacer(
		"kelso-broker [--state-dir DIR] pool", "./kelso-pool",
		"kelso-broker pool run)", composeFile+"up -d pool)",
		"kelso-broker pool run.", composeFile+"up -d pool.",
		"kelso-broker --state-dir <pool folder>/", composeFile+"exec pool /usr/local/bin/kelso --state-dir "+dir+"/",
		"\nkelso-gateway admin ", "\n./kelso-gateway admin ",
		"(kelso-gateway admin ", "(./kelso-gateway admin ",
		"(see pool status)", "(see ./kelso-pool status)",
	).Replace(text)
	text = readsJSONRE.ReplaceAllString(text, "exec -T pool$1$2")
	text = poolCommandRE.ReplaceAllString(text, "./kelso-pool$1")
	return poolShortRE.ReplaceAllString(text, "$1./kelso-pool $2")
}

// fitted passes messages on through fitCompose. Each one is written in one piece.
type fitted struct {
	w   io.Writer
	dir string
}

func (f fitted) Write(b []byte) (int, error) {
	if _, err := io.WriteString(f.w, fitCompose(string(b), f.dir)); err != nil {
		return 0, err
	}
	return len(b), nil
}

// fitMessages has the pool's messages and log fit Docker Compose. What other commands print on standard output isn't touched: it may be
// data to keep, such as receipts.
func (e *env) fitMessages(dir string, command string) {
	e.stderr = fitted{e.stderr, dir}
	e.logTo = e.stderr
	if command == "pool" {
		e.stdout = fitted{e.stdout, dir}
	}
}
