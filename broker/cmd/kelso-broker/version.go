package main

import (
	"fmt"
	"runtime/debug"

	"viakelso.com/kelso/broker/internal/tunnel"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/broker/internal/watch"
)

// commit is the source commit, set at build time (-ldflags "-X main.commit=…"; the release build and make dist set
// it). A plain `go build` in a checkout falls back to the commit Go stamps (vcs.revision); otherwise it is unknown.
var commit = ""

// buildCommit is the commit this binary was built from, "unknown" when nothing recorded it, with " (modified)"
// when Go stamped a tree with uncommitted changes.
func buildCommit() string {
	if commit != "" {
		return commit
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	rev, dirty := "", false
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if rev == "" {
		return "unknown"
	}
	if dirty {
		rev += " (modified)"
	}
	return rev
}

// printVersion is `kelso-broker version`: the release, the source commit and the protocols this broker speaks to a
// gateway (the tunnel's major version, the watch and file protocols it announces in its Hello). It needs no state,
// so an operator can check a binary before it is installed or while the service is stopped (16 Operations, Health).
func printVersion(args []string, e *env) int {
	if len(args) != 0 {
		_, _ = fmt.Fprintln(e.stderr, "usage: kelso-broker version")
		return 2
	}
	_, _ = fmt.Fprintf(e.stdout, "kelso-broker %s\ncommit %s\nprotocol tunnel %d, watch %d, file %d\n",
		version, buildCommit(), tunnel.ProtocolMajor, watch.Protocol, verify.FileProtocol())
	return 0
}
