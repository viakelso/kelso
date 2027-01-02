// Command kelso is the kelso CLI (22 The CLI): sign-in by device flow with a DPoP key, op commands generated from
// the catalog, approvals with the passkey step in a browser, policy test and explain, adopting connections, sealing
// credentials to brokers, and `kelso mcp`.
package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"

	"golang.org/x/term"

	"viakelso.com/kelso/cli/internal/app"
	"viakelso.com/kelso/cli/internal/profile"
)

func main() {
	ctx, stop := interruptible()
	code := app.Run(ctx, app.Env{
		Args:       os.Args[1:],
		Stdin:      os.Stdin,
		Stdout:     os.Stdout,
		Stderr:     os.Stderr,
		StdinTTY:   term.IsTerminal(int(os.Stdin.Fd())),
		StdoutTTY:  term.IsTerminal(int(os.Stdout.Fd())),
		Getenv:     os.Getenv,
		Environ:    os.Environ,
		Resolver:   &profile.Resolver{Environ: os.Environ},
		OpenURL:    openURL,
		ReadSecret: readSecret,
	})
	stop()
	os.Exit(code)
}

// interruptible is a context that ends when somebody ends the program. After the first Ctrl-C the default handling comes
// back, so a second one ends the program whatever it does.
func interruptible() (context.Context, context.CancelFunc) {
	// SIGTERM too: MCP clients stop `kelso mcp` with it, and a download in flight must remove its temporary file.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// A terminal that closes sends SIGHUP, often twice, from the shell and from the system: the second must not end the
	// program while it still stops a command and closes its browser. Under nohup the program goes on.
	if hup := make(chan os.Signal, 1); !signal.Ignored(syscall.SIGHUP) {
		signal.Notify(hup, syscall.SIGHUP)
		go func() {
			<-hup
			stop()
		}()
	}
	go func() {
		<-ctx.Done()
		stop()
	}()
	return ctx, stop
}

// readSecret reads a line from the terminal without echo. On Ctrl-C it puts the terminal back as it was and returns.
func readSecret(ctx context.Context, prompt string) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	state, err := term.GetState(fd)
	if err != nil {
		return nil, err
	}
	fmt.Fprint(os.Stderr, prompt)
	defer fmt.Fprintln(os.Stderr)
	type res struct {
		b   []byte
		err error
	}
	ch := make(chan res, 1)
	go func() {
		b, err := term.ReadPassword(fd)
		ch <- res{b, err}
	}()
	select {
	case r := <-ch:
		return r.b, r.err
	case <-ctx.Done():
		_ = term.Restore(fd, state)
		return nil, ctx.Err()
	}
}

// openURL opens an https URL in the default browser. The URL is passed as one argument, never through a shell.
func openURL(u string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.CommandContext(context.Background(), "open", u) //nolint:gosec // G204: fixed program, the URL is one argument
	case "windows":
		cmd = exec.CommandContext(context.Background(), "rundll32", "url.dll,FileProtocolHandler", u) //nolint:gosec // G204: fixed program
	default:
		cmd = exec.CommandContext(context.Background(), "xdg-open", u) //nolint:gosec // G204: fixed program, the URL is one argument
	}
	return cmd.Start()
}
