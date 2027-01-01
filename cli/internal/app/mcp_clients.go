package app

import (
	"context"
	"io"
	"os/exec"
	"time"
)

type mcpClientCommands interface {
	LookPath(string) (string, error)
	Run(context.Context, []string) error
}

type localMCPClients struct{}

func (localMCPClients) LookPath(name string) (string, error) { return exec.LookPath(name) }
func (localMCPClients) Run(ctx context.Context, args []string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...) //nolint:gosec // G204: installed MCP client, fixed subcommand and explicit local consent
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	return cmd.Run()
}
