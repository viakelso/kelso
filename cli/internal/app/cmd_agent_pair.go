package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/output"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/api"
	"viakelso.com/kelso/sdk/go/dpop"
)

func init() {
	register(&command{name: "agent pair", summary: "Give this machine's agent its own login, with one browser confirmation and no personal CLI login. It is that person's agent and ends when they leave; `kelso team agent add` makes one of the workspace, which outlasts a person", examples: []string{"kelso agent pair triage --out ~/.config/kelso-agent --gateway https://… --gateway-identity kelso-gw:…", "kelso agent pair triage --out ~/.config/kelso-agent --gateway https://… --gateway-identity kelso-gw:… --connection con_… --no-browser"}, spec: argv.Spec{Args: []argv.Arg{{Name: "name", Required: true}}, Flags: []argv.Flag{
		{Name: "out", Kind: argv.String, Required: true, Help: "the agent's separate config directory; an interrupted pairing resumes here"},
		{Name: "gateway", Kind: argv.String, Help: "gateway address from Connect"},
		{Name: "gateway-identity", Kind: argv.String, Help: "gateway identity from Connect"},
		{Name: "tls-binding-only", Kind: argv.Bool, Help: "trust a private-CA gateway through its pinned identity"},
		{Name: "connection", Kind: argv.String, Help: "an account id to offer beside all of your own accounts, including later ones"},
		{Name: "no-prompts", Kind: argv.Bool, Help: "print client setup commands without offering to run them"},
		noBrowser,
	}}, run: runAgentPair})
}

func runAgentPair(ctx context.Context, inv *invocation) error {
	dir, err := filepath.Abs(inv.str("out"))
	if err != nil {
		return clierr.Usage("--out: " + err.Error())
	}
	own, ownDir, err := inv.ownConfig(ctx)
	if err != nil {
		return err
	}
	if abs, _ := filepath.Abs(ownDir); ownDir != "" && abs == dir {
		return clierr.Usage("--out is this CLI's own config directory; give the agent a directory of its own")
	}
	if err := inv.outsideUserConfig(dir); err != nil {
		return err
	}
	out := config.Store{Dir: dir}
	unlock, err := lockLogin(ctx, out)
	if err != nil {
		return err
	}
	defer unlock()
	pending, err := out.LoadPairing()
	if err != nil {
		return configError(err)
	}
	_, tokenErr := out.Tokens().Load(ctx)
	if tokenErr != nil && !errors.Is(tokenErr, kelso.ErrSignedOut) {
		return configError(tokenErr)
	}
	collected := tokenErr == nil
	if collected && pending == nil {
		return clierr.New("conflict", clierr.ExitOther, "the output directory already holds a login", "choose another --out; no key or login was replaced")
	}
	cfg, err := inv.agentGateway(own, out)
	if err != nil {
		return err
	}
	cfg.TLSBindingOnly = cfg.TLSBindingOnly || inv.flag("tls_binding_only")
	hc, identity, disc, err := inv.loginTrust(ctx, cfg, cfg.Gateway)
	if err != nil {
		return err
	}
	cfg.GatewayIdentity = identity
	ks := config.ChooseKeystore(out, inv.env.Getenv)
	var key *dpop.Key
	if collected {
		key, err = ks.Load()
	} else {
		key, _, err = config.LoadOrCreateKey(ks)
	}
	if err != nil {
		return configError(err)
	}
	client, err := kelso.New(kelso.Config{BaseURL: cfg.Gateway, HTTPClient: hc, Key: key, Tokens: out.Tokens(), ClientID: cfg.ClientID, Now: inv.env.Now, UserAgent: "kelso-cli/" + Version, ClientName: "cli"})
	if err != nil {
		return err
	}
	if pending != nil && !collected && !inv.env.Now().Before(pending.ExpiresAt) {
		if err := out.RemovePairing(); err != nil {
			return configError(err)
		}
		pending = nil
	}
	if pending != nil && (pending.Gateway != cfg.Gateway || pending.Name != inv.str("name") || pending.Connection != inv.str("connection") || pending.JKT != key.Thumbprint()) {
		return clierr.New("conflict", clierr.ExitDenied, "the directory has another pending pairing", "rerun its original command, or choose another --out")
	}
	if err := out.Save(cfg); err != nil {
		return configError(err)
	}
	if !collected {
		if pending == nil || !inv.env.Now().Before(pending.ExpiresAt) {
			machine, err := os.Hostname()
			if err != nil {
				return err
			}
			da, err := client.StartAgentPairing(ctx, inv.str("name"), machine, inv.str("connection"))
			if err != nil {
				return err
			}
			pending = &config.PendingPairing{Gateway: cfg.Gateway, Name: inv.str("name"), Connection: inv.str("connection"), Machine: machine, JKT: key.Thumbprint(), Authorization: *da, ExpiresAt: inv.env.Now().Add(time.Duration(da.ExpiresIn) * time.Second)}
			if err := out.SavePairing(pending); err != nil {
				return configError(err)
			}
		}
		target := pending.Authorization.VerificationURI
		if !sameOrigin(target, cfg.Gateway) {
			return clierr.New("gateway_mismatch", clierr.ExitDenied, "the gateway sent a pairing page on another origin", "do not pair")
		}
		inv.note("Pair agent %s on machine %s.", strconv.Quote(output.Clean(pending.Name)), strconv.Quote(output.Clean(pending.Machine)))
		inv.note("Compare this key fingerprint in the browser: %s", pending.JKT)
		inv.note("Confirm code %s at the address below. If you did not run this command, choose This wasn't me.", output.Clean(pending.Authorization.UserCode))
		inv.note("    %s", output.Clean(target))
		if !inv.flag("no_browser") && inv.env.OpenURL != nil && inv.env.StdoutTTY {
			_ = inv.env.OpenURL(target)
		}
		remaining := pending.Authorization
		remaining.ExpiresIn = int(pending.ExpiresAt.Sub(inv.env.Now()) / time.Second)
		if err := client.PollDeviceToken(ctx, &remaining, inv.env.Sleep); err != nil {
			var refused *kelso.OAuthError
			if errors.Is(err, kelso.ErrDeviceDenied) || errors.Is(err, kelso.ErrDeviceExpired) || (errors.As(err, &refused) && refused.Code == "invalid_grant") {
				if err := out.RemovePairing(); err != nil {
					return configError(err)
				}
				inv.note("This pairing ended. Rerun the command to start another request with the same local key.")
			} else {
				inv.note("Rerun the same command to resume. If collection finished but saving failed, inspect Devices in kelso and end the agent there before pairing again.")
			}
			return err
		}
	}
	me, err := client.API().GetMeWithResponse(ctx)
	if err := check(me, err, http.StatusOK); err != nil {
		return err
	}
	if me.JSON200.Kind != api.MeKindAgent {
		_ = client.Revoke(ctx)
		_ = out.Tokens().Update(ctx, func(*kelso.Tokens) (*kelso.Tokens, error) { return nil, nil })
		return clierr.New("gateway_mismatch", clierr.ExitDenied, "the gateway did not issue an agent login", "no personal login is kept in the agent's directory")
	}
	if err := inv.pinAfterLogin(ctx, out, cfg, disc, me.JSON200.Workspace); err != nil {
		return err
	}
	if err := out.RemovePairing(); err != nil {
		return configError(err)
	}
	inv.note("Agent %s has its own key and login in %s. End it on Devices in kelso, or with kelso agent remove from your personal CLI.", output.Clean(me.JSON200.Principal), output.Clean(dir))
	inv.offerAgentMCPClients(ctx, dir)
	return inv.print(map[string]any{"agent": me.JSON200.Principal, "config_dir": dir, "gateway": cfg.Gateway}, nil)
}

// A client entry contains only this agent's directory, never the person's login. Print both commands even without a terminal.
func (inv *invocation) offerAgentMCPClients(ctx context.Context, dir string) {
	machine := inv.env.mcpClients
	if machine == nil {
		machine = localMCPClients{}
	}
	executable, err := os.Executable()
	if err != nil {
		executable = "kelso"
	}
	commands := [][]string{{"claude", "mcp", "add", "--scope", "user", "kelso", "--env", "KELSO_CONFIG_DIR=" + dir, "--transport", "stdio", "--", executable, "mcp"}, {"codex", "mcp", "add", "kelso", "--env", "KELSO_CONFIG_DIR=" + dir, "--", executable, "mcp"}}
	installed := [][]string{}
	for _, command := range commands {
		inv.note("%s", shellJoin(command))
		if path, err := machine.LookPath(command[0]); err == nil {
			installed = append(installed, append([]string{path}, command[1:]...))
		}
	}
	inv.note("They give you kelso in every folder. For one project only, run the Claude Code command in its folder with --scope local instead; for codex, put the entry into that project's .codex/config.toml.")
	if !inv.interactive() || inv.flag("no_prompts") || len(installed) == 0 {
		return
	}
	names := []string{}
	for _, command := range installed {
		names = append(names, filepath.Base(command[0]))
	}
	inv.note("Run the shown commands for %s? This may replace an existing entry named kelso in these clients, in Claude Code also the one for this folder alone. (yes or no) [no]", strings.Join(names, ", "))
	answer, err := readLineContext(ctx, inv.env.Stdin)
	if err != nil || !strings.EqualFold(strings.TrimSpace(answer), "yes") {
		return
	}
	for _, command := range installed {
		client := filepath.Base(command[0])
		if err := registerMCPClient(ctx, machine, command); err != nil {
			if errors.Is(err, errMCPEntryGone) {
				inv.note("%s had an entry named kelso. It was removed to make room, and then the new one couldn't be added, so kelso is not in %s now. Run its printed command yourself. If the earlier entry came from kelso agent pair, you can get it back instead: run that command with the directory of the earlier agent (its --out) after KELSO_CONFIG_DIR=; that agent is still paired.", client, client)
				continue
			}
			inv.note("Client setup did not finish for %s; use its printed command, with another entry name if needed.", client)
			continue
		}
		inv.note("Added kelso to %s.", client)
		if strings.HasPrefix(client, "claude") {
			inv.note("If you once added kelso in another folder, Claude Code still uses that entry there. To remove it, run in that folder: claude mcp remove --scope local kelso")
			if projectHasMCPEntry() {
				inv.note("The .mcp.json in this folder has an entry named kelso too, which Claude Code uses here instead. It was left as it is.")
			}
		}
	}
}

// projectHasMCPEntry says whether the folder shares an entry named kelso with everybody who works in it.
func projectHasMCPEntry() bool {
	b, err := os.ReadFile(".mcp.json")
	var file struct {
		Servers map[string]json.RawMessage `json:"mcpServers"`
	}
	return err == nil && json.Unmarshal(b, &file) == nil && file.Servers["kelso"] != nil
}

// errMCPEntryGone: a client's earlier entry was removed, and the new one couldn't be added.
var errMCPEntryGone = errors.New("the earlier entry was removed and the new one not added")

// registerMCPClient runs a client's add command so that exactly this entry counts afterwards. codex replaces an entry of
// the same name. Claude Code refuses one that the scope has already, and an entry for the folder alone hides the
// person's own, so both make room.
func registerMCPClient(ctx context.Context, machine mcpClientCommands, add []string) error {
	err := machine.Run(ctx, add)
	if !strings.HasPrefix(filepath.Base(add[0]), "claude") {
		return err
	}
	remove := func(scope string) error {
		return machine.Run(ctx, []string{add[0], "mcp", "remove", "--scope", scope, "kelso"})
	}
	if err != nil {
		if remove("user") != nil {
			return err
		}
		if err = machine.Run(ctx, add); err != nil {
			return fmt.Errorf("%w: %w", errMCPEntryGone, err)
		}
	}
	_ = remove("local") // fails where there is none
	return nil
}
