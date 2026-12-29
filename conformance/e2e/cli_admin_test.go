package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// policyVersion is what `kelso policy show --json` prints.
type policyVersion struct {
	Version  int    `json:"version"`
	Active   bool   `json:"active"`
	Widening bool   `json:"widening"`
	Source   string `json:"source"`
}

// activePolicy runs `kelso policy show --json` (the top level is needed).
func (c *cliUser) activePolicy() policyVersion {
	c.w.t.Helper()
	var v policyVersion
	if out := c.must("", "policy", "show", "--json"); json.Unmarshal([]byte(out), &v) != nil || v.Version == 0 {
		c.w.t.Fatalf("kelso policy show --json: %s", out)
	}
	return v
}

// limitAgentRepos adds a workspace rule that denies agents GitHub calls on any repository but the listed ones with
// `kelso policy apply`, as an admin edits the file `kelso policy show` printed. It returns the new version and the
// one it replaced. The stored source is the document's JSON, which is YAML too. Adding a deny rule only narrows,
// so no passkey is asked for.
func (c *cliUser) limitAgentRepos(repos ...string) (applied, previous int) {
	list, _ := json.Marshal(repos)
	return c.addRule(nil, map[string]any{
		"id":      "agents-two-repos",
		"match":   map[string]any{"connection": []string{"github"}, "principal": map[string]any{"kind": []string{"agent"}}},
		"when":    fmt.Sprintf("!matchesTarget(\"repo\", %s)", list),
		"outcome": "deny",
		"reason":  "agents may use only the listed repositories",
	})
}

// addRule appends a rule to the active policy with `kelso policy apply` (applyPolicy).
func (c *cliUser) addRule(b *browser, rule map[string]any) (applied, previous int) {
	return c.applyPolicy(b, func(doc map[string]any) {
		rules, _ := doc["rules"].([]any)
		doc["rules"] = append(rules, rule)
	})
}

// applyPolicy edits the active policy's document with edit and applies it with `kelso policy apply`, as an admin
// edits the file `kelso policy show` printed; it returns the new version and the one it replaced. The stored source
// is the document's JSON, which is YAML too. With b, a step-up the apply asks for (a widening) is completed in b;
// without, none may be asked for (a narrowing).
func (c *cliUser) applyPolicy(b *browser, edit func(doc map[string]any)) (applied, previous int) {
	w := c.w
	w.t.Helper()
	active := c.activePolicy()
	var doc map[string]any
	if err := json.Unmarshal([]byte(active.Source), &doc); err != nil {
		w.t.Fatalf("active policy source is not JSON: %v", err)
	}
	edit(doc)
	src, _ := json.MarshalIndent(doc, "", "  ")
	file := filepath.Join(c.dir, "policy.yaml")
	if err := os.WriteFile(file, src, 0o600); err != nil {
		w.t.Fatal(err)
	}
	var out string
	if b != nil {
		out, _ = c.runWithStepUp(b, "policy", "apply", file, "--no-browser", "--json")
		out = out[max(0, strings.Index(out, "{")):] // the JSON after the step-up link
	} else {
		out = c.must("", "policy", "apply", file, "--no-browser", "--json")
	}
	var v policyVersion
	if json.Unmarshal([]byte(out), &v) != nil || !v.Active || (b == nil && v.Widening) {
		w.t.Fatalf("kelso policy apply: %s", out)
	}
	return v.Version, active.Version
}

// runWithStepUp runs a kelso command that may need a passkey step-up. When the CLI prints the /step-up/<id> link,
// the owner opens it in the browser (completeHandOff). It fails the test unless the command exits 0, and returns
// its output and whether a step-up was completed.
func (c *cliUser) runWithStepUp(b *browser, args ...string) (string, bool) {
	w := c.w
	w.t.Helper()
	p := w.start("kelso "+args[0]+" "+args[1], c.env(), nil, bins.cli, args...)
	stepped := false
	deadline := time.Now().Add(60 * time.Second)
	for {
		if m := reStepUpLink.FindStringSubmatch(p.Out.String()); m != nil && !stepped {
			if by := b.completeHandOff(m[1]); by["via"] != "cli" {
				w.t.Fatalf("the hand-off page shows the step-up as requested by %v, want the CLI", by)
			}
			stepped = true
		}
		select {
		case <-p.Done:
			if p.Err != nil {
				w.t.Fatalf("kelso %v: %v\n%s", args, p.Err, p.Out.String())
			}
			return p.Out.String(), stepped
		case <-time.After(50 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			w.t.Fatalf("kelso %v didn't finish:\n%s", args, p.Out.String())
		}
	}
}

// reAuthorizeLine is the service's address `kelso connections oauth` prints for the browser.
var reAuthorizeLine = regexp.MustCompile(`(?m)^\s+(https://\S+/auth\?\S+)$`)

// signInWithOAuth runs `kelso connections oauth`: the owner confirms the step-up on the /step-up page, then a browser
// (here the test's, standing for one on any device) opens the address the CLI printed, consents at the fake
// provider and follows the redirect to the gateway's callback, which answers the browser. The CLI learns the outcome
// from the gateway. It returns the CLI's output, the callback's answer to the browser, and the CLI's error.
// beforeConsent, when set, runs once the CLI printed the address and before the browser opens it.
func (c *cliUser) signInWithOAuth(b *browser, beforeConsent func(), args ...string) (out string, answer resp, err error) {
	w := c.w
	w.t.Helper()
	p := w.start("kelso connections oauth", c.env(), nil, bins.cli, append([]string{"connections", "oauth"}, args...)...)
	stepped, signedIn := false, false
	deadline := time.Now().Add(60 * time.Second)
	for {
		o := p.Out.String()
		if m := reStepUpLink.FindStringSubmatch(o); m != nil && !stepped {
			b.completeHandOff(m[1])
			stepped = true
		}
		if m := reAuthorizeLine.FindStringSubmatch(o); m != nil && !signedIn {
			if beforeConsent != nil {
				beforeConsent()
			}
			answer = w.oauthCallbackAnswer(b, m[1])
			signedIn = true
		}
		select {
		case <-p.Done:
			return p.Out.String(), answer, p.Err
		case <-time.After(50 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			w.t.Fatalf("kelso connections oauth %v didn't finish:\n%s", args, p.Out.String())
		}
	}
}
