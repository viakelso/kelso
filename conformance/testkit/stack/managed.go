package stack

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"viakelso.com/kelso/conformance/managed"
)

// ManagedTarget starts a pool and registers two managing apps with their own keys. It owns this stack: the suites
// may stop apps and change ceilings. Unsupported operator orders fail explicitly instead of simulating server work.
func (s *Stack) ManagedTarget(ctx context.Context) (managed.Target, *PoolHost, error) {
	t := managed.Target{URL: s.Origin, HTTP: NewHTTPClient(s.CA.Pool, s.Front.Hosts(), nil), ReturnURL: "https://product.test/connected"}
	pool, err := s.JoinPool(ctx)
	if err != nil {
		return t, nil, err
	}
	register := func(name string) (managed.Credentials, error) {
		c := managed.Credentials{}
		var err error
		if c.Manage, err = managed.NewKey("manage", "ES256"); err != nil {
			return c, err
		}
		if c.Act, err = managed.NewKey("act", "EdDSA"); err != nil {
			return c, err
		}
		if c.Spare, err = managed.NewKey("spare", "ES256"); err != nil {
			return c, err
		}
		files := make([]string, 0, 2)
		for i, keys := range [][]managed.JWK{{c.Manage.Public}, {c.Act.Public, c.Spare.Public}} {
			b, err := json.Marshal(map[string]any{"keys": keys})
			if err != nil {
				return c, err
			}
			f, err := s.file(name+"-keys-"+strconv.Itoa(i)+".json", b)
			if err != nil {
				return c, err
			}
			files = append(files, f)
		}
		out, err := s.GatewayCommand(ctx, "admin", "managing-apps", "add", "--name", name, "--automation", "interactive",
			"--mint-taint-floor", "none", "--users-per-hour", "none", "--destructions-per-hour", "none",
			"--manage-jwks-file", files[0], "--act-jwks-file", files[1])
		if err != nil {
			return c, err
		}
		match := reAppID.FindStringSubmatch(out)
		if match == nil {
			return c, fmt.Errorf("managing app %s: no app id", name)
		}
		c.ClientID = match[1]
		_, err = pool.Cmd(ctx, "", "pool", "managing-app", "allow", c.ClientID)
		return c, err
	}
	if t.App, err = register("product"); err != nil {
		return t, pool, err
	}
	if t.Other, err = register("other-product"); err != nil {
		return t, pool, err
	}
	t.Operator = func(o managed.Order) (managed.Reply, error) {
		app := o.App
		if app == "" {
			app = t.App.ClientID
		}
		args := []string{"admin", "managing-apps"}
		switch o.Do {
		case managed.Start, managed.Stop:
			args = append(args, o.Do, "--app", app)
		case managed.SetCeiling:
			if o.Ceiling == nil {
				return managed.Reply{}, fmt.Errorf("ceiling is required")
			}
			c := o.Ceiling
			if len(c.Scopes) == 0 || len(c.Connectors) == 0 {
				return managed.Reply{}, fmt.Errorf("real managed target: clearing ceiling lists is not supported yet")
			}
			hourly := func(n int) string {
				if n == 0 {
					return "none"
				}
				return strconv.Itoa(n)
			}
			args = append(args, "change", "--app", app, "--users-per-hour", hourly(c.Users), "--destructions-per-hour", hourly(c.Destructions), "--without-grace="+strconv.FormatBool(c.WithoutGrace))
			for _, sc := range c.Scopes {
				args = append(args, "--scope", sc)
			}
			for _, con := range c.Connectors {
				args = append(args, "--connector", con, "--operation", con+".*")
			}
			for _, risk := range []string{"read", "write", "outward", "high_risk"} {
				if p := c.Permissions[risk]; p != "" {
					flag := risk
					if risk == "high_risk" {
						flag = "high-risk"
					}
					args = append(args, "--loosest-"+flag, p)
				}
			}
		default:
			return managed.Reply{}, fmt.Errorf("real managed target: unsupported order %s", o.Do)
		}
		_, err := s.GatewayCommand(ctx, args...)
		return managed.Reply{}, err
	}
	return t, pool, nil
}
