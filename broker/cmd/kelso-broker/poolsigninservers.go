package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"viakelso.com/kelso/broker/internal/pool"
	"viakelso.com/kelso/pkg/brokerlocal"
)

type signInServersArgs struct {
	SignInServers []brokerlocal.SignInServers `json:"sign_in_servers"`
}

type signInServersShowArgs struct {
	JSON bool `json:"json"`
}

func poolSignInServersShow(_ context.Context, h *poolHost, raw json.RawMessage) (any, error) {
	var in signInServersShowArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	l, err := h.reg.HostList()
	if err != nil {
		return nil, err
	}
	if in.JSON {
		rules := l.SignInServers
		if rules == nil {
			rules = []brokerlocal.SignInServers{}
		}
		return signInServersArgs{SignInServers: rules}, nil
	}
	return signInServersText(l.SignInServers), nil
}

func poolSignInServersApply(ctx context.Context, h *poolHost, raw json.RawMessage) (any, error) {
	var in signInServersArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if in.SignInServers == nil {
		return nil, usagef(`sign-in-servers apply: give "sign_in_servers"; [] closes all three services`)
	}
	var err error
	for range 2 {
		at, e := h.reg.HostListNumber()
		if e != nil {
			return nil, e
		}
		_, err = h.reg.SetSignInServers(in.SignInServers, at)
		if !errors.Is(err, pool.ErrListChanged) {
			break
		}
	}
	if errors.Is(err, pool.ErrListChanged) {
		return nil, errors.New("nothing applied: the host list changed meanwhile; look at pool sign-in-servers show, then apply again")
	}
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, storesAnswer)
	defer cancel()
	askStores(ctx, h, h.noteChanges)
	// Read again so the answer names the current policy, including any subsequent local operator change.
	l, err := h.reg.HostList()
	if err != nil {
		return nil, err
	}
	return "Server admission now, for every managed product in this pool:\n" + signInServersText(l.SignInServers), nil
}

func signInServersText(rules []brokerlocal.SignInServers) string {
	var out strings.Builder
	for _, service := range []string{"mail", "mattermost", "gitlab"} {
		mode, servers := "", []string(nil)
		for _, rule := range rules {
			if rule.Service == service {
				mode, servers = rule.Mode, rule.Servers
				break
			}
		}
		switch mode {
		case brokerlocal.SignInPublic:
			fmt.Fprintf(&out, "%s: any public address", service)
			if service == "mail" {
				out.WriteString(" on the usual ports of mail (imap 993 and 143, submission 465 and 587)")
			}
			if len(servers) > 0 {
				fmt.Fprintf(&out, ", plus these trusted origins (private addresses included): %s", strings.Join(servers, ", "))
			}
		case brokerlocal.SignInList:
			fmt.Fprintf(&out, "%s: only these trusted origins (private addresses included): %s", service, strings.Join(servers, ", "))
		default:
			fmt.Fprintf(&out, "%s: closed", service)
		}
		out.WriteString(".\n")
	}
	out.WriteString("The connector's fence, TLS checks and forbidden network ranges still apply. Admission alone does not enable a sign-in method.")
	return out.String()
}
