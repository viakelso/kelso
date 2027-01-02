package tokens

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// A pairing is pending until its person approves. No agent or login exists until its local key collects it.
type agentPairing struct {
	AccountLine string `json:"-"`
	core.AgentPairing
	Choice *core.AgentPairingChoice `json:"choice,omitempty"`
}

func startPairing(req core.DeviceAuthorizationRequest, c Client, jkt *string) ([]byte, error) {
	if req.Pairing == nil {
		return nil, nil
	}
	r := req.Pairing
	if c.ID != "kelso-cli" || !c.DeviceBound || c.App != "" || jkt == nil {
		return nil, oauthErr("unauthorized_client", "agent pairing needs kelso's key-bound CLI")
	}
	if !validAgentName(r.Name) {
		return nil, oauthErr("invalid_request", agentNameRule)
	}
	if strings.TrimSpace(r.Machine) == "" || len(r.Machine) > 100 {
		return nil, oauthErr("invalid_request", "agent machine")
	}
	if r.Connection != "" && ids.Check(ids.PrefixConnection, r.Connection) != nil {
		return nil, oauthErr("invalid_request", "agent connection")
	}
	return json.Marshal(agentPairing{AgentPairing: core.AgentPairing{AgentPairingRequest: *r, ID: ids.New(ids.PrefixAgent), JKT: *jkt}})
}

func readPairing(raw []byte) (*agentPairing, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var a agentPairing
	if err := json.Unmarshal(raw, &a); err != nil || ids.Check(ids.PrefixAgent, a.ID) != nil || !validJKT(a.JKT) || !validAgentName(a.Name) {
		return nil, kelso.New(problem.Internal, "invalid stored agent pairing")
	}
	return &a, nil
}

func pairingChoice(ctx context.Context, q *store.Queries, p core.Principal, da store.DeviceAuthorization, a *agentPairing, d core.DeviceDecision) (constraintSet, []string, error) {
	if d.Pairing == nil || d.DeviceName != "" {
		return constraintSet{}, nil, kelso.New(problem.InvalidInput, "agent pairing needs its own reach choice")
	}
	_, bound, err := userBound(ctx, q, p.Workspace, string(p.ID))
	if err != nil {
		return constraintSet{}, nil, err
	}
	scopes := intersectScopes(intersectScopes(da.Scopes, agentDefaultScopes), bound)
	if d.Scopes != nil {
		if !subsetScopes(d.Scopes, scopes) || len(slices.Compact(slices.Sorted(slices.Values(d.Scopes)))) != len(d.Scopes) {
			return constraintSet{}, nil, kelso.New(problem.InvalidInput, "scopes")
		}
		scopes = d.Scopes
	}
	if len(scopes) == 0 {
		return constraintSet{}, nil, kelso.New(problem.InsufficientScope, "agent access")
	}
	var cs constraintSet
	switch d.Pairing.Reach {
	case "personal":
		cs.Personal = true
	case "all":
	case "connection":
		if a.Connection == "" {
			return cs, nil, kelso.New(problem.InvalidInput, "no account was named")
		}
		cs.Connections, cs.May, err = connectionIDs(ctx, q, p.Workspace, p.ID, nil, []string{a.Connection}, nil)
	default:
		return cs, nil, kelso.New(problem.InvalidInput, "agent reach")
	}
	if err == nil && d.Pairing.Reach == "connection" {
		rows, e := q.ConnectionGet(ctx, string(p.Workspace), a.Connection)
		if e != nil {
			return cs, nil, e
		}
		for _, c := range rows {
			if c.ID == a.Connection {
				a.AccountLine = "Connection: " + strconv.Quote(c.Label) + " (" + c.ID + "), " + c.Connector + ", " + c.Scope
				if c.OwnerUserID != nil {
					a.AccountLine += ", owner " + *c.OwnerUserID
				}
				if c.AccountID != nil {
					a.AccountLine += "; account " + strconv.Quote(*c.AccountID)
				}
				if c.AccountLabel != nil {
					a.AccountLine += " " + strconv.Quote(*c.AccountLabel)
				}
			}
		}
	}
	return cs, scopes, err
}

func pairingNameAvailable(ctx context.Context, q *store.Queries, p core.Principal, a *agentPairing) error {
	taken, err := q.HasOwnAgentNamed(ctx, string(p.Workspace), string(p.ID), a.Name, a.ID)
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	if taken {
		return errAgentNameTaken
	}
	return nil
}

func pairingLines(a *agentPairing, d core.DeviceDecision, scopes []string) []string {
	lines := []string{"Agent: " + strconv.Quote(a.Name), "Machine: " + strconv.Quote(a.Machine), "Agent id: " + a.ID, "Key fingerprint: " + a.JKT, "Use: kelso API and MCP, within the granted rights", "Rights: " + rightsLine(scopes)}
	switch d.Pairing.Reach {
	case "personal":
		lines = append(lines, "Accounts: all of your own accounts, later ones too; no workspace accounts or other people's accounts")
	case "all":
		lines = append(lines, "Accounts: every account you can use, including workspace accounts and other people's accounts, later ones too")
	case "connection":
		lines = append(lines, "Account: only this account", a.AccountLine)
	}
	if d.Pairing.UntilEnded != nil && *d.Pairing.UntilEnded {
		lines = append(lines, "End: keep until you end it, within the gateway's limits")
	} else {
		lines = append(lines, "End: after 30 days without use, or the limit set by the gateway or workspace")
	}
	return lines
}

// AgentPairingStepUpDetails derives the exact agent, machine, key and reach from the waiting request.
func (s *Service) AgentPairingStepUpDetails(ctx context.Context, p core.Principal, userCode string, d core.DeviceDecision) ([]string, error) {
	if err := webUser(p); err != nil {
		return nil, err
	}
	var lines []string
	err := s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		da, err := q.GetDeviceAuthorizationByUserCode(ctx, string(p.Workspace), NormalizeUserCode(userCode))
		if err != nil {
			return errNotFound("pairing")
		}
		a, err := readPairing(da.AgentPairing)
		if err != nil {
			return err
		}
		if a == nil {
			return kelso.New(problem.InvalidInput, "not an agent pairing")
		}
		if da.Status != "pending" || !s.now().Before(da.ExpiresAt) {
			return kelso.New(problem.ApprovalClosed, "pairing")
		}
		if err := pairingNameAvailable(ctx, q, p, a); err != nil {
			return err
		}
		_, scopes, err := pairingChoice(ctx, q, p, da, a, d)
		if err != nil {
			return err
		}
		lines = pairingLines(a, d, scopes)
		return nil
	})
	return lines, asKelso(err)
}

func (s *Service) decideAgentPairing(ctx context.Context, p core.Principal, userCode string, d core.DeviceDecision) (core.DeviceAuthorization, error) {
	code := NormalizeUserCode(userCode)
	if d.Verdict == "deny" && (d.Scopes != nil || d.Pairing != nil || d.DeviceName != "") {
		return core.DeviceAuthorization{}, kelso.New(problem.InvalidInput, "denial has no access choices")
	}
	if code == "" {
		return core.DeviceAuthorization{}, errNotFound("pairing")
	}
	if d.Verdict != "approve" && d.Verdict != "deny" {
		return core.DeviceAuthorization{}, kelso.New(problem.InvalidInput, "verdict")
	}
	if d.Verdict == "approve" {
		if s.stepUp == nil || d.StepUp == nil {
			return core.DeviceAuthorization{}, kelso.New(problem.StepUpRequired, "")
		}
		hash, err := deviceDecisionHash(string(p.Workspace), userCode, d)
		if err != nil {
			return core.DeviceAuthorization{}, err
		}
		ctx, _ = core.WithStepUpShown(ctx)
		if err := s.stepUp.VerifyStepUp(ctx, p, hash, *d.StepUp); err != nil {
			return core.DeviceAuthorization{}, err
		}
	}
	var out core.DeviceAuthorization
	err := s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		da, err := q.GetDeviceAuthorizationByUserCode(ctx, string(p.Workspace), code)
		if err != nil {
			return errNotFound("pairing")
		}
		a, err := readPairing(da.AgentPairing)
		if err != nil {
			return err
		}
		if a == nil {
			return kelso.New(problem.InvalidInput, "not an agent pairing")
		}
		status := "denied"
		var scopes []string
		if d.Verdict == "approve" {
			if err := pairingNameAvailable(ctx, q, p, a); err != nil {
				return err
			}
			_, scopes, err = pairingChoice(ctx, q, p, da, a, d)
			if err != nil {
				return err
			}
			if err := core.ShownMatches(ctx, pairingLines(a, d, scopes)); err != nil {
				return err
			}
			a.Choice = d.Pairing
			status = "approved"
		}
		uid := string(p.ID)
		da, err = q.DecideDeviceAuthorization(ctx, store.DecideDeviceAuthorizationParams{WorkspaceID: string(p.Workspace), UserCode: code, UserID: &uid, Status: status, Now: s.now(), Scopes: scopes})
		if store.IsNotFound(err) {
			return kelso.New(problem.ApprovalClosed, "pairing")
		}
		if err != nil {
			return err
		}
		if status == "approved" {
			raw, err := json.Marshal(a)
			if err != nil {
				return err
			}
			if _, err = q.SetAgentPairingChoice(ctx, raw, string(p.Workspace), da.ID); err != nil {
				return err
			}
			da.AgentPairing = raw
		}
		out = s.deviceView(da, s.now())
		return s.appendAudit(ctx, q, p.Workspace, "agent.pairing_"+status, map[string]any{"agent": a.ID, "user": uid})
	})
	return out, asKelso(err)
}

func (s *Service) collectAgentPairing(ctx context.Context, q *store.Queries, fresh *refreshIDs, wsp core.WorkspaceID, da store.DeviceAuthorization) (minted, error) {
	a, err := readPairing(da.AgentPairing)
	if err != nil || a == nil || a.Choice == nil || da.UserID == nil || da.DpopJkt == nil || a.JKT != *da.DpopJkt {
		return minted{}, oauthErr("invalid_grant", "")
	}
	p := core.Principal{Workspace: wsp, ID: core.PrincipalID(*da.UserID), Kind: ids.KindUser}
	cs, scopes, err := pairingChoice(ctx, q, p, da, a, core.DeviceDecision{Pairing: a.Choice})
	if err != nil {
		return minted{}, err
	}
	fam := ids.New(ids.PrefixFamily)
	if _, err = q.ConsumeDeviceAuthorization(ctx, store.ConsumeDeviceAuthorizationParams{WorkspaceID: string(wsp), ID: da.ID, FamilyID: &fam, Now: s.now()}); err != nil {
		return minted{}, oauthErr("expired_token", "")
	}
	agent, err := q.InsertAgent(ctx, store.InsertAgentParams{WorkspaceID: string(wsp), ID: a.ID, ParentID: *da.UserID, OwnerUserID: da.UserID, Name: a.Name, Jkt: a.JKT})
	if store.IsUniqueViolation(err) {
		return minted{}, oauthErr("invalid_grant", "an agent with this name exists; choose another name or remove it on Devices")
	}
	if err != nil {
		return minted{}, err
	}
	wsid, err := s.resolveSession(ctx, q, sessionReq{wsp: wsp, minter: ids.KindUser, newFamily: fam, root: p.ID, session: "new"})
	if err != nil {
		return minted{}, err
	}
	m, err := s.createFamily(ctx, q, fresh, familySpec{wsp: wsp, id: fam, principal: core.PrincipalID(agent.ID), root: p.ID, level: core.LevelStandard, scopes: scopes, cons: cs, wsid: wsid, jkt: a.JKT, clientID: da.ClientID, aud: s.issuer + "/v1", refreshable: true, grant: "agent-pairing", kept: a.Choice.UntilEnded != nil && *a.Choice.UntilEnded})
	if err != nil {
		return minted{}, err
	}
	return m, s.appendAudit(ctx, q, wsp, "agent.created", map[string]any{"agent": agent.ID, "owner": *da.UserID, "jkt": a.JKT})
}

func pairingQuery(pairing bool) string {
	if pairing {
		return "?agent=1"
	}
	return ""
}
