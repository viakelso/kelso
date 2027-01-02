package browsers

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/netguard"
)

// ProfileView contains management metadata, never cookies, addresses or page content.
type ProfileView struct {
	ID                  string      `json:"id"`
	Label               string      `json:"label"`
	Scope               string      `json:"scope"`
	Owner               *string     `json:"owner,omitempty"`
	Worker              string      `json:"worker"`
	WorkerName          string      `json:"worker_name"`
	WorkerStatus        string      `json:"worker_status,omitempty"`
	Operator            *string     `json:"operator,omitempty"`
	Status              string      `json:"status"`
	Hosts               []string    `json:"hosts"`
	CanManage           bool        `json:"can_manage"`
	CanRelease          bool        `json:"can_release"`
	Uncertain           []Uncertain `json:"uncertain"`
	DeletionRequestedAt *time.Time  `json:"deletion_requested_at,omitempty"`
	DeletedAt           *time.Time  `json:"deleted_at,omitempty"`
	DeletionFailed      bool        `json:"deletion_failed"`
	DismissedAt         *time.Time  `json:"dismissed_at,omitempty"`
}

// ProfileWorker is a worker a person can choose for a new personal profile.
type ProfileWorker struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Scope    string  `json:"scope"`
	Operator *string `json:"operator,omitempty"`
}

func (s *Service) profilePerson(p core.Principal) error {
	if err := s.here(p); err != nil {
		return err
	}
	if !person(p) {
		return kelso.New(problem.PolicyDenied, "only a person manages browser profiles")
	}
	return nil
}

// ProfileWorkers lists active shared workers and the person's own personal workers. This asks nobody for approval.
func (s *Service) ProfileWorkers(ctx context.Context, by core.Principal) (out []ProfileWorker, err error) {
	if err = s.profilePerson(by); err != nil {
		return nil, err
	}
	out = []ProfileWorker{}
	err = s.tx(ctx, func(q *store.Queries) error {
		rows, err := q.BrowserProfileWorkers(ctx, string(s.cfg.Workspace), string(by.ID), true)
		for _, h := range rows {
			operator := optional(h.OperatorName)
			if h.Scope != "shared" || deref(h.ApprovedBy) == string(by.ID) {
				operator = nil
			}
			out = append(out, ProfileWorker{ID: h.ID, Name: h.Name, Scope: h.Scope, Operator: operator})
		}
		return err
	})
	return out, err
}

// MakeProfile applies the public defaults before creating a profile. Its policy is the person's ordinary connection policy.
func (s *Service) MakeProfile(ctx context.Context, by core.Principal, in Profile) (core.ConnectionID, error) {
	if err := s.profilePerson(by); err != nil {
		return "", err
	}
	if in.Provider == "" {
		hosts, err := s.ProfileWorkers(ctx, by)
		if err != nil {
			return "", err
		}
		hosts = slices.DeleteFunc(hosts, func(h ProfileWorker) bool {
			return !in.Personal && h.Scope != "shared" || in.Host != "" && h.ID != in.Host && h.Name != in.Host
		})
		switch len(hosts) {
		case 0:
			return "", kelso.New(problem.NotFound, "no browser worker; enrol one before making a profile")
		case 1:
			in.Host = hosts[0].ID
		default:
			return "", kelso.New(problem.InvalidInput, "choose a browser worker")
		}
	}
	if in.Provider == "" && in.Hosts == nil {
		in.Hosts = []string{"*"}
	}
	return s.CreateProfile(ctx, by, in)
}

// Profiles lists visible metadata, including unconfirmed deletions until their manager puts them away.
func (s *Service) Profiles(ctx context.Context, by core.Principal) (out []ProfileView, err error) {
	if err = s.profilePerson(by); err != nil {
		return nil, err
	}
	var ids []string
	if err = s.tx(ctx, func(q *store.Queries) (err error) {
		ids, err = q.BrowserProfilesList(ctx, string(s.cfg.Workspace))
		return err
	}); err != nil {
		return nil, err
	}
	out = []ProfileView{}
	for _, id := range ids {
		v, e := s.GetProfile(ctx, by, id)
		if kelso.CodeOf(e) == problem.NotFound {
			continue
		}
		if e != nil {
			return nil, e
		}
		out = append(out, v)
	}
	return out, nil
}

// GetProfile reads metadata for a person who can see the profile. A removed one stays visible to its manager by id.
func (s *Service) GetProfile(ctx context.Context, by core.Principal, ref string) (out ProfileView, err error) {
	if err = s.profilePerson(by); err != nil {
		return out, err
	}
	row, err := s.profileFor(ctx, by, ref)
	if kelso.CodeOf(err) == problem.NotFound {
		row, err = s.decidedBy(ctx, by, ref)
		if err == nil && !manages(by, row.Connection) {
			return out, notFound("browser profile")
		}
	}
	if err != nil {
		return out, err
	}
	err = s.change(ctx, row.Connection.ID, func(p *profile) error {
		can := manages(by, p.con)
		if p.con.OwnerUserID != nil && *p.con.OwnerUserID != string(by.ID) {
			return notFound("browser profile")
		}
		if p.con.Status == "removed" && !can {
			return notFound("browser profile")
		}
		out = ProfileView{ID: p.con.ID, Label: p.con.Label, Scope: p.con.Scope, Owner: p.con.OwnerUserID, Worker: deref(p.con.BrowserHostID), Status: p.con.Status,
			Hosts: p.row.Hosts, CanManage: can, CanRelease: can, Uncertain: []Uncertain{}, DeletionRequestedAt: p.row.DeletionRequestedAt,
			DeletedAt: p.row.DeletedAt, DeletionFailed: p.row.DeletionFailed, DismissedAt: p.row.DismissedAt}
		if out.Worker != "" {
			hosts, err := p.q.BrowserHostGet(p.ctx, p.row.WorkspaceID, out.Worker)
			if err != nil {
				return err
			}
			if len(hosts) == 1 {
				out.WorkerName, out.WorkerStatus = hosts[0].Name, hosts[0].Status
				operator := hosts[0].OwnerUserID
				if operator == nil {
					operator = hosts[0].ApprovedBy
				}
				if operator != nil && hosts[0].Scope == "shared" && *operator != string(by.ID) {
					people, err := p.q.TeamGetUser(p.ctx, p.row.WorkspaceID, *operator)
					if err != nil {
						return err
					}
					if len(people) == 1 {
						name := people[0].DisplayName
						if name == "" {
							name = people[0].Handle
						} else {
							name += " (@" + people[0].Handle + ")"
						}
						out.Operator = optional(name)
					}
				}
			}
		}
		if can {
			u, err := p.uncertain()
			if err != nil {
				return err
			}
			if u != nil {
				out.Uncertain = append(out.Uncertain, *u)
			}
			released, err := p.q.BrowserRunReleased(p.ctx, p.row.WorkspaceID, p.row.ConnectionID, p.now)
			if err != nil {
				return err
			}
			for i := range released {
				u, err = p.describe(&released[i])
				if err != nil {
					return err
				}
				out.Uncertain = append(out.Uncertain, *u)
			}
		}
		return nil
	})
	return out, err
}

// ProfileSettings changes the fields that can be changed without moving a profile's sign-ins.
type ProfileSettings struct {
	Hosts   *[]string
	Paused  *bool
	Label   *string
	Dismiss *bool
}

// UpdateProfile changes its label, pauses/resumes it, or changes the sites for its next session.
func (s *Service) UpdateProfile(ctx context.Context, by core.Principal, ref string, in ProfileSettings) error {
	if err := s.profilePerson(by); err != nil {
		return err
	}
	if in.Hosts != nil && !validHosts(*in.Hosts) {
		return kelso.New(problem.InvalidInput, "hosts")
	}
	var approvals []string
	err := s.profileChange(ctx, by, ref, func(p *profile) error {
		if in.Dismiss != nil {
			if !*in.Dismiss || in.Label != nil || in.Paused != nil || in.Hosts != nil {
				return kelso.New(problem.InvalidInput, "putting a profile away is a separate change")
			}
			if p.con.Status != "removed" {
				return kelso.New(problem.Conflict, "only a removed profile can be put away")
			}
			if err := p.q.BrowserProfileDismiss(p.ctx, p.now, p.row.WorkspaceID, p.con.ID); err != nil {
				return err
			}
			return s.audit(p.ctx, p.q, core.AuditAdmin, "browser.profile_dismissed", map[string]any{"connection": p.con.ID, "actor": string(by.ID), "deletion_confirmed": p.row.DeletedAt != nil})
		}
		if p.con.Status == "removed" {
			return kelso.New(problem.Conflict, "the browser profile was removed")
		}
		if !manages(by, p.con) {
			return kelso.New(problem.PolicyDenied, "only the profile's manager changes it")
		}
		if in.Paused != nil && !*in.Paused && p.con.Status != "active" && !core.SteppedUp(ctx) {
			return kelso.New(problem.StepUpRequired, "resuming a profile needs a touch")
		}
		if in.Hosts != nil && !sitesNarrower(p.row.Hosts, *in.Hosts) && !core.SteppedUp(ctx) {
			return kelso.New(problem.StepUpRequired, "allowing more sites needs a touch")
		}
		if in.Label != nil && *in.Label != p.con.Label {
			if !brokerlocal.ValidLabel(*in.Label) || ids.Check(ids.PrefixConnection, *in.Label) == nil {
				return kelso.New(problem.InvalidInput, "label")
			}
			retired, err := p.q.ConnectionLabelRetired(p.ctx, p.row.WorkspaceID, *in.Label)
			if err != nil {
				return err
			}
			if len(retired) > 0 && retired[0].ID != p.con.ID {
				return kelso.New(problem.Conflict, "the label is reserved")
			}
			n, err := p.q.ConnectionRename(p.ctx, store.ConnectionRenameParams{WorkspaceID: p.row.WorkspaceID, ID: p.con.ID, OldLabel: p.con.Label, Label: *in.Label, Now: p.now})
			if store.IsUniqueViolation(err) {
				return kelso.New(problem.Conflict, "the label is used")
			}
			if err != nil {
				return err
			}
			if n != 1 {
				return kelso.New(problem.Conflict, "the profile changed; reload")
			}
			p.con.Label = *in.Label
		}
		stop := false
		if in.Hosts != nil {
			if p.atProvider() {
				return kelso.New(problem.InvalidInput, "a provider manages its sites")
			}
			if err := p.q.BrowserProfileSettings(p.ctx, *in.Hosts, p.row.MaxFileBytes, p.row.WorkspaceID, p.row.ConnectionID); err != nil {
				return err
			}
			p.row.Hosts = *in.Hosts
		}
		if in.Paused != nil {
			status := "active"
			if *in.Paused {
				status = "disabled"
				stop = true
			}
			if err := p.q.BrowserProfileStatus(p.ctx, status, p.now, p.row.WorkspaceID, p.con.ID); err != nil {
				return err
			}
			p.con.Status = status
		}
		if stop {
			if err := p.endAll("profile_changed", &approvals); err != nil {
				return err
			}
		} else if p.cur == nil {
			if _, err := p.next(); err != nil {
				return err
			}
		}
		return s.audit(p.ctx, p.q, core.AuditAdmin, "browser.profile_updated", map[string]any{"connection": p.con.ID, "actor": string(by.ID), "status": p.con.Status})
	})
	return s.profileApprovals(ctx, by, approvals, err)
}

func validHosts(hosts []string) bool {
	if len(hosts) == 0 || len(hosts) > maxHosts {
		return false
	}
	for _, site := range hosts {
		if _, _, err := profileSite(site); err != nil {
			return false
		}
	}
	return true
}

func profileSite(site string) (string, []uint16, error) {
	ports := []uint16{80, 443}
	if site == "*" {
		return site, ports, nil
	}
	host := site
	if _, err := netip.ParseAddr(site); err != nil && strings.Contains(site, ":") {
		var port string
		host, port, err = net.SplitHostPort(site)
		if err != nil {
			return "", nil, err
		}
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return "", nil, kelso.New(problem.InvalidInput, "site port")
		}
		ports = []uint16{uint16(n)}
	}
	host, wildcard := strings.CutPrefix(host, "*.")
	host, err := netguard.CheckHost(strings.ToLower(host))
	if err != nil {
		return "", nil, err
	}
	if wildcard {
		if _, err := netip.ParseAddr(host); err == nil {
			return "", nil, kelso.New(problem.InvalidInput, "an address has no subdomains")
		}
		host = "*." + host
	}
	return host, ports, nil
}

func (p *profile) endAll(reason string, approvals *[]string) error {
	rows, err := p.q.BrowserSessionsToEnd(p.ctx, p.row.WorkspaceID, p.row.ConnectionID)
	if err != nil {
		return err
	}
	for i := range rows {
		if rows[i].ApprovalID != nil && (rows[i].State == stateAsked || rows[i].State == stateEnded) {
			*approvals = append(*approvals, *rows[i].ApprovalID)
		}
		if err := p.end(&rows[i], reason); err != nil {
			return err
		}
	}
	if p.cur != nil {
		return p.end(p.cur, reason)
	}
	return nil
}

// DeleteProfile removes access immediately and asks the worker to delete its data. Until confirmed, the record says so.
func (s *Service) DeleteProfile(ctx context.Context, by core.Principal, ref string) error {
	if err := s.profilePerson(by); err != nil {
		return err
	}
	var approvals []string
	err := s.profileChange(ctx, by, ref, func(p *profile) error {
		if !manages(by, p.con) {
			return kelso.New(problem.PolicyDenied, "only the profile's manager deletes it")
		}
		if p.row.DeletedAt != nil {
			return p.endAll("profile_removed", &approvals)
		}
		if _, err := p.q.ConnectionEnd(p.ctx, p.now, p.row.WorkspaceID, p.con.ID); err != nil {
			return err
		}
		p.con.Status = "removed"
		if err := p.endAll("profile_removed", &approvals); err != nil {
			return err
		}
		if p.atProvider() {
			return s.audit(p.ctx, p.q, core.AuditAdmin, "browser.profile_removed", map[string]any{"connection": p.con.ID, "actor": string(by.ID), "data_kept_at_provider": true})
		}
		if err := p.q.BrowserProfileDelete(p.ctx, p.now, p.row.WorkspaceID, p.con.ID); err != nil {
			return err
		}
		p.row.DeletionRequestedAt = &p.now
		p.wantNone()
		return s.audit(p.ctx, p.q, core.AuditAdmin, "browser.profile_removed", map[string]any{"connection": p.con.ID, "actor": string(by.ID), "deletion_confirmed": false})
	})
	return s.profileApprovals(ctx, by, approvals, err)
}

// sitesNarrower includes ports and the worker's distinction between public names and explicitly named hosts.
func sitesNarrower(old, next []string) bool {
	for _, site := range next {
		host, ports, err := profileSite(site)
		if err != nil {
			return false
		}
		for _, port := range ports {
			covered := false
			for _, before := range old {
				previous, allowed, err := profileSite(before)
				if err != nil {
					return false
				}
				if !slices.Contains(allowed, port) {
					continue
				}
				if previous == host || strings.HasPrefix(previous, "*.") && host != "*" && strings.HasSuffix(strings.TrimPrefix(host, "*."), strings.TrimPrefix(previous, "*")) {
					covered = true
					break
				}
			}
			// "*" permits public names only. Explicitly naming one can also permit private addresses on a worker that allows them.
			if !covered {
				return false
			}
		}
	}
	return true
}

// profileChange holds membership before the profile, so removal and role changes cannot race a management decision.
func (s *Service) profileChange(ctx context.Context, by core.Principal, ref string, fn func(*profile) error) error {
	row, err := s.decidedBy(ctx, by, ref)
	if err != nil {
		return err
	}
	return s.tx(ctx, func(q *store.Queries) error {
		users, err := q.UserHoldForReading(ctx, string(s.cfg.Workspace), string(by.ID))
		if err != nil {
			return err
		}
		if len(users) != 1 || users[0] != "active" {
			return kelso.New(problem.PolicyDenied, "profile management needs an active member")
		}
		roles, err := q.TeamGetUser(ctx, string(s.cfg.Workspace), string(by.ID))
		if err != nil {
			return err
		}
		fresh := by
		if len(roles) != 1 {
			return notFound("browser profile")
		}
		fresh.Roles = roles[0].Roles
		return s.changeIn(ctx, q, row.Connection.ID, func(p *profile) error {
			if !manages(fresh, p.con) {
				return kelso.New(problem.PolicyDenied, "only the profile's manager changes it")
			}
			return fn(p)
		})
	})
}

func (s *Service) profileApprovals(ctx context.Context, by core.Principal, approvals []string, changeErr error) error {
	if changeErr != nil {
		return changeErr
	}
	// Approval decisions lock the approval before the profile. Never withdraw while holding the profile's lock.
	for _, id := range approvals {
		_, err := s.cfg.Approvals.Withdraw(ctx, s.cfg.Workspace, core.ApprovalID(id), string(by.ID), "the browser profile was paused or removed")
		if err != nil && kelso.CodeOf(err) != problem.ApprovalClosed {
			return asKelso(err)
		}
	}
	return nil
}

func (s *Service) profileMaker(ctx context.Context, q *store.Queries, by core.Principal, personal bool) error {
	users, err := q.UserHoldForReading(ctx, string(s.cfg.Workspace), string(by.ID))
	if err != nil {
		return err
	}
	if len(users) != 1 || users[0] != "active" {
		return kelso.New(problem.PolicyDenied, "the profile's maker is no longer an active member")
	}
	if !personal {
		rows, err := q.TeamGetUser(ctx, string(s.cfg.Workspace), string(by.ID))
		if err != nil {
			return err
		}
		if len(rows) != 1 || !slices.Contains(rows[0].Roles, store.RoleOwner) && !slices.Contains(rows[0].Roles, store.RoleAdmin) {
			return kelso.New(problem.PolicyDenied, "a shared profile takes an owner or admin")
		}
	}
	return nil
}
