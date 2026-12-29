package outbound

// Where a file step's hops may go, and on which the credential goes (docs/design/25-files.md#following-redirects).
//
//   - The first hop lies in the slot's fence or, for a route that names a file host, in that host's entry; nowhere
//     else (fence_violation, nothing sent).
//   - A later hop lies in the slot's fence, one of the manifest's file hosts, or one of the connection record's
//     file_hosts (always cred: none, never a first hop); anything else is redirect_refused.
//   - The credential goes on a hop only if the hop lies in the slot's fence or on an inject file host of the slot,
//     and no earlier hop of the step left those hosts. Once a hop went elsewhere, no later hop carries it, even back
//     on the API host.

import (
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

// fileHosts is a file step's resolved placement: the slot's fence, the manifest's file hosts (with their
// declarations) and the record's extra file hosts.
type fileHosts struct {
	fence    []brokerlocal.FenceEntry
	declared []brokerlocal.FenceEntry
	hosts    []manifest.FileHost
	extra    []brokerlocal.FenceEntry
	slot     string
	first    *brokerlocal.FenceEntry // the route's file host, for a first hop on one
}

// resolveFileHosts resolves the placement of c. A manifest file host that doesn't resolve with the connection's
// config fails the step: the broker refuses rather than drop a host silently.
func resolveFileHosts(c verify.FileCall) (fileHosts, error) {
	fh := fileHosts{fence: c.Record.Fence[c.Slot], extra: c.Record.Ceiling.FileHosts, slot: c.Slot}
	// Defence in depth: `connection add` checks this for config-filled hosts, but a record edited since (config
	// over the tunnel, a restored state) must not send the credential to an inject host on a foreign domain.
	if err := manifest.CheckInjectDomains(c.Manifest.Manifest, c.Record.Config); err != nil {
		return fileHosts{}, err
	}
	bound, err := c.Manifest.Router.Bind(c.Record.Config)
	if err != nil {
		return fileHosts{}, err
	}
	if fh.declared, fh.hosts, err = bound.FileHostEntries(); err != nil {
		return fileHosts{}, err
	}
	if c.FileHost != nil {
		e, _, err := bound.FileHostEntry(c.FileHost.ID)
		if err != nil {
			return fileHosts{}, err
		}
		fh.first = &e
	}
	return fh, nil
}

// firstHop reports whether t may be the first hop: in the route's file host when it names one, else in the fence.
func (f fileHosts) firstHop(t netguard.Target) bool {
	if f.first != nil {
		return brokerlocal.InFence([]brokerlocal.FenceEntry{*f.first}, t)
	}
	return brokerlocal.InFence(f.fence, t)
}

// later reports whether t may be a redirect target.
func (f fileHosts) later(t netguard.Target) bool {
	return brokerlocal.InFence(f.fence, t) || brokerlocal.InFence(f.declared, t) || brokerlocal.InFence(f.extra, t)
}

// credentialHost reports whether t is a host the slot's credential may go to: the slot's fence or an inject file
// host of the slot.
//
// A cred: none file host with its own path prefix is a carve-out: a target in it gets no credential even when a
// wider entry (the fence, or an inject host on the same hostname) covers it too. Slack's upload URLs
// (files.slack.com/upload/, signed for one file) lie inside its inject download host (files.slack.com).
func (f fileHosts) credentialHost(t netguard.Target) bool {
	for i, h := range f.hosts {
		if !h.Inject() && h.PathPrefix != "" && h.PathPrefix != "/" && brokerlocal.InFence(f.declared[i:i+1], t) {
			return false
		}
	}
	if brokerlocal.InFence(f.fence, t) {
		return true
	}
	for i, h := range f.hosts {
		if h.Inject() && h.SlotOf() == f.slot && brokerlocal.InFence(f.declared[i:i+1], t) {
			return true
		}
	}
	return false
}
