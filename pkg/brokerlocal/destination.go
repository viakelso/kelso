package brokerlocal

import (
	"fmt"
	"slices"
	"strings"

	"viakelso.com/kelso/pkg/netguard"
)

// Destination is where a connection takes its credentials, as a sorted list of lines:
//
//	connector <connector> <major>
//	config <key>=<value>
//	fence <slot> <scheme>://<host>[:<port>]<path_prefix>
//	files <slot> https://<host>[:<port>]<path_prefix>
//
// The files lines are the connector's file hosts that get the slot's credential too, outside the fence.
//
// A client seals a credential under these lines (pkg/hpke Info), and the broker opens it under its own record's, so a
// credential given for one server is never tried at another. The lines are a contract with every client that seals:
// changing how one is written makes a broker refuse what an older client sealed.
func (r ConnectionRecord) Destination(files FileServers) []string {
	out := []string{fmt.Sprintf("connector %s %d", r.Connector, r.Major)}
	for k, v := range r.Config {
		out = append(out, "config "+k+"="+v)
	}
	add := func(kind string, places map[string][]FenceEntry) {
		for slot, entries := range places {
			for _, e := range entries {
				out = append(out, kind+" "+slot+" "+e.URL())
			}
		}
	}
	add("fence", r.Fence)
	add("files", files)
	slices.Sort(out)
	return out
}

// FileServers are, per slot, the file hosts that get the slot's credential (manifest.InjectHosts). The record doesn't
// hold them: they follow from its connector, major and config.
type FileServers = map[string][]FenceEntry

// DestinationServers reads the URL prefixes slot's credential goes to back from a destination: those of its fence (the
// token endpoint's for an OAuth app; every slot's when it has none of its own) and, apart, those of its file hosts that
// the fence doesn't name.
func DestinationServers(destination []string, slot string) (servers, files []string) {
	if IsAppSlot(slot) {
		slot = SlotOAuth
	}
	var all, hosts []string
	for _, l := range destination {
		kind, rest, _ := strings.Cut(l, " ")
		s, url, ok := strings.Cut(rest, " ")
		switch {
		case !ok:
		case kind == "files" && s == slot:
			hosts = append(hosts, url)
		case kind == "fence" && s == slot:
			servers = append(servers, url)
			all = append(all, url)
		case kind == "fence":
			all = append(all, url)
		}
	}
	if len(servers) == 0 {
		slices.Sort(all)
		servers = slices.Compact(all)
	}
	for _, h := range hosts {
		if !slices.Contains(servers, h) {
			files = append(files, h)
		}
	}
	return servers, files
}

// URL is the entry as a URL prefix.
func (e FenceEntry) URL() string { return e.Server() + e.PathPrefix }

// Server is the entry's origin.
func (e FenceEntry) Server() string {
	t := netguard.Target{Host: e.Host}
	if e.Port != nil {
		t.Port = *e.Port
	}
	return e.Scheme + "://" + t.Authority()
}

// AppSlot is the slot with the OAuth client of a sign-in into slot.
func (r ConnectionRecord) AppSlot(slot string) string {
	if slot == SlotMCP && slices.Contains(r.Slots, SlotMCPApp) {
		return SlotMCPApp
	}
	return SlotApp
}

// Servers returns the origins a credential in slot goes to, sorted. The app's secret goes to the token endpoint, which
// the fence keeps under SlotOAuth; a slot's file hosts get its credential too. A slot without a fence of its own is taken
// to reach every fence.
func (r ConnectionRecord) Servers(slot string, files FileServers) []string {
	if IsAppSlot(slot) {
		slot = SlotOAuth
	}
	var out []string
	add := func(entries []FenceEntry) {
		for _, e := range entries {
			out = append(out, e.Server())
		}
	}
	if add(r.Fence[slot]); len(out) == 0 {
		for _, entries := range r.Fence {
			add(entries)
		}
	}
	add(files[slot])
	slices.Sort(out)
	return slices.Compact(out)
}

// ServersBeyond returns the servers of slot that aren't in known.
func (r ConnectionRecord) ServersBeyond(slot string, files FileServers, known []string) []string {
	return slices.DeleteFunc(r.Servers(slot, files), func(s string) bool { return slices.Contains(known, s) })
}
