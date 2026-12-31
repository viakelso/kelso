package events

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"time"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/latency"
	"viakelso.com/kelso/pkg/manifest"
)

// Kind is one watch kind of one connector major: the manifest's poll spec, the connector's Go side, and what the
// gateway derives from them.
type Kind struct {
	Connector string
	Major     int
	Name      string             // "gitlab.issue.changed"
	Spec      manifest.WatchSpec // the manifest's watches entry
	Impl      kit.WatchKind
	Manifest  *manifest.Manifest // shared; read only
	OpID      string             // the read op's id
	OpVersion int                // and version
	Item      string             // the item type ("gitlab.issue"): the op's identity type
	List      string             // the op's identity list pointer: where items sit in the op's output
}

// EventCap returns an event type's effective latency cap in the kind (the class's, or the manifest's tighter one).
func (k *Kind) EventCap(eventType string) (time.Duration, bool) {
	ec, ok := k.Spec.Events[eventType]
	if !ok || ec.CapS < 0 {
		return 0, false
	}
	c, err := latency.Effective(eventType, latency.Class(ec.Class), uint32(ec.CapS)) //nolint:gosec // checked >= 0
	if err != nil {
		return 0, false
	}
	return c, true
}

// Cap returns the kind's own cap: the tightest effective cap of its event types. Its cadence max_s is its cadence at
// that cap; a source with a looser cap polls slower (cadence).
func (k *Kind) Cap() time.Duration {
	var c time.Duration
	for t := range k.Spec.Events {
		if d, ok := k.EventCap(t); ok && (c == 0 || d < c) {
			c = d
		}
	}
	return c
}

// RateGroup returns the rate group the kind's polls draw from, its poll share, and whether the manifest declares
// one: the spec's group, or else a group named "default". Without one only the source count limits admission.
func (k *Kind) RateGroup() (name string, budget float64, ok bool) {
	return k.rateGroupAt(brokerlocal.Rate{})
}

// rateGroupAt is RateGroup for a connection whose ceiling rate is r: a group without a published rate
// (manifest.RateGroup.CeilingRate) runs at r.
func (k *Kind) rateGroupAt(r brokerlocal.Rate) (name string, budget float64, ok bool) {
	name = k.Spec.RateGroup
	if name == "" {
		name = "default"
	}
	g, found := k.Manifest.RateGroups[name]
	g = g.ForCeiling(r)
	if !found || !(g.RPS > 0) {
		return name, 0, false
	}
	share := g.PollShare
	if share == 0 {
		share = manifest.DefaultPollShare
	}
	return name, share * g.RPS, true
}

// GroupBudget is a rate group a kind's polls draw on and its poll share, in requests a second.
type GroupBudget struct {
	Name   string
	Budget float64
}

// RateGroups returns the rate groups the kind's polls draw on, with their poll shares: its own (RateGroup), then
// the one its fan-out's recency request is charged to when that has its own (manifest.FirstRateGroup). A group the
// manifest doesn't declare with a rate is left out; none: only the source count limits admission.
func (k *Kind) RateGroups() []GroupBudget { return k.RateGroupsAt(brokerlocal.Rate{}) }

// RateGroupsAt is RateGroups for a connection whose ceiling rate is r: a group without a published rate
// (manifest.RateGroup.CeilingRate) runs at r, as the broker runs it; a zero r leaves every group as declared.
func (k *Kind) RateGroupsAt(r brokerlocal.Rate) []GroupBudget {
	var out []GroupBudget
	if name, budget, ok := k.rateGroupAt(r); ok {
		out = append(out, GroupBudget{name, budget})
	}
	if fg := manifest.FirstRateGroup(k.groupSpec()); fg != "" {
		if g, found := k.Manifest.RateGroups[fg]; found && g.ForCeiling(r).RPS > 0 {
			g := g.ForCeiling(r)
			share := g.PollShare
			if share == 0 {
				share = manifest.DefaultPollShare
			}
			out = append(out, GroupBudget{fg, share * g.RPS})
		}
	}
	return out
}

// groupSpec is the kind's spec with its rate group named as RateGroup names it ("default" for none), the name its
// sources are stored under, for manifest.GroupRequests and GroupPollRate.
func (k *Kind) groupSpec() manifest.WatchSpec {
	w := k.Spec
	w.RateGroup, _, _ = k.RateGroup()
	return w
}

// firstKinds returns the kinds of the kind's manifest whose fan-out's recency request is charged to group although
// their polls draw on another (manifest.FirstRateGroup): their sources count in group's budget too.
func (k *Kind) firstKinds(group string) []string {
	out := []string{}
	for _, name := range slices.Sorted(maps.Keys(k.Manifest.Watches)) {
		w := k.Manifest.Watches[name]
		if w.RateGroup == "" {
			w.RateGroup = "default"
		}
		if manifest.FirstRateGroup(w) == group {
			out = append(out, name)
		}
	}
	return out
}

// rowRate is what a live source (a SourceBudgetOfGroup row) takes from group, in requests a second, polled as the
// broker polls an idle one: its requests per poll and group as stored, its recency request's group from the kind's
// manifest (manifest.GroupPollRate). A kind the manifest no longer has counts in its stored group alone.
func (k *Kind) rowRate(r store.SourceBudgetOfGroupRow, group string) float64 {
	capD, maxD := time.Duration(r.CapS)*time.Second, time.Duration(r.MaxS)*time.Second
	w, ok := k.Manifest.Watches[r.Kind]
	if !ok {
		if r.RateGroup != group {
			return 0
		}
		return latency.SourcePollRate(int(r.RequestsPerPoll), capD, maxD)
	}
	w.RateGroup, w.RequestsPerPoll = r.RateGroup, int(r.RequestsPerPoll)
	return manifest.GroupPollRate(w, group, capD, maxD)
}

// RequestsPerPoll is the spec's requests per poll (default 1).
func (k *Kind) RequestsPerPoll() int { return max(k.Spec.RequestsPerPoll, 1) }

// WatchKinds holds the watch kinds the gateway can run. It is immutable once built and safe for concurrent use.
type WatchKinds struct {
	kinds map[kindKey]*Kind
	byCon map[conKey][]*Kind
}

type kindKey struct {
	connector string
	major     int
	kind      string
}

type conKey struct {
	connector string
	major     int
}

// NewWatchKinds checks each connector's watch kinds against its manifest's watches section, in both directions
// (every manifest kind has exactly one Go kind of the same name and read op, and the other way round; the read op
// is a read op of the manifest with an item identity whose type is the kind's noun), and builds the registry. A
// mismatch is an error: the gateway must not ask a broker to poll a kind it can't normalise.
func NewWatchKinds(sources ...catalog.Source) (*WatchKinds, error) {
	r := &WatchKinds{kinds: map[kindKey]*Kind{}, byCon: map[conKey][]*Kind{}}
	for i := range sources {
		c, m := sources[i].Connector, &sources[i].Manifest
		impls := map[string]kit.WatchKind{}
		for _, wk := range c.Watches {
			if wk == nil {
				return nil, fmt.Errorf("events: connector %s: a nil watch kind", c.ID)
			}
			name := wk.Spec().Kind
			if _, dup := impls[name]; dup {
				return nil, fmt.Errorf("events: connector %s: watch kind %s registered twice", c.ID, name)
			}
			impls[name] = wk
		}
		if len(impls) != len(m.Watches) {
			return nil, fmt.Errorf("events: connector %s: %d Go watch kinds for %d manifest kinds", c.ID, len(impls), len(m.Watches))
		}
		for name, spec := range m.Watches {
			impl, ok := impls[name]
			if !ok {
				return nil, fmt.Errorf("events: connector %s: manifest watch kind %s has no Go kind", c.ID, name)
			}
			k, err := newKind(c, m, name, spec, impl)
			if err != nil {
				return nil, err
			}
			r.kinds[kindKey{c.ID, c.Major, name}] = k
			r.byCon[conKey{c.ID, c.Major}] = append(r.byCon[conKey{c.ID, c.Major}], k)
		}
		ks := r.byCon[conKey{c.ID, c.Major}]
		sort.Slice(ks, func(i, j int) bool { return ks[i].Name < ks[j].Name })
	}
	return r, nil
}

func newKind(c kit.Connector, m *manifest.Manifest, name string, spec manifest.WatchSpec, impl kit.WatchKind) (*Kind, error) {
	ws := impl.Spec()
	opID, ver, err := catalog.ParseOpRef(spec.Op)
	if err != nil || ver == 0 {
		return nil, fmt.Errorf("events: connector %s: watch kind %s: op %q is not op@version", c.ID, name, spec.Op)
	}
	if ws.Op != spec.Op {
		return nil, fmt.Errorf("events: connector %s: watch kind %s: Go op %q, manifest op %q", c.ID, name, ws.Op, spec.Op)
	}
	var op *manifest.Op
	for i := range m.Ops {
		if m.Ops[i].ID == opID && m.Ops[i].Version == ver {
			op = &m.Ops[i]
		}
	}
	switch {
	case op == nil:
		return nil, fmt.Errorf("events: connector %s: watch kind %s: op %s is not in the manifest", c.ID, name, spec.Op)
	case op.Kind != manifest.KindRead:
		return nil, fmt.Errorf("events: connector %s: watch kind %s: op %s is not a read op", c.ID, name, spec.Op)
	case op.Identity == nil || op.Identity.Type != manifest.ItemType(name):
		return nil, fmt.Errorf("events: connector %s: watch kind %s: op %s has no item identity of type %s", c.ID, name,
			spec.Op, manifest.ItemType(name))
	case ws.Item != "" && ws.Item != op.Identity.Type:
		return nil, fmt.Errorf("events: connector %s: watch kind %s: Go item type %q", c.ID, name, ws.Item)
	}
	if _, err := pointerTokens(op.Identity.List); err != nil {
		return nil, fmt.Errorf("events: connector %s: watch kind %s: %w", c.ID, name, err)
	}
	k := &Kind{Connector: c.ID, Major: c.Major, Name: name, Spec: spec, Impl: impl, Manifest: m, OpID: opID,
		OpVersion: ver, Item: op.Identity.Type, List: op.Identity.List}
	if len(spec.Events) == 0 {
		return nil, fmt.Errorf("events: connector %s: watch kind %s: no event types", c.ID, name)
	}
	for t := range spec.Events {
		if _, ok := k.EventCap(t); !ok {
			return nil, fmt.Errorf("events: connector %s: watch kind %s: event type %s has no valid latency class", c.ID, name, t)
		}
	}
	return k, nil
}

// errNoKind is Kind's answer for a kind the connector major doesn't have.
var errNoKind = errors.New("events: no such watch kind")

// Kind returns a watch kind of a connector major.
func (r *WatchKinds) Kind(connector string, major int, kind string) (*Kind, error) {
	if r == nil {
		return nil, errNoKind
	}
	k, ok := r.kinds[kindKey{connector, major, kind}]
	if !ok {
		return nil, errNoKind
	}
	return k, nil
}

// ruled lists the connectors (id@major) whose service has, or will have, a rule that keeps agents off its API.
func (r *WatchKinds) ruled() []string {
	out := []string{}
	if r == nil {
		return out
	}
	for c, ks := range r.byCon {
		if len(ks) > 0 && ks[0].agentRule() != nil {
			out = append(out, fmt.Sprintf("%s@%d", c.connector, c.major))
		}
	}
	return out
}

// agentRule is the service's rule that keeps agents off its API, from now or a later date on, nil without one. Polls use the API.
func (k *Kind) agentRule() *manifest.ProviderRule {
	return k.Manifest.WillForbid(grant.UseAgent, manifest.WayAPI)
}

// Of lists a connector major's watch kinds, by name.
func (r *WatchKinds) Of(connector string, major int) []*Kind {
	if r == nil {
		return nil
	}
	return r.byCon[conKey{connector, major}]
}
