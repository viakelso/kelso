package catalog

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"slices"
	"sort"
	"strings"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/grant/jcs"
	"viakelso.com/kelso/pkg/manifest"
)

// Registry holds the connectors the gateway can run: per (connector id, major), the manifest the gateway was
// built with and the Go op of every manifest op. It is immutable once built and safe for concurrent use.
type Registry struct {
	entries map[regKey]*regEntry
}

type regKey struct {
	id    string
	major int
}

type regEntry struct {
	manifest manifest.Manifest
	digest   [32]byte
	ops      []*regOp // sorted by id, version
	router   *manifest.Router
	trust    *kit.AuthorTrust // kit.Connector.Trust; nil: the connector reports no permissions
}

type regOp struct {
	mop  manifest.Op
	impl kit.AnyOp
	def  core.OpDef // without Connection
	// rawAnswers is Entry.RawAnswersWith.
	rawAnswers *core.OpRef
}

// Source is one connector to register: its Go side and the manifest it runs against, with the digest of the
// manifest bytes (api/manifests.Manifest.Digest).
type Source struct {
	Connector kit.Connector
	Manifest  manifest.Manifest
	Digest    [32]byte
	// Messages are the connector's message catalogs (api/manifests.Messages), keyed by locale: each op's label and
	// description for people (09 Labels for people). Optional; when given they must pass manifest.LintMessages, so
	// a shared label never joins ops that act differently. Without them an op is shown by its title.
	Messages map[string]manifest.Messages
}

// NewRegistry checks each connector against its manifest (kit.CheckConnector: every manifest op has exactly one
// Go op of the same id and version and the other way round) and builds the registry. A mismatch is an error: the
// gateway must not start with an op the broker would refuse or a Go op without a manifest entry.
func NewRegistry(sources ...Source) (*Registry, error) {
	r := &Registry{entries: map[regKey]*regEntry{}}
	for _, s := range sources {
		c, m := s.Connector, s.Manifest
		if c.ID == "" || c.ID != m.ID {
			return nil, registryErr("connector %q runs against manifest %q", c.ID, m.ID)
		}
		// kelso's own id and op prefix are reserved (manifest lint refuses them too): no connector may claim an op
		// the gateway runs itself (core.InternalOpPrefix), whatever manifest it ships.
		if c.ID == manifest.ReservedID {
			return nil, registryErr("connector id %q is reserved for kelso's internal ops", c.ID)
		}
		for _, mop := range m.Ops {
			if strings.HasPrefix(mop.ID, core.InternalOpPrefix) {
				return nil, registryErr("connector %s: op %s uses kelso's reserved prefix", c.ID, mop.ID)
			}
		}
		k := regKey{c.ID, c.Major}
		if _, dup := r.entries[k]; dup {
			return nil, registryErr("connector %s v%d registered twice", c.ID, c.Major)
		}
		if problems := kit.CheckConnector(c, m); len(problems) > 0 {
			return nil, registryErr("connector %s v%d: %s", c.ID, c.Major, problems[0])
		}
		if s.Messages != nil {
			if fs := manifest.LintMessages(m, s.Messages); len(fs) > 0 {
				return nil, registryErr("connector %s v%d: messages: %s", c.ID, c.Major, fs[0])
			}
		}
		// A manifest whose routes don't compile has no raw requests (Router); its ops are still checked.
		rt, _ := manifest.NewRouter(m)
		e := &regEntry{manifest: m, digest: s.Digest, router: rt, trust: c.Trust}
		impls := map[string]kit.AnyOp{}
		for _, op := range c.Ops {
			d := op.Definition()
			impls[manifest.OpRef(manifest.Op{ID: d.ID, Version: d.Version})] = op
		}
		for _, mop := range m.Ops {
			impl, ok := impls[manifest.OpRef(mop)]
			if !ok {
				return nil, registryErr("connector %s: manifest op %s has no Go op", c.ID, manifest.OpRef(mop))
			}
			def, err := opDef(m, mop, impl.Definition())
			if err != nil {
				return nil, err
			}
			for loc, cat := range s.Messages {
				if msg, ok := cat[mop.ID]; ok {
					if def.Labels == nil {
						def.Labels = map[string]manifest.OpMessage{}
					}
					def.Labels[loc] = msg
				}
			}
			e.ops = append(e.ops, &regOp{mop: mop, impl: impl, def: def})
		}
		sort.Slice(e.ops, func(i, j int) bool {
			if e.ops[i].mop.ID != e.ops[j].mop.ID {
				return e.ops[i].mop.ID < e.ops[j].mop.ID
			}
			return e.ops[i].mop.Version < e.ops[j].mop.Version
		})
		for _, o := range e.ops {
			if a := o.mop.AnswersWith; a != nil {
				if o.def.AnswersWith = e.newest(a.Op); o.def.AnswersWith == nil {
					return nil, registryErr("op %s: answers_with names no op", o.mop.ID)
				}
			}
			if id := o.mop.RawAnswersWith; id != "" {
				if o.rawAnswers = e.newest(id); o.rawAnswers == nil {
					return nil, registryErr("op %s: raw_answers_with names no op", o.mop.ID)
				}
			}
		}
		r.entries[k] = e
	}
	return r, nil
}

// newest is the newest version of the op id, as the policy decides it, once ops is sorted.
func (e *regEntry) newest(id string) *core.OpRef {
	for _, o := range slices.Backward(e.ops) {
		if o.mop.ID == id {
			return &o.def.Op
		}
	}
	return nil
}

func opDef(m manifest.Manifest, mop manifest.Op, d kit.Definition) (core.OpDef, error) {
	wire := mop.Wire
	if wire == "" {
		wire = manifest.WireMulti
	}
	effects := append([]string{}, mop.Effects...)
	flow := append([]string{}, mop.Flow...)
	def := core.OpDef{
		Op: core.OpRef{ID: mop.ID, Version: mop.Version, Kind: mop.Kind, Risk: mop.Risk, Effects: effects,
			Flow: flow, Wire: wire, Explicit: mop.Explicit},
		Title: d.Title, Summary: d.Summary, InputSchema: d.InputSchema, OutputSchema: d.OutputSchema,
		Bind: append([]string(nil), mop.Bind...), Idempotency: mop.Idempotency, Locks: slices.Clone(mop.Locks),
		Paths: slices.Clone(mop.Routes), LongRead: mop.LongRead, Scopes: slices.Clone(mop.Scopes),
		TiedHistory: m.TiedHistory(mop),
	}
	if mop.Keep != nil {
		k := *mop.Keep
		k.Input = slices.Clone(k.Input)
		def.Keep = &k
	}
	if a := mop.AnswersWith; a != nil {
		def.KeepAnswer = slices.Clone(a.Keep) // AnswersWith: New, which has every op
	}
	def.Ends = m.Ends(mop.ID)
	def.Browser = m.BrowserRole(mop.ID)
	if k, ok := m.RenewKeep(mop.Unkeep); ok {
		def.Unkeep, def.UnkeepField = mop.Unkeep, k.ID
		for _, f := range mop.Bind {
			if f != k.ID && slices.Contains(k.Input, f) {
				def.UnkeepMatch = append(def.UnkeepMatch, f)
			}
		}
	}
	if manifest.IsDownload(mop) {
		def.Op.Transfer = core.TransferDownload // op.transfer, and the catalog's transfer
	}
	if manifest.IsUpload(mop) {
		def.Op.Transfer = core.TransferUpload // op.transfer, and the catalog's transfer
		// A GraphQL route's documents are writes of their own (Linear: fileUpload, then attachmentCreate).
		def.Routes = manifest.UploadWrites(mop)
	}
	if n := manifest.MailWrites(mop); n > 0 {
		// A mail write sends several verbs (send: submit, then append to the sent folder), each at most once.
		def.Routes, def.PerVerb = n, true
	}
	// The op hash covers what a client relies on: the manifest entry and the schemas (09: definition_changed).
	doc, err := json.Marshal(map[string]any{
		"connector": m.ID, "op": mop, "title": d.Title, "summary": d.Summary,
		"input_schema": rawOrNull(d.InputSchema), "output_schema": rawOrNull(d.OutputSchema),
	})
	if err != nil {
		return core.OpDef{}, registryErr("op %s: %v", mop.ID, err)
	}
	canon, err := jcs.Canonicalize(doc)
	if err != nil {
		return core.OpDef{}, registryErr("op %s: %v", mop.ID, err)
	}
	h := sha256.Sum256(canon)
	def.Hash = base64.RawURLEncoding.EncodeToString(h[:])
	return def, nil
}

func rawOrNull(b json.RawMessage) json.RawMessage {
	if len(b) == 0 {
		return json.RawMessage("null")
	}
	return b
}

func (r *Registry) lookup(id string, major int) (*regEntry, bool) {
	if r == nil {
		return nil, false
	}
	e, ok := r.entries[regKey{id, major}]
	return e, ok
}

// op returns an op by id and version; version 0 picks the newest.
func (e *regEntry) op(id string, version int) (*regOp, bool) {
	var best *regOp
	for _, o := range e.ops {
		if o.mop.ID != id {
			continue
		}
		if version != 0 && o.mop.Version == version {
			return o, true
		}
		if version == 0 && (best == nil || o.mop.Version > best.mop.Version) {
			best = o
		}
	}
	return best, best != nil
}

// Has reports whether the gateway knows a connector, in any major.
func (r *Registry) Has(connector string) bool {
	if r == nil {
		return false
	}
	for k := range r.entries {
		if k.id == connector {
			return true
		}
	}
	return false
}

// Entry is everything the op runtime and the pipeline need about one op of one connector major.
type Entry struct {
	Manifest *manifest.Manifest // shared; read only
	Digest   [32]byte
	Op       manifest.Op
	Impl     kit.AnyOp
	// AnswersWith is the op's core.OpDef.AnswersWith.
	AnswersWith *core.OpRef
	// RawAnswersWith is the read op that manifest raw_answers_with names, nil for none.
	RawAnswersWith *core.OpRef
}

// Op returns the registry entry of an op; version 0 picks the newest.
func (r *Registry) Op(connector string, major int, opID string, version int) (Entry, bool) {
	e, ok := r.lookup(connector, major)
	if !ok {
		return Entry{}, false
	}
	o, ok := e.op(opID, version)
	if !ok {
		return Entry{}, false
	}
	return Entry{Manifest: &e.manifest, Digest: e.digest, Op: o.mop, Impl: o.impl,
		AnswersWith: o.def.AnswersWith, RawAnswersWith: o.rawAnswers}, true
}

// Manifest returns the manifest of a connector major.
func (r *Registry) Manifest(connector string, major int) (*manifest.Manifest, bool) {
	e, ok := r.lookup(connector, major)
	if !ok {
		return nil, false
	}
	return &e.manifest, true
}

// Trust returns how a connector major looks up an author's permission on an item's container (kit.AuthorTrust, 10
// Source trust); false when it reports none.
func (r *Registry) Trust(connector string, major int) (*kit.AuthorTrust, bool) {
	e, ok := r.lookup(connector, major)
	if !ok || e.trust == nil {
		return nil, false
	}
	return e.trust, true
}

// Router returns the compiled routes of a connector major, for raw requests.
func (r *Registry) Router(connector string, major int) (*manifest.Router, bool) {
	e, ok := r.lookup(connector, major)
	if !ok || e.router == nil {
		return nil, false
	}
	return e.router, true
}

// Connector is one registered connector major, as listConnectors shows it.
type Connector struct {
	ID      string
	Major   int
	Version string
	Title   string
	Digest  [32]byte
	Ops     []core.OpDef // without connection
}

// Connectors lists the registered connectors, sorted by id and major.
func (r *Registry) Connectors() []Connector {
	if r == nil {
		return nil
	}
	out := make([]Connector, 0, len(r.entries))
	for k, e := range r.entries {
		c := Connector{ID: k.id, Major: k.major, Version: e.manifest.Version, Title: e.manifest.Title, Digest: e.digest}
		for _, o := range e.ops {
			c.Ops = append(c.Ops, o.def)
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return out[i].Major < out[j].Major
	})
	return out
}
