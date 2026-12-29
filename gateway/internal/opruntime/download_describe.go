package opruntime

import (
	"encoding/json"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/pkg/manifest"
)

// The metadata step in Describe (25 Per connector: "the metadata step runs twice"). A download op's descriptor carries
// op.transfer and file: the delivery the caller asked for and what the metadata step declared (class and size, and for
// the gateway the declared type and the file route's bound path parameters). Describe runs the op's code with a Ctx
// whose declared reads go out with purpose lookup, each decided by policy as the requester's own read and sent under
// its own grant, as for a canonicaliser, and whose kit.Download only records the metadata and the file step's request:
// no file step reaches a broker, no memory budget is reserved and no handle is created. The op's binding check runs on
// the lookup answer, so a file outside the target refuses the call here (file_not_in_target) before any decision. A
// failed or held metadata read refuses it with target_unresolved, as any failed lookup does.
//
// Without Config.Files only op.transfer and file.deliver are set: download ops then answer deliver metadata only, and
// the metadata step runs in Run alone.

// describedFile is what a Describe pass of a download op recorded.
type describedFile struct {
	meta kit.FileMeta
	bind map[string]string
	done bool
}

// fileDescribeCtx is the Ctx of a download op's Describe pass: a describeCtx (Do sends nothing, declared reads go
// out with purpose lookup) that records the file step instead of running it.
type fileDescribeCtx struct {
	*describeCtx
	m   *manifest.Manifest
	op  manifest.Op
	got *describedFile
}

var _ kit.Downloader = (*fileDescribeCtx)(nil)

// Download implements kit.Downloader: it checks the request is the op's file route and records the metadata and
// the route's bound path parameters. It answers deliver metadata; nothing is fetched.
func (c *fileDescribeCtx) Download(req *kit.Request, meta kit.FileMeta) (*kit.Delivery, error) {
	if c.got.done {
		return nil, kelso.New(problem.Internal, "kit.Download called twice in one op run")
	}
	if req == nil {
		return nil, kelso.New(problem.Internal, "kit.Download without a request")
	}
	if err := meta.Validate(); err != nil {
		return nil, err
	}
	p, err := kit.Prepare(c.op, c.m.Headers, c.m.Limits, req)
	if err != nil {
		return nil, err
	}
	if !p.Route.File {
		return nil, kelso.New(problem.Internal, "kit.Download with a request that is not the op's file route")
	}
	c.got.meta, c.got.bind, c.got.done = meta, boundParams(c.op.Bind, req.PathParams), true
	return &kit.Delivery{Result: kit.FileResult{File: meta.Info(), Content: kit.FileContent{Deliver: kit.DeliverMetadata}}}, nil
}

// describeFile fills a download op's descriptor (see the comment at the top of this file). dc is Describe's Ctx;
// its reader counts the metadata step's reads with the canonicalisers'.
func (r *Runtime) describeFile(dc *describeCtx, e catalog.Entry, op kit.AnyOp, input json.RawMessage, d *core.Descriptor) error {
	if !manifest.IsDownload(e.Op) {
		return nil
	}
	ref := *d.Op
	ref.Transfer = core.TransferDownload
	d.Op = &ref
	mode, err := deliverOf(input)
	if err != nil {
		return err
	}
	d.File = &core.FileDescriptor{Deliver: mode}
	if r.cfg.Files == nil || PreDecision(dc.Context) { // a pre-decision decides without the metadata step
		return nil
	}
	got := &describedFile{}
	fc := &fileDescribeCtx{describeCtx: dc, m: e.Manifest, op: e.Op, got: got}
	if r.cfg.DownloadReads != nil { // The metadata step's reads are decided by the download pre-decision
		dc.rd.pre = input
	}
	_, err = op.Invoke(fc, input)
	dc.rd.pre = nil
	if kelso.CodeOf(err) == problem.WithheldByFilter {
		return err // an item the filter withholds (download_reads.go): said as such, not as a failed lookup
	}
	if dc.rd.failed() {
		return errLookupFailed(dc.rd.failure())
	}
	if err != nil {
		return ErrorFor(err)
	}
	if !got.done {
		return kelso.New(problem.Internal, "the download op ran no file step")
	}
	typ := kit.NormalizeMediaType(got.meta.Type)
	d.File.Type = typ
	d.File.Class = policy.FileClassOf(policy.FileFamily(typ))
	if got.meta.Size >= 0 {
		s := got.meta.Size
		d.File.Size = &s
	}
	d.File.Bind, d.File.Name = got.bind, got.meta.Name
	return nil
}

// fileTarget is a download result's target (kit.FileResult.Target): a copy of the descriptor's canonical targets,
// nil when there are none.
func fileTarget(t map[string][]string) map[string][]string {
	if len(t) == 0 {
		return nil
	}
	out := make(map[string][]string, len(t))
	for k, v := range t {
		out[k] = append([]string(nil), v...)
	}
	return out
}
