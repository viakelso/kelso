package opruntime_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/opruntime"
)

// The metadata step in Describe: the descriptor of a download op carries op.transfer and the file's delivery, class,
// size, declared type and bound route parameters; Describe sends the metadata read and nothing else.

func (e *dlEnv) describe(t *testing.T, deliver string) (core.Descriptor, error) {
	t.Helper()
	ctx := core.WithCall(context.Background(), "call_dl")
	def, op, err := e.cat.Resolve(ctx, reader, "demo", "demo.file.download", 0)
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := e.rt.Describe(ctx, reader, def, op, dlInput(deliver))
	return d, err
}

func TestDescribeDownloadFile(t *testing.T) {
	for _, tc := range []struct {
		deliver, typ, class string
		size                int64
	}{
		{"metadata", "text/plain", "text", 5},
		{"handle", "application/pdf", "binary", 482113},
		{"inline", "", "binary", -1},
		{"handle", "Text/CSV; charset=utf-8", "text", 9},
	} {
		e := newDLEnv(t, dlOpts{})
		e.info.Type, e.info.Size = tc.typ, tc.size
		d, err := e.describe(t, tc.deliver)
		if err != nil {
			t.Fatal(err)
		}
		f := d.File
		if d.Op.Transfer != "download" || f == nil || f.Deliver != tc.deliver || f.Class != tc.class ||
			f.Bind["id"] != "F1" || len(f.Bind) != 1 {
			t.Fatalf("%+v: descriptor %+v %+v", tc, d.Op, f)
		}
		if (tc.size < 0) != (f.Size == nil) || f.Size != nil && *f.Size != tc.size {
			t.Fatalf("%+v: size %v", tc, f.Size)
		}
		if e.streams.sent() != 0 || len(e.handles.specs) != 0 || e.budget.Used() != 0 {
			t.Fatalf("%+v: Describe ran a file step, made a handle or reserved memory", tc)
		}
		if len(e.router.Requests) != 1 {
			t.Fatalf("%+v: metadata reads %d, want 1", tc, len(e.router.Requests))
		}
	}
}

// A file outside the target refuses the call in Describe, before any decision, naming the target field.
func TestDescribeDownloadBinding(t *testing.T) {
	e := newDLEnv(t, dlOpts{})
	e.info.Project = "P2"
	_, err := e.describe(t, "handle")
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.FileNotInTarget {
		t.Fatalf("got %v", err)
	}
}

// A failed metadata read refuses Describe with target_unresolved.
func TestDescribeDownloadFailedRead(t *testing.T) {
	e := newDLEnv(t, dlOpts{})
	e.router.Func = func(core.ExecRequest) (core.ExecResult, error) { return core.ExecResult{}, errors.New("down") }
	if _, err := e.describe(t, "handle"); kelso.CodeOf(err) != problem.TargetUnresolved {
		t.Fatalf("got %v", err)
	}
}

// Without Config.Files only op.transfer and the delivery are set, and nothing is read.
func TestDescribeDownloadWithoutFiles(t *testing.T) {
	e := newDLEnv(t, dlOpts{noFiles: true})
	d, err := e.describe(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if d.Op.Transfer != "download" || d.File == nil || d.File.Deliver != "metadata" || d.File.Class != "" ||
		len(e.router.Requests) != 0 {
		t.Fatalf("descriptor %+v %+v", d.Op, d.File)
	}
}

// A download's metadata read holding an item the content filter withholds (an auth_mail message) is
// withheld_by_filter, in Describe and therefore before any decision or file step; other reads pass.
func TestDownloadItemClassRefused(t *testing.T) {
	for _, refuse := range []bool{false, true} {
		var seen []string
		items := opruntime.FileItemScreenFunc(func(_ context.Context, _ core.Principal, con core.ConnectionID, op string,
			v int, out json.RawMessage) error {
			seen = append(seen, string(con)+" "+op)
			if refuse {
				return kelso.New(problem.WithheldByFilter, "item class auth_mail")
			}
			return nil
		})
		e := newDLEnv(t, dlOpts{fileItems: items})
		_, err := e.describe(t, "handle")
		if len(seen) != 1 || seen[0] != "con_demo demo.file.info" {
			t.Fatalf("item screen saw %v", seen)
		}
		if refuse != (kelso.CodeOf(err) == problem.WithheldByFilter) || !refuse && err != nil {
			t.Fatalf("refuse %v: %v", refuse, err)
		}
		if e.streams.sent() != 0 || len(e.handles.specs) != 0 {
			t.Fatal("a file step or a handle")
		}
	}
}

// A download result carries the call's canonical targets (kit.FileResult.Target), whatever the delivery, so data
// rules scoped by channel or project apply to its content.
func TestDownloadResultTarget(t *testing.T) {
	for _, deliver := range []string{"metadata", "inline", "handle"} {
		e := newDLEnv(t, dlOpts{})
		res, err := e.call(t, core.WithCall(context.Background(), "call_dl"), dlInput(deliver), "")
		if err != nil {
			t.Fatal(err)
		}
		if got := res.Target["project"]; len(got) != 1 || got[0] != "P1" || res.Target["id"][0] != "F1" {
			t.Fatalf("%s: target %v", deliver, res.Target)
		}
	}
}

// The catalog marks a download op (op.transfer, and CatalogOp.transfer in GET /v1/catalog); other ops are unmarked.
func TestCatalogTransfer(t *testing.T) {
	e := newDLEnv(t, dlOpts{})
	for op, want := range map[string]string{"demo.file.download": core.TransferDownload, "demo.file.info": ""} {
		def, _, err := e.cat.Resolve(context.Background(), reader, "demo", op, 0)
		if err != nil || def.Op.Transfer != want {
			t.Fatalf("%s: %q %v", op, def.Op.Transfer, err)
		}
	}
}

// A metadata read whose op code turns the service's answer into a typed refusal (the file is too large to download)
// refuses the download with that refusal, in Describe as in a call of the read op, not with target_unresolved.
func TestDescribeDownloadTypedRefusal(t *testing.T) {
	for _, items := range []bool{false, true} {
		o := dlOpts{}
		if items { // the metadata step as a declared op read (kit.ReadOp), as telegram.file.download makes it
			o.fileItems = opruntime.FileItemScreenFunc(func(context.Context, core.Principal, core.ConnectionID, string, int,
				json.RawMessage) error {
				return nil
			})
		}
		e := newDLEnv(t, o)
		e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
			b := []byte(`{"error":"too big"}`)
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
				Http: &brokerv1.HttpResponse{Status: 400, BodySize: uint64(len(b))}}, Body: b}, nil
		}
		_, err := e.describe(t, "inline")
		want := problem.FileTooLarge
		if !items { // a raw kit.Read decodes the 400 itself: the read failed, the lookup is unresolved
			want = problem.TargetUnresolved
		}
		if kelso.CodeOf(err) != want {
			t.Fatalf("op read %v: got %v, want %s", items, err, want)
		}
	}
}
