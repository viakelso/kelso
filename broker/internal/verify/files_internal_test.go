package verify

import (
	"errors"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

func TestFileRoute(t *testing.T) {
	maxb := uint64(10)
	plain := grant.Grant{Act: grant.Action{K: grant.ActionHTTP}}
	file := grant.Grant{Act: grant.Action{K: grant.ActionHTTP, Xfer: grant.XferBody}, Lim: &grant.Limits{MaxB: &maxb}}
	noCap := grant.Grant{Act: grant.Action{K: grant.ActionHTTP, Xfer: grant.XferBody}}
	files := brokerlocal.Ceiling{Files: brokerlocal.TierRead}
	none := brokerlocal.Ceiling{Files: brokerlocal.TierDeny}
	absent := brokerlocal.Ceiling{} // files absent: read
	fr, nr := manifest.Route{File: true}, manifest.Route{}
	code := func(r *refusal) string {
		if r == nil {
			return ""
		}
		return r.code
	}
	tests := []struct {
		name  string
		g     grant.Grant
		rt    manifest.Route
		c     brokerlocal.Ceiling
		proto uint32
		want  string
	}{
		{"plain grant, plain route", plain, nr, none, 0, ""},
		{"xfer on a plain route", file, nr, files, 1, grant.RefusalXferMismatch},
		{"plain grant on a file route", plain, fr, files, 1, grant.RefusalXferMismatch},
		{"file step without maxb", noCap, fr, files, 1, grant.RefusalXferMismatch},
		{"file route outside the files ceiling", file, fr, none, 1, grant.RefusalCeilingDenied},
		{"file step, files absent", file, fr, absent, 1, ""},
		{"file route before the file protocol", file, fr, files, 0, grant.RefusalXferMismatch},
		{"file step", file, fr, files, 1, ""},
	}
	defer func(p uint32) { fileProtocol = p }(fileProtocol)
	for _, tt := range tests {
		fileProtocol = tt.proto
		if got := code(fileRoute(tt.g, tt.rt, tt.c)); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}

// noFileStep: raw.http, raw.graphql and MCP calls are never file steps.
func TestNoFileStep(t *testing.T) {
	maxb := uint64(10)
	if r := noFileStep(grant.Grant{Act: grant.Action{K: grant.ActionHTTP}}); r != nil {
		t.Fatalf("a plain grant: %v", r.code)
	}
	r := noFileStep(grant.Grant{Act: grant.Action{K: grant.ActionHTTP, Xfer: grant.XferBody}, Lim: &grant.Limits{MaxB: &maxb}})
	if r == nil || r.code != grant.RefusalXferMismatch {
		t.Fatalf("a grant with xfer: %v", r)
	}
}

func TestFileFailure(t *testing.T) {
	refused, failed := brokerv1.ExecResult_REFUSED, brokerv1.ExecResult_FAILED
	for _, tt := range []struct {
		code string
		sent bool
		st   brokerv1.ExecResult_Status
		want string
	}{
		{grant.RefusalFenceViolation, false, refused, grant.RefusalFenceViolation},
		{grant.RefusalSSRFBlocked, false, refused, grant.RefusalSSRFBlocked},
		{grant.RefusalRouteMismatch, false, refused, grant.RefusalRouteMismatch},
		{grant.RefusalUseNotPermitted, false, refused, grant.RefusalUseNotPermitted},
		{grant.RefusalStoreUnavailable, false, refused, grant.RefusalStoreUnavailable},
		{grant.RefusalResponseTooLarge, true, refused, grant.RefusalResponseTooLarge},
		{grant.RefusalUpstreamError, false, failed, grant.RefusalUpstreamError}, // no credential, a failed lookup
		{grant.RefusalUpstreamError, true, failed, grant.RefusalUpstreamError},
		{grant.RefusalRedirectRefused, true, failed, grant.RefusalRedirectRefused},
		{grant.RefusalRedirectLimit, true, failed, grant.RefusalRedirectLimit},
		{grant.RefusalStalled, true, failed, grant.RefusalStalled},
		{grant.RefusalCanceled, true, failed, grant.RefusalCanceled},
		{grant.RefusalSSRFBlocked, true, failed, grant.RefusalUpstreamError},
		{"something_else", false, failed, grant.RefusalUpstreamError},
	} {
		if st, code := fileFailure(tt.code, tt.sent); st != tt.st || code != tt.want {
			t.Errorf("%s sent=%v: %s %s, want %s %s", tt.code, tt.sent, st, code, tt.st, tt.want)
		}
	}
}

// An upload that was refused before anything was sent keeps its code and reason, or the caller tries it again for ever. Once
// bytes left, nothing says that it was refused.
func TestUploadFailure(t *testing.T) {
	refused, failed, unknown := brokerv1.ExecResult_REFUSED, brokerv1.ExecResult_FAILED, brokerv1.ExecResult_UNKNOWN_OUTCOME
	const why = "not_authorized_for_consumer"
	for _, tt := range []struct {
		err          error
		verified     bool
		st           brokerv1.ExecResult_Status
		code, detail string
	}{
		{&OutboundError{Code: grant.RefusalUseNotPermitted, Detail: why}, false, refused, grant.RefusalUseNotPermitted, why},
		{&OutboundError{Code: grant.RefusalCredentialMissing}, false, refused, grant.RefusalCredentialMissing, ""},
		{&OutboundError{Code: grant.RefusalFenceViolation}, false, refused, grant.RefusalFenceViolation, ""},
		{&OutboundError{Code: grant.RefusalUpstreamError}, false, failed, grant.RefusalUpstreamError, ""},
		{&OutboundError{Code: grant.RefusalUseNotPermitted, Detail: why, Sent: true}, true, unknown, grant.RefusalUpstreamError, ""},
		{&OutboundError{Code: grant.RefusalUpstreamError, Sent: true}, false, failed, grant.RefusalUpstreamError, ""},
		{errors.New("anything"), true, unknown, grant.RefusalUpstreamError, ""},
	} {
		var f brokerv1.ExecResult
		if uploadFailure(&f, tt.err, tt.verified); f.GetStatus() != tt.st || f.GetRefusal() != tt.code || f.GetRefusalDetail() != tt.detail {
			t.Errorf("%v, verified %v: %v", tt.err, tt.verified, &f)
		}
	}
}
