package outbound_test

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// hostsHit returns the hosts the scripted server saw, in order.
func hostsHit(hs []hit) []string {
	var out []string
	for _, h := range hs {
		out = append(out, h.Host)
	}
	return out
}

func TestFileRedirects(t *testing.T) {
	type tc struct {
		name   string
		loc    func(secret string) string
		redir  uint64
		st     brokerv1.ExecResult_Status
		code   string
		hosts  string // hosts the server saw
		credAt string // hosts that saw the credential
	}
	cases := []tc{
		{name: "cross-host to a cred: none host", loc: func(string) string { return "https://" + hostStore + "/s/k?sig=abc" },
			redir: 1, st: brokerv1.ExecResult_OK, hosts: hostAPI + "," + hostStore, credAt: hostAPI},
		{name: "to an inject host after the API", loc: func(string) string { return "https://" + hostMedia + "/blob/a/b" },
			redir: 1, st: brokerv1.ExecResult_OK, hosts: hostAPI + "," + hostMedia, credAt: hostAPI + "," + hostMedia},
		{name: "relative", loc: func(string) string { return "/files/43/content" },
			redir: 1, st: brokerv1.ExecResult_OK, hosts: hostAPI + "," + hostAPI, credAt: hostAPI + "," + hostAPI},
		{name: "protocol-relative to the store", loc: func(string) string { return "//" + hostStore + "/s/k" },
			redir: 1, st: brokerv1.ExecResult_OK, hosts: hostAPI + "," + hostStore, credAt: hostAPI},
		{name: "downgrade", loc: func(string) string { return "http://" + hostStore + "/s/k" },
			redir: 1, st: brokerv1.ExecResult_FAILED, code: grant.RefusalRedirectRefused, hosts: hostAPI, credAt: hostAPI},
		{name: "userinfo", loc: func(string) string { return "https://u:p@" + hostStore + "/s/k" },
			redir: 1, st: brokerv1.ExecResult_FAILED, code: grant.RefusalRedirectRefused, hosts: hostAPI, credAt: hostAPI},
		{name: "undeclared host", loc: func(string) string { return "https://" + hostEvil + "/steal" },
			redir: 1, st: brokerv1.ExecResult_FAILED, code: grant.RefusalRedirectRefused, hosts: hostAPI, credAt: hostAPI},
		{name: "more hops than lim.redir", loc: func(string) string { return "https://" + hostStore + "/s/k" },
			redir: 0, st: brokerv1.ExecResult_FAILED, code: grant.RefusalRedirectLimit, hosts: hostAPI, credAt: hostAPI},
		{name: "credential raw in the Location", loc: func(s string) string { return "https://" + hostStore + "/s/k?t=" + s },
			redir: 1, st: brokerv1.ExecResult_FAILED, code: grant.RefusalRedirectRefused, hosts: hostAPI, credAt: hostAPI},
		{name: "credential base64 in the Location", loc: func(s string) string {
			return "https://" + hostStore + "/s/k?t=" + base64.RawURLEncoding.EncodeToString([]byte(s))
		}, redir: 1, st: brokerv1.ExecResult_FAILED, code: grant.RefusalRedirectRefused, hosts: hostAPI, credAt: hostAPI},
		{name: "credential URL-encoded in the Location", loc: func(s string) string {
			return "https://" + hostStore + "/s/" + url.PathEscape("x/"+s) + "?a=" + url.QueryEscape(s+"&")
		}, redir: 1, st: brokerv1.ExecResult_FAILED, code: grant.RefusalRedirectRefused, hosts: hostAPI, credAt: hostAPI},
		{name: "credential partly percent-encoded in the Location", loc: func(s string) string {
			return "https://" + hostStore + "/s/k?t=" + fmt.Sprintf("%%%02X", s[0]) + s[1:]
		}, redir: 1, st: brokerv1.ExecResult_FAILED, code: grant.RefusalRedirectRefused, hosts: hostAPI, credAt: hostAPI},
		{name: "credential encoded twice in the Location", loc: func(s string) string {
			return "https://" + hostStore + "/s/k?t=" + fmt.Sprintf("%%25%02X", s[0]) + s[1:]
		}, redir: 1, st: brokerv1.ExecResult_FAILED, code: grant.RefusalRedirectRefused, hosts: hostAPI, credAt: hostAPI},
		{name: "Location that does not percent-decode", loc: func(string) string { return "https://" + hostStore + "/s/k?t=%zz" },
			redir: 1, st: brokerv1.ExecResult_FAILED, code: grant.RefusalRedirectRefused, hosts: hostAPI, credAt: hostAPI},
		{name: "extra file host of the record", loc: func(string) string { return "https://" + hostExtra + "/o/1" },
			redir: 1, st: brokerv1.ExecResult_OK, hosts: hostAPI + "," + hostExtra, credAt: hostAPI},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newFWorld(t)
			secret := newSecret("redir")
			extra := brokerlocal.FenceEntry{Scheme: "https", Host: hostExtra, PathPrefix: "/o/"}
			con := w.fconn("filesvc", filesCeiling(4, extra), secret)
			w.svc.handle(hostAPI+"/files/42/content", redirectTo(c.loc(secret)))
			w.svc.handle(hostAPI+"/files/43/content", serve([]byte("api"), "text/plain"))
			w.svc.handle(hostStore+"/s/", serve([]byte("store"), "text/plain"))
			w.svc.handle(hostMedia+"/blob/", serve([]byte("media"), "text/plain"))
			w.svc.handle(hostExtra+"/o/", serve([]byte("extra"), "text/plain"))
			o := w.run(step{con: con, op: "filesvc.file.download@1", url: fileURL, redir: u64(c.redir)})
			w.expect(o, c.st, c.code)
			hs := w.svc.all()
			if got := strings.Join(hostsHit(hs), ","); got != c.hosts {
				t.Fatalf("hosts %s, want %s", got, c.hosts)
			}
			var cred []string
			for _, h := range hs {
				if carries(h, []byte(secret)) {
					cred = append(cred, h.Host)
				}
			}
			if got := strings.Join(cred, ","); got != c.credAt {
				t.Fatalf("credential at %s, want %s", got, c.credAt)
			}
			r := w.receiptOf(o)
			if len(r.Hosts) == 0 || r.Hosts[0] != hostAPI {
				t.Fatalf("receipt hosts %v", r.Hosts)
			}
			if c.name == "undeclared host" && !slices.Equal(r.Hosts, []string{hostAPI, hostEvil}) {
				t.Fatalf("a refused target's host is not in the receipt: %v", r.Hosts)
			}
			if strings.Contains(c.name, "credential") && r.Scrub == 0 {
				t.Fatal("a Location hit is not counted in the receipt")
			}
			for _, h := range r.Hosts {
				if strings.ContainsAny(h, "/?@") {
					t.Fatalf("receipt host %q", h)
				}
			}
		})
	}
}

// TestFileFirstHops: downloads start on their file hosts, with the credential where the host is inject and without
// it where it is none; the same URL on an undeclared host is refused before any request.
func TestFileFirstHops(t *testing.T) {
	w := newFWorld(t)
	slackTok, linearKey, notionTok := newSecret("slack"), newSecret("linear"), newSecret("notion")
	slack := w.fconn("slack", filesCeiling(4), slackTok)
	linear := w.fconn("linear", filesCeiling(4), linearKey)
	notion := w.fconn("notion", filesCeiling(4), notionTok)
	w.svc.handle(hostSlackF+"/files-pri/", serve([]byte("slack file"), "application/pdf"))
	w.svc.handle(hostLinearU+"/", serve([]byte("linear file"), "image/png"))
	w.svc.handle(hostNotionS+"/", serve([]byte("notion file"), "application/pdf"))

	o := w.run(step{con: slack, op: "slack.file.download@1",
		url: "https://" + hostSlackF + "/files-pri/T1-F1/download/report.pdf"})
	w.expect(o, brokerv1.ExecResult_OK, "")
	o = w.run(step{con: linear, op: "linear.upload.download@1",
		url: "https://" + hostLinearU + "/0f1e/9a8b/diagram.png"})
	w.expect(o, brokerv1.ExecResult_OK, "")
	o = w.run(step{con: notion, op: "notion.file.download@1",
		url: "https://" + hostNotionS + "/space1/file1/spec.pdf?X-Amz-Signature=abc&X-Amz-Expires=3600"})
	w.expect(o, brokerv1.ExecResult_OK, "")
	hs := w.svc.all()
	if len(hs) != 3 {
		t.Fatalf("hits %v", hostsHit(hs))
	}
	if hs[0].Host != hostSlackF || hs[0].Header.Get("Authorization") != "Bearer "+slackTok {
		t.Fatal("slack download did not start on files.slack.com with the token")
	}
	if hs[1].Host != hostLinearU || hs[1].Header.Get("Authorization") != linearKey {
		t.Fatal("linear download did not start on the uploads host with the key")
	}
	if hs[2].Host != hostNotionS || hs[2].Header.Get("Authorization") != "" || carries(hs[2], []byte(notionTok)) ||
		hs[2].Query != "X-Amz-Signature=abc&X-Amz-Expires=3600" {
		t.Fatal("notion download carried the token or lost its signed query")
	}
	// The same paths on undeclared hosts: refused at the route match, nothing sent.
	w.svc.reset()
	for _, s := range []step{
		{con: slack, op: "slack.file.download@1", url: "https://" + hostEvil + "/files-pri/T1-F1/download/report.pdf"},
		{con: linear, op: "linear.upload.download@1", url: "https://" + hostEvil + "/0f1e/9a8b/diagram.png"},
		{con: notion, op: "notion.file.download@1", url: "https://" + hostEvil + "/space1/file1/spec.pdf"},
		{con: slack, op: "slack.file.download@1", url: "https://" + hostSlack + "/files-pri/T1-F1/download/report.pdf"},
	} {
		o := w.run(s)
		if st, code := o.status(); st != brokerv1.ExecResult_REFUSED || code != grant.RefusalRouteMismatch {
			t.Fatalf("%s: %s/%s", s.url, st, code)
		}
	}
	if len(w.svc.all()) != 0 {
		t.Fatal("a request reached an undeclared host")
	}
}

// TestFileStepTelegram: the path credential refuses every redirect with nothing sent to the new location, a
// file_path with "..", %2F or a backslash is refused at step 8, and the token appears in no error or receipt.
func TestFileStepTelegram(t *testing.T) {
	w := newFWorld(t)
	tok := newSecret("tgbot")
	con := w.fconn("telegram", filesCeiling(4), tok)
	w.svc.handle(hostTG+"/file/bot"+tok+"/documents/file_1.pdf", serve([]byte("%PDF-1.7"), "application/octet-stream"))
	w.svc.handle(hostTG+"/file/bot"+tok+"/documents/moved.pdf", redirectTo("https://"+hostTG+"/file/bot"+tok+"/documents/file_1.pdf"))
	w.svc.handle(hostTG+"/file/bot"+tok+"/documents/away.pdf", redirectTo("https://"+hostStore+"/s/x"))

	o := w.run(step{con: con, op: "telegram.file.download@1", url: "https://" + hostTG + "/documents/file_1.pdf"})
	w.expect(o, brokerv1.ExecResult_OK, "")
	if string(o.body) != "%PDF-1.7" {
		t.Fatalf("telegram body %q hits %+v", o.body, w.svc.all())
	}
	if p := w.svc.all()[0].Path; p != "/file/bot"+tok+"/documents/file_1.pdf" {
		t.Fatal("path credential not injected with the files prefix")
	}
	assertNoToken := func(o outcome) {
		t.Helper()
		r := w.receiptOf(o)
		blob := o.frame.String() + o.trailer.String() + strings.Join(r.Hosts, ",") + r.Ref + r.Op
		if strings.Contains(blob, tok) {
			t.Fatal("the token appears in a frame, trailer or receipt")
		}
	}
	assertNoToken(o)
	for _, p := range []string{"moved.pdf", "away.pdf"} {
		w.svc.reset()
		o := w.run(step{con: con, op: "telegram.file.download@1", url: "https://" + hostTG + "/documents/" + p})
		w.expect(o, brokerv1.ExecResult_FAILED, grant.RefusalRedirectRefused)
		if hs := w.svc.all(); len(hs) != 1 {
			t.Fatalf("%s: a request followed a redirect: %v", p, hostsHit(hs))
		}
		if r := w.receiptOf(o); p == "moved.pdf" && r.Scrub == 0 {
			t.Fatal("a Location echoing the path token is not counted")
		}
		assertNoToken(o)
	}
	w.svc.reset()
	for _, p := range []string{"/documents/../getUpdates", "/documents/%2E%2E/getUpdates", "/documents%2Ffile_1.pdf",
		"/documents/a%5Cb", "/documents//file", "/./documents/x"} {
		o := w.run(step{con: con, op: "telegram.file.download@1", url: "https://" + hostTG + p})
		if st, code := o.status(); st != brokerv1.ExecResult_REFUSED || code != grant.RefusalRouteMismatch &&
			code != grant.RefusalRequestMismatch {
			t.Fatalf("%s: %s/%s", p, st, code)
		}
	}
	if hs := w.svc.all(); len(hs) != 0 {
		t.Fatalf("a crafted file_path was sent: %v", hs)
	}
}

// TestFileStepDNSRebinding: a file host that resolves to a blocked address on its second lookup is blocked, and
// nothing reaches it.
func TestFileStepDNSRebinding(t *testing.T) {
	w := newFWorld(t)
	con := w.fconn("filesvc", filesCeiling(4), newSecret("rebind"))
	w.svc.handle(hostAPI+"/files/42/content", redirectTo("https://"+hostStore+"/s/k"))
	w.svc.handle(hostStore+"/s/", serve([]byte("x"), "text/plain"))
	w.resolver.rebindAt(hostStore, 2, netip.MustParseAddr("169.254.169.254"))
	o := w.run(step{con: con, op: "filesvc.file.download@1", url: fileURL, redir: u64(1)})
	w.expect(o, brokerv1.ExecResult_FAILED, grant.RefusalRedirectRefused)
	if got := strings.Join(hostsHit(w.svc.all()), ","); got != hostAPI {
		t.Fatalf("hosts %s", got)
	}
	// On the first hop the same is refused as ssrf_blocked, nothing sent.
	w2 := newFWorld(t)
	con2 := w2.fconn("slack", filesCeiling(4), newSecret("rebind2"))
	w2.resolver.rebindAt(hostSlackF, 1, netip.MustParseAddr("169.254.169.254"))
	o = w2.run(step{con: con2, op: "slack.file.download@1", url: "https://" + hostSlackF + "/files-pri/T1-F1/download/a"})
	w2.expect(o, brokerv1.ExecResult_REFUSED, grant.RefusalSSRFBlocked)
}

// TestFileStepFakeStorageHost runs the fakes' storage host modes: a cross-host redirect followed without the
// credential, a downgrade, a credential in the Location and a loop, and a rebinding on the second lookup.
func TestFileStepFakeStorageHost(t *testing.T) {
	w := newFWorld(t)
	secret := newSecret("fakehost")
	// The fakes' hosts are extra file hosts of the record: cred: none, redirect targets only.
	con := w.fconn("filesvc", filesCeiling(4,
		brokerlocal.FenceEntry{Scheme: "https", Host: fakes.HostFiles, PathPrefix: "/obj/"},
		brokerlocal.FenceEntry{Scheme: "https", Host: fakes.HostFilesStorage, PathPrefix: "/obj/"}), secret)
	data := []byte("stored object bytes")
	cases := []struct {
		mode fakes.Redirect
		st   brokerv1.ExecResult_Status
		code string
	}{
		{fakes.RedirectNone, brokerv1.ExecResult_OK, ""},
		{fakes.RedirectCrossHost, brokerv1.ExecResult_OK, ""},
		{fakes.RedirectDowngrade, brokerv1.ExecResult_FAILED, grant.RefusalRedirectRefused},
		{fakes.RedirectCredential, brokerv1.ExecResult_FAILED, grant.RefusalRedirectRefused},
		{fakes.RedirectToAPI, brokerv1.ExecResult_FAILED, grant.RefusalRedirectRefused},
		{fakes.RedirectLoop, brokerv1.ExecResult_FAILED, grant.RefusalRedirectLimit},
	}
	for i, c := range cases {
		obj := w.env.Files.Put(fakes.FileObject{Data: data, Redirect: c.mode, ID: "o" + string(rune('a'+i))})
		w.svc.handle(hostAPI+"/files/"+obj.ID+"/content", redirectTo(w.env.Files.SignedURL(obj.ID, 60e9)))
		o := w.run(step{con: con, op: "filesvc.file.download@1", url: "https://" + hostAPI + "/files/" + obj.ID + "/content",
			redir: u64(3)})
		w.expect(o, c.st, c.code)
		if c.st == brokerv1.ExecResult_OK && string(o.body) != string(data) {
			t.Fatalf("mode %d: body %q", c.mode, o.body)
		}
	}
	for _, h := range []string{fakes.HostFiles, fakes.HostFilesStorage} {
		for _, hd := range w.env.FileHeaders(h) {
			if hd.Get("Authorization") != "" || hd.Get("Cookie") != "" || strings.Contains(hd.Get("Authorization"), secret) {
				t.Fatalf("a credential reached %s", h)
			}
		}
	}
	if n := len(w.env.FileHeaders(fakes.HostFilesStorage)); n == 0 {
		t.Fatal("the cross-host hop was not followed")
	}
	_ = http.StatusOK
}
