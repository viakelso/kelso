package outbound_test

import (
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// TestFileStepPresignedPathSpelling: a presigned URL (an S3 SigV4 key escaping "+", "=", "$", "&", ":" or "@") is
// signed over its exact path bytes. On a query: signed route of a file host any valid percent-encoding whose decoded
// segments pass CheckPath's rules is matched in the canonical spelling and sent byte-exact; traversal, encoded
// separators and controls stay refused, and other routes keep the canonical spelling only.
func TestFileStepPresignedPathSpelling(t *testing.T) {
	w := newFWorld(t)
	con := w.fconn("filesvc", filesCeiling(4), newSecret("presigned"))
	w.svc.handle(hostStore+"/s/", serve([]byte("signed bytes"), "application/pdf"))
	w.svc.handle(hostAPI+"/files/", serve([]byte("api bytes"), "application/pdf"))
	for _, p := range []string{"a%2Bb.pdf", "a%3Db", "a%24b", "a%26b", "a%3Ab", "a%40b", "a%2bb", "k%2B%3D%24%26%3A%40.pdf"} {
		w.svc.reset()
		o := w.run(step{con: con, op: "filesvc.signed.download@1",
			url: "https://" + hostStore + "/s/" + p + "?X-Amz-Signature=abc&X-Amz-Date=20260101T000000Z"})
		w.expect(o, brokerv1.ExecResult_OK, "")
		hs := w.svc.all()
		if len(hs) != 1 || hs[0].Path != "/s/"+p || hs[0].Query != "X-Amz-Signature=abc&X-Amz-Date=20260101T000000Z" {
			t.Fatalf("%s: sent %+v, want the path and query byte-exact", p, hs)
		}
		if r := w.receiptOf(o); len(r.Hosts) != 1 || r.Hosts[0] != hostStore {
			t.Fatalf("%s: receipt hosts %v", p, r.Hosts)
		}
	}
	w.svc.reset()
	// (A malformed escape such as "a%2" has no request hash at all; netguard's tests cover it.)
	// Step 8 can't parse such a URL at all, so it matches no route.
	for _, c := range []struct{ path, code string }{
		{"%2E%2E", grant.RefusalRouteMismatch}, {"%2e", grant.RefusalRouteMismatch},
		{"a%2Fb", grant.RefusalRouteMismatch}, {"a%2fb", grant.RefusalRouteMismatch},
		{"a%5Cb", grant.RefusalRouteMismatch}, {"a%3Bb", grant.RefusalRouteMismatch},
		{"a%00b", grant.RefusalRouteMismatch}, {"a%0Ab", grant.RefusalRouteMismatch},
		{"a%252Eb", grant.RefusalRouteMismatch}, {"%FF", grant.RefusalRouteMismatch},
	} {
		o := w.run(step{con: con, op: "filesvc.signed.download@1", url: "https://" + hostStore + "/s/" + c.path + "?X-Amz-Signature=abc"})
		if st, code := o.status(); st != brokerv1.ExecResult_REFUSED || code != c.code {
			t.Errorf("%s: %s/%s, want REFUSED/%s", c.path, st, code, c.code)
		}
	}
	// A route that is not query: signed on a file host, and a plain read, keep the canonical spelling only.
	o := w.run(step{con: con, op: "filesvc.file.download@1", url: "https://" + hostAPI + "/files/a%2B1/content"})
	if st, code := o.status(); st != brokerv1.ExecResult_REFUSED || code != grant.RefusalRouteMismatch {
		t.Errorf("a non-canonical path on a fence route: %s/%s", st, code)
	}
	o = w.run(step{con: con, op: "filesvc.item.get@1", url: "https://" + hostAPI + "/items/a%2B1", plain: true})
	if st, code := o.status(); st != brokerv1.ExecResult_REFUSED || code != grant.RefusalRouteMismatch {
		t.Errorf("a non-canonical path on a plain read: %s/%s", st, code)
	}
	if hs := w.svc.all(); len(hs) != 0 {
		t.Fatalf("refused paths were sent: %+v", hs)
	}
}

// TestFileRedirectToPresignedStorage: a redirect to a presigned storage URL on a declared file host (Jira
// attachments, GitHub release assets) keeps its own path spelling, is sent byte-exact and gets no credential (the
// store is cred: none); traversal and encoded separators are refused. A hop in the fence may keep its own spelling
// too (Confluence's /wiki/download/attachments/{page}/report(v2)%2B1.pdf): placed by its canonical path, sent
// byte-exact, with the credential.
func TestFileRedirectToPresignedStorage(t *testing.T) {
	cases := []struct {
		name, loc string
		st        brokerv1.ExecResult_Status
		code      string
		sentPath  string
		host      string // the second hop's host; the store's when empty
	}{
		{"escaped key", "https://" + hostStore + "/s/k%2B%3D%24%26%3A%40.pdf?X-Amz-Signature=abc",
			brokerv1.ExecResult_OK, "", "/s/k%2B%3D%24%26%3A%40.pdf", ""},
		{"lower-case hex", "https://" + hostStore + "/s/a%2bb?sig=1", brokerv1.ExecResult_OK, "", "/s/a%2bb", ""},
		{"traversal", "https://" + hostStore + "/s/%2E%2E/admin?sig=1", brokerv1.ExecResult_FAILED, grant.RefusalRedirectRefused, "", ""},
		{"encoded slash", "https://" + hostStore + "/s/a%2Fb?sig=1", brokerv1.ExecResult_FAILED, grant.RefusalRedirectRefused, "", ""},
		{"encoded NUL", "https://" + hostStore + "/s/a%00b?sig=1", brokerv1.ExecResult_FAILED, grant.RefusalRedirectRefused, "", ""},
		{"double encoding", "https://" + hostStore + "/s/a%252Eb?sig=1", brokerv1.ExecResult_FAILED, grant.RefusalRedirectRefused, "", ""},
		{"escaped path in the fence", "https://" + hostAPI + "/files/report(v2)%2B1.pdf", brokerv1.ExecResult_OK, "",
			"/files/report(v2)%2B1.pdf", hostAPI},
		{"traversal in the fence", "https://" + hostAPI + "/files/%2e%2e/admin", brokerv1.ExecResult_FAILED,
			grant.RefusalRedirectRefused, "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newFWorld(t)
			secret := newSecret("presigned-redirect")
			con := w.fconn("filesvc", filesCeiling(4), secret)
			w.svc.handle(hostAPI+"/files/42/content", redirectTo(c.loc))
			w.svc.handle(hostAPI+"/files/report", serve([]byte("api"), "text/plain"))
			w.svc.handle(hostStore+"/s/", serve([]byte("stored"), "application/pdf"))
			o := w.run(step{con: con, op: "filesvc.file.download@1", url: fileURL, redir: u64(1)})
			w.expect(o, c.st, c.code)
			hs := w.svc.all()
			if c.sentPath == "" {
				if len(hs) != 1 {
					t.Fatalf("a refused Location was followed: %v", hostsHit(hs))
				}
				return
			}
			host, body := hostStore, "stored"
			if c.host != "" {
				host, body = c.host, "api"
			}
			if len(hs) != 2 || hs[1].Host != host || hs[1].Path != c.sentPath {
				t.Fatalf("hops %+v, want the path %s on %s byte-exact", hs, c.sentPath, host)
			}
			if carries(hs[1], []byte(secret)) != (host == hostAPI) || !carries(hs[0], []byte(secret)) {
				t.Fatal("the credential went to the store, or not to the API host")
			}
			if string(o.body) != body {
				t.Fatalf("body %q", o.body)
			}
		})
	}
}

// TestFileRedirectPresignedPlacedCanonically: a presigned Location is placed and given (or denied) the credential by
// its canonical spelling, and only the request line keeps the spelling it came with. A file host entry with a
// path prefix takes "/files%2Dpri/x" as "/files-pri/x"; an inject file host gets the credential on such a hop.
func TestFileRedirectPresignedPlacedCanonically(t *testing.T) {
	cases := []struct {
		name, loc, sentHost, sentPath string
		cred                          bool
	}{
		{"record file host with a path prefix", "https://" + hostExtra + "/files%2Dpri/x%2By?sig=1", hostExtra,
			"/files%2Dpri/x%2By", false},
		{"inject file host", "https://" + hostMedia + "/blob/a%2Bb", hostMedia, "/blob/a%2Bb", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newFWorld(t)
			secret := newSecret("presigned-canonical")
			extra := brokerlocal.FenceEntry{Scheme: "https", Host: hostExtra, PathPrefix: "/files-pri/"}
			con := w.fconn("filesvc", filesCeiling(4, extra), secret)
			w.svc.handle(hostAPI+"/files/42/content", redirectTo(c.loc))
			w.svc.handle(hostExtra+"/", serve([]byte("stored"), "application/pdf"))
			w.svc.handle(hostMedia+"/blob/", serve([]byte("stored"), "application/pdf"))
			o := w.run(step{con: con, op: "filesvc.file.download@1", url: fileURL, redir: u64(1)})
			w.expect(o, brokerv1.ExecResult_OK, "")
			hs := w.svc.all()
			if len(hs) != 2 || hs[1].Host != c.sentHost || hs[1].Path != c.sentPath {
				t.Fatalf("hops %+v, want %s%s byte-exact", hs, c.sentHost, c.sentPath)
			}
			if carries(hs[1], []byte(secret)) != c.cred {
				t.Fatalf("credential on the second hop: %v, want %v", !c.cred, c.cred)
			}
			if string(o.body) != "stored" {
				t.Fatalf("body %q", o.body)
			}
			if r := w.receiptOf(o); strings.Join(r.Hosts, ",") != hostAPI+","+c.sentHost {
				t.Fatalf("receipt hosts %v", r.Hosts)
			}
		})
	}
}
