package outbound_test

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/pkg/grant"
)

const fileURL = "https://" + hostAPI + "/files/42/content"

func TestFileStepStreamsWithReceiptV3(t *testing.T) {
	w := newFWorld(t)
	secret := newSecret("basic")
	con := w.fconn("filesvc", filesCeiling(4), secret)
	data := bytes.Repeat([]byte("0123456789abcdef"), 20000) // 320000 bytes: several chunks
	w.svc.handle(hostAPI+"/files/42/content", func(rw http.ResponseWriter, _ *http.Request) {
		h := rw.Header()
		h.Set("Content-Type", "application/pdf")
		h.Set("Content-Disposition", "attachment; filename=a.pdf")
		h.Set("Etag", `"v1"`)
		h.Set("Link", "<https://"+hostStore+"/s/x?sig=1>; rel=alternate")
		h.Set("X-Amz-Meta-Owner", "someone")
		h.Set("Content-Location", "/s/x?sig=1")
		h.Set("Set-Cookie", "s=1")
		_, _ = rw.Write(data)
	})
	o := w.run(step{con: con, op: "filesvc.file.download@1", url: fileURL, maxb: u64(uint64(len(data)))})
	w.expect(o, brokerv1.ExecResult_OK, "")
	if !bytes.Equal(o.body, data) {
		t.Fatalf("body %d bytes, want %d", len(o.body), len(data))
	}
	if o.frame.GetReceipt() != nil || o.frame.GetHttp().GetBodySize() != 0 || o.frame.GetHttp().GetStatus() != 200 {
		t.Fatal("the stream frame carries a receipt or a body size")
	}
	for _, h := range o.frame.GetHttp().GetHeaders() {
		switch h.GetName() {
		case "Content-Type", "Content-Length", "Content-Disposition", "Etag", "Last-Modified":
		default:
			t.Errorf("header %s left the broker", h.GetName())
		}
	}
	sum := sha256.Sum256(data)
	if o.trailer.GetBodySize() != uint64(len(data)) || !bytes.Equal(o.trailer.GetBodySha256(), sum[:]) {
		t.Fatal("trailer size or digest")
	}
	r := w.receiptOf(o)
	if !bytes.Equal(r.RespD, sum[:]) || r.Op != "filesvc.file.download@1" || r.Con != con || r.Out != "ok" ||
		strings.Join(r.Hosts, ",") != hostAPI || strings.Join(o.trailer.GetHosts(), ",") != hostAPI {
		t.Fatalf("receipt %+v", r)
	}
	// The credential went to the API host, as Bearer.
	hits := w.svc.all()
	if len(hits) != 1 || hits[0].Header.Get("Authorization") != "Bearer "+secret {
		t.Fatalf("hits %+v", hits)
	}
	if hits[0].Header.Get("Accept-Encoding") != "identity" || hits[0].Header.Get("Range") != "" {
		t.Fatal("request asked for compression or a range")
	}
	if w.limiter.Streams() != 0 || w.limiter.Inflight() != 0 {
		t.Fatal("slots held after the stream finished")
	}
}

func TestFileStepNoRangeHeader(t *testing.T) {
	w := newFWorld(t)
	con := w.fconn("filesvc", filesCeiling(4), newSecret("range"))
	w.svc.handle(hostAPI+"/files/42/content", serve([]byte("x"), "text/plain"))
	o := w.run(step{con: con, op: "filesvc.file.download@1", url: fileURL,
		header: http.Header{"Range": {"bytes=0-1"}, "Accept": {"*/*"}}})
	w.expect(o, brokerv1.ExecResult_OK, "")
	if h := w.svc.all()[0].Header; h.Get("Range") != "" || h.Get("Accept") != "*/*" {
		t.Fatal("Range sent or Accept dropped")
	}
}

func TestFileStepCap(t *testing.T) {
	w := newFWorld(t)
	con := w.fconn("filesvc", filesCeiling(4), newSecret("cap"))
	data := bytes.Repeat([]byte{7}, 100000)
	w.svc.handle(hostAPI+"/files/42/content", serve(data, "application/octet-stream"))
	ok := w.run(step{con: con, op: "filesvc.file.download@1", url: fileURL, maxb: u64(100000)})
	w.expect(ok, brokerv1.ExecResult_OK, "")
	o := w.run(step{con: con, op: "filesvc.file.download@1", url: fileURL, maxb: u64(99999)})
	w.expect(o, brokerv1.ExecResult_REFUSED, grant.RefusalResponseTooLarge)
	if uint64(len(o.body)) > 99999 || o.trailer.GetBodySize() != uint64(len(o.body)) {
		t.Fatalf("sent %d bytes past a cap of 99999", len(o.body))
	}
	if r := w.receiptOf(o); r.Out != "refused" || r.Ref != grant.RefusalResponseTooLarge {
		t.Fatalf("receipt %+v", r)
	}
}

func gz(b []byte) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(b)
	_ = zw.Close()
	return buf.Bytes()
}

func TestFileStepGzip(t *testing.T) {
	w := newFWorld(t)
	con := w.fconn("filesvc", filesCeiling(4), newSecret("gzip"))
	text := []byte(strings.Repeat("a line of text that compresses well\n", 1000))
	w.svc.handle(hostAPI+"/files/1/content", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Encoding", "gzip")
		rw.Header().Set("Content-Type", "text/plain")
		_, _ = rw.Write(gz(text))
	})
	o := w.run(step{con: con, op: "filesvc.file.download@1", url: "https://" + hostAPI + "/files/1/content"})
	w.expect(o, brokerv1.ExecResult_OK, "")
	if !bytes.Equal(o.body, text) {
		t.Fatal("gzip body not decoded")
	}
	for _, h := range o.frame.GetHttp().GetHeaders() {
		if h.GetName() == "Content-Length" || h.GetName() == "Content-Encoding" {
			t.Fatalf("%s of the coded body forwarded", h.GetName())
		}
	}
	// A body of several gzip members (appended writes) is decoded whole.
	w.svc.handle(hostAPI+"/files/4/content", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Encoding", "gzip")
		_, _ = rw.Write(append(gz(text[:len(text)/2]), gz(text[len(text)/2:])...))
	})
	o = w.run(step{con: con, op: "filesvc.file.download@1", url: "https://" + hostAPI + "/files/4/content"})
	w.expect(o, brokerv1.ExecResult_OK, "")
	if !bytes.Equal(o.body, text) {
		t.Fatalf("multi-member gzip body: %d of %d bytes", len(o.body), len(text))
	}
	// Many members of small bombs stop at the ratio cap like one.
	var bombs []byte
	for range 64 {
		bombs = append(bombs, gz(make([]byte, 256<<10))...)
	}
	w.svc.handle(hostAPI+"/files/5/content", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Encoding", "gzip")
		_, _ = rw.Write(bombs)
	})
	o = w.run(step{con: con, op: "filesvc.file.download@1", url: "https://" + hostAPI + "/files/5/content"})
	w.expect(o, brokerv1.ExecResult_REFUSED, grant.RefusalResponseTooLarge)
	// A bomb: 1 MiB of zeros in about a kilobyte. It stops at the ratio cap, well before the 1 MiB file cap.
	bomb := gz(make([]byte, 1<<20))
	w.svc.handle(hostAPI+"/files/2/content", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Encoding", "gzip")
		_, _ = rw.Write(bomb)
	})
	o = w.run(step{con: con, op: "filesvc.file.download@1", url: "https://" + hostAPI + "/files/2/content"})
	w.expect(o, brokerv1.ExecResult_REFUSED, grant.RefusalResponseTooLarge)
	if len(o.body) > 100*len(bomb)+64<<10 {
		t.Fatalf("a gzip bomb streamed %d bytes from %d", len(o.body), len(bomb))
	}
	// Any other coding is refused.
	w.svc.handle(hostAPI+"/files/3/content", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Encoding", "br")
		_, _ = rw.Write([]byte("xx"))
	})
	o = w.run(step{con: con, op: "filesvc.file.download@1", url: "https://" + hostAPI + "/files/3/content"})
	w.expect(o, brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError)
}

// TestFileStepLeakScan: a canary split across two chunks fails the download with secret_in_file and the receipt
// counts it; nothing of it reaches the gateway.
func TestFileStepLeakScan(t *testing.T) {
	w := newFWorld(t)
	secret := newSecret("leak")
	con := w.fconn("filesvc", filesCeiling(4), secret)
	half := len(secret) / 2
	w.svc.handle(hostAPI+"/files/9/content", func(rw http.ResponseWriter, _ *http.Request) {
		_, _ = rw.Write(append(bytes.Repeat([]byte("p"), 70000), secret[:half]...))
		rw.(http.Flusher).Flush()
		_, _ = rw.Write(append([]byte(secret[half:]), bytes.Repeat([]byte("s"), 70000)...))
	})
	o := w.run(step{con: con, op: "filesvc.file.download@1", url: "https://" + hostAPI + "/files/9/content"})
	w.expect(o, brokerv1.ExecResult_REFUSED, grant.RefusalSecretInFile)
	if bytes.Contains(o.body, []byte(secret[:half])) && bytes.Contains(o.body, []byte(secret[half:])) {
		t.Fatal("both halves of the secret were released")
	}
	if r := w.receiptOf(o); r.Scrub == 0 || r.Ref != grant.RefusalSecretInFile {
		t.Fatalf("receipt %+v", r)
	}
}

// TestFileStepJSONBase64Scan: the credential inside a file delivered as base64 in JSON is found at each alignment.
func TestFileStepJSONBase64Scan(t *testing.T) {
	w := newFWorld(t)
	secret := newSecret("mail")
	con := w.fconn("filesvc", filesCeiling(4), secret)
	for k := range 3 {
		file := append(append(bytes.Repeat([]byte{0xab}, 1000+k), secret...), 0xcd, 0xef)
		doc, _ := json.Marshal(map[string]any{"attachmentId": "a1", "size": len(file),
			"data": base64.URLEncoding.EncodeToString(file)})
		w.svc.handle(hostAPI+"/files/m1/json", serve(doc, "application/json"))
		o := w.run(step{con: con, op: "filesvc.mail.download@1", url: "https://" + hostAPI + "/files/m1/json",
			xfer: grant.XferJSONBase64, maxb: u64(uint64(len(file)))})
		w.expect(o, brokerv1.ExecResult_REFUSED, grant.RefusalSecretInFile)
	}
	// Without the secret, the JSON streams whole within the encoded cap.
	clean := bytes.Repeat([]byte{0x11}, 3000)
	doc, _ := json.Marshal(map[string]any{"data": base64.URLEncoding.EncodeToString(clean)})
	w.svc.handle(hostAPI+"/files/m2/json", serve(doc, "application/json"))
	o := w.run(step{con: con, op: "filesvc.mail.download@1", url: "https://" + hostAPI + "/files/m2/json",
		xfer: grant.XferJSONBase64, maxb: u64(3000)})
	w.expect(o, brokerv1.ExecResult_OK, "")
	if !bytes.Equal(o.body, doc) {
		t.Fatal("json_base64 body changed")
	}
}

// The receipt of a file step that streamed comes with its opening in the trailer, and names no host in the open.
func TestFileStepReceiptWithItsOpening(t *testing.T) {
	w := newFWorld(t)
	w.receipts.SetGatewayReads(grant.ReceiptV4)
	con := w.fconn("filesvc", filesCeiling(4), newSecret("basic"))
	w.svc.handle(hostAPI+"/files/42/content", serve([]byte("bytes"), "text/plain"))
	o := w.run(step{con: con, op: "filesvc.file.download@1", url: fileURL, maxb: u64(5)})
	w.expect(o, brokerv1.ExecResult_OK, "")
	r, err := grant.VerifyReceipt(o.receipt(), w.brokerPK)
	if err != nil || r.V != grant.ReceiptV4 || !r.File || r.Hosts != nil {
		t.Fatalf("receipt %+v %v", r, err)
	}
	f, sum := o.trailer.GetReceiptOpening(), sha256.Sum256([]byte("bytes"))
	op := grant.ReceiptOpening{Salt: f.GetSalt(), RH: f.GetRh(), RespD: f.GetRespd(), Acct: f.GetAcct(), Hosts: f.GetHosts()}
	if err := op.Opens(r); err != nil || strings.Join(op.Hosts, ",") != hostAPI || !bytes.Equal(op.RespD, sum[:]) {
		t.Fatalf("opening %+v: %v", op, err)
	}
}
