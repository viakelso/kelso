package grant

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"net/http"
	"os"
	"strings"
	"testing"

	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/grant/jcs"
)

var updateVectors = flag.Bool("update-vectors", false, "rewrite the shared vectors in api/testvectors")

const vectorFile = "../../api/testvectors/grant.json"

type signedVector struct {
	Name     string `json:"name"`
	KeySeed  string `json:"key_seed"` // Ed25519 seed of the signing key
	Kid      string `json:"kid"`
	Alg      int    `json:"alg"`
	Payload  string `json:"payload"`  // deterministic CBOR
	COSE     string `json:"cose"`     // tagged COSE_Sign1
	SHA256   string `json:"sha256"`   // of cose
	Accepted bool   `json:"accepted"` // a verifier must accept it
}

type requestVector struct {
	Name    string      `json:"name"`
	Method  string      `json:"method"`
	URL     string      `json:"url"`
	Headers [][2]string `json:"headers"`
	Body    string      `json:"body"` // hex
	NormURL string      `json:"normalized_url,omitempty"`
	RH      string      `json:"rh,omitempty"`
	Error   string      `json:"error,omitempty"`
}

type descriptorVector struct {
	Name      string `json:"name"`
	Workspace string `json:"tenant"`
	Con       string `json:"connection"`
	Op        string `json:"op"`
	Input     string `json:"input"` // JSON text as given
	JCS       string `json:"jcs,omitempty"`
	DH        string `json:"dh,omitempty"`
	Error     string `json:"error,omitempty"` // stable code (grant.ErrorCode); any error is acceptable to a consumer
}

type openingVector struct {
	Name    string   `json:"name"`
	Salt    string   `json:"salt"`
	RH      string   `json:"rh"`
	RespD   string   `json:"respd"`
	Acct    string   `json:"acct,omitempty"`
	Hosts   []string `json:"hosts,omitempty"`
	Content string   `json:"content"` // deterministic CBOR
	C       string   `json:"c"`
}

type grantFile struct {
	Description string             `json:"description"`
	Grants      []signedVector     `json:"grants"`
	Keysets     []signedVector     `json:"keysets"`
	Receipts    []signedVector     `json:"receipts"`
	Openings    []openingVector    `json:"receipt_openings"`
	TrustBundle map[string]string  `json:"trust_bundle"`
	ChainHash   map[string]any     `json:"chain_hash"`
	Requests    []requestVector    `json:"request_hash"`
	Descriptors []descriptorVector `json:"descriptor_hash"`
}

func hx(b []byte) string { return hex.EncodeToString(b) }

func sha(b []byte) string { return hx(TrustBundleHash(b)) }

func buildGrantVectors(t *testing.T) grantFile {
	t.Helper()
	a := signerFor("a")
	f := grantFile{Description: "Signed formats of pkg/grant (api/cddl/grant.cddl, receipt.cddl). COSE_Sign1 is tagged " +
		"(18); protected header {1: alg, 3: content type, 4: kid (bstr)}; unprotected header {}; Ed25519 signatures are " +
		"deterministic, so cose bytes are exact. key_seed is the 32-byte Ed25519 seed. Binary values are hex."}

	add := func(list *[]signedVector, name string, s cose.Ed25519Signer, alg int, payload, msg []byte, ok bool) {
		*list = append(*list, signedVector{Name: name, KeySeed: hx(s.Priv.Seed()), Kid: s.Kid, Alg: alg,
			Payload: hx(payload), COSE: hx(msg), SHA256: sha(msg), Accepted: ok})
	}
	grants := map[string]Grant{}
	g := sampleGrant()
	grants["http-approved"] = g
	g2 := sampleGrant()
	g2.Act = Action{K: ActionHTTP, Op: "github.issue.get@1", Slot: "default", RH: h32("rh-read")}
	g2.Cls = Class{Kind: "read"}
	g2.Dec = Decision{Out: "allow", PV: h32("pv"), Rules: nil}
	g2.Lim = nil
	grants["http-read-minimal"] = g2
	g3 := sampleGrant()
	g3.Act = Action{K: ActionCredential, Op: "oauth.complete", Slot: "oauth", SH: h32("state")}
	g3.Cls = Class{Kind: "write", Eff: []Effect{EffectSecurity}}
	grants["credential-oauth-complete"] = g3
	g4 := sampleGrant()
	g4.Act = Action{K: ActionMCP, Srv: "srv_files", Tool: "read_file", TDH: h32("tdh"), AH: h32("ah"), Egress: "read"}
	grants["mcp"] = g4
	g5 := sampleGrant()
	g5.Act = Action{K: ActionCredential, Op: "destroy", Slot: "default", Gen: 7}
	g5.Cls = Class{Kind: "write", Eff: []Effect{EffectDestructive, EffectIrreversible}}
	grants["credential-destroy"] = g5
	g6 := sampleGrant()
	g6.Act = Action{K: ActionCredential, Op: "oauth.begin", Slot: "default", Consumer: ConsumerPrograms}
	g6.Cls = Class{Kind: "write", Eff: []Effect{EffectSecurity}}
	grants["credential-oauth-begin"] = g6
	g7 := sampleGrant()
	g7.Act.Consumer = "app_01"
	grants["http-for-an-app"] = g7
	for _, name := range []string{"http-approved", "http-read-minimal", "credential-oauth-complete", "mcp", "credential-destroy",
		"credential-oauth-begin", "http-for-an-app"} {
		b, err := Sign(ctx, a, grants[name])
		if err != nil {
			t.Fatal(err)
		}
		m, _ := cose.Parse(b, ContentType)
		add(&f.Grants, name, a, AlgEd25519, m.Payload, b, true)
	}
	payload, _ := Encode(sampleGrant())
	add(&f.Grants, "legacy-alg-eddsa", a, AlgEdDSA, payload, signLegacy(t, a, payload), true)
	bad, _ := Sign(ctx, a, sampleGrant())
	bad = bytes.Clone(bad)
	bad[len(bad)-1] ^= 1
	add(&f.Grants, "bad-signature", a, AlgEd25519, payload, bad, false)

	ks := keysetFor(7, a, signerFor("b"))
	ks.Keys[1].Exp = u64(1_790_000_000)
	ksb, err := SignKeyset(ctx, a, ks)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := cose.Parse(ksb, KeysetContentType)
	add(&f.Keysets, "two-keys", a, AlgEd25519, m.Payload, ksb, true)

	brk := brokerSigner()
	for name, r := range map[string]Receipt{
		"ok": sampleReceipt(),
		"refused": func() Receipt {
			r := sampleReceipt()
			r.Out, r.Ref, r.St, r.Aid = "refused", RefusalFenceViolation, 0, ""
			return r
		}(),
		"v4-call": sampleReceiptV4(),
		"v4-file": sampleFileV4(),
		"v4-poll": samplePollV4(),
		"v4-consumer": func() Receipt {
			r := sampleReceiptV4()
			r.Consumer = ConsumerKelso
			return r
		}(),
	} {
		rb, err := SignReceipt(ctx, brk, r)
		if err != nil {
			t.Fatal(err)
		}
		m, _ := cose.Parse(rb, ReceiptContentType)
		add(&f.Receipts, name, brk, AlgEd25519, m.Payload, rb, true)
	}
	sortByName(f.Receipts)
	for _, v := range []struct {
		name string
		o    ReceiptOpening
	}{{"v4-call", sampleOpening()}, {"v4-file", sampleFileOpening()}} {
		enc, err := dcbor.Marshal(receiptContent{RH: v.o.RH, RespD: v.o.RespD, Acct: v.o.Acct, Hosts: v.o.Hosts})
		if err != nil {
			t.Fatal(err)
		}
		f.Openings = append(f.Openings, openingVector{Name: v.name, Salt: hx(v.o.Salt), RH: hx(v.o.RH), RespD: hx(v.o.RespD),
			Acct: v.o.Acct, Hosts: v.o.Hosts, Content: hx(enc), C: hx(mustCommit(v.o))})
	}

	tb := TrustBundle{V: 1, Wsp: "ten_01", Keyset: ksb, BrokerCA: []byte{0x30, 0x03, 0x02, 0x01, 0x01}, GatewayIdentity: h32("gid")}
	tbb, err := EncodeTrustBundle(tb)
	if err != nil {
		t.Fatal(err)
	}
	f.TrustBundle = map[string]string{"encoded": hx(tbb), "sha256": hx(TrustBundleHash(tbb))}

	ch, _ := ChainHash("usr_01", "agt_01", "agt_02")
	f.ChainHash = map[string]any{"ids": []string{"usr_01", "agt_01", "agt_02"}, "h": hx(ch)}

	for _, r := range []requestVector{
		{Name: "post-json", Method: "POST", URL: "https://API.GitHub.com:443/repos/o/r/issues/1/comments#frag",
			Headers: [][2]string{{"Content-Type", "application/json"}, {"Accept", "application/vnd.github+json"}, {"accept", "text/plain"}},
			Body:    hx([]byte(`{"body":"hello"}`))},
		{Name: "get-no-body", Method: "GET", URL: "https://api.github.com/repos/o/r/issues?state=open&per_page=50"},
		{Name: "port-and-escapes", Method: "GET", URL: "https://example.org:8443/a%2Fb/c?q=a%20b&x="},
		{Name: "ipv6", Method: "DELETE", URL: "https://[2001:DB8::1]/x"},
		{Name: "authorization-refused", Method: "GET", URL: "https://h/", Headers: [][2]string{{"Authorization", "Bearer x"}}},
		{Name: "lowercase-method-refused", Method: "get", URL: "https://h/"},
		{Name: "userinfo-refused", Method: "GET", URL: "https://u:p@h/"},
	} {
		h := http.Header{}
		for _, kv := range r.Headers {
			h[kv[0]] = append(h[kv[0]], kv[1])
		}
		body, _ := hex.DecodeString(r.Body)
		rh, err := RequestHash(r.Method, r.URL, h, body)
		if err != nil {
			r.Error = ErrorCode(err)
		} else {
			r.RH = hx(rh)
			r.NormURL, _ = NormalizeURL(r.URL)
		}
		if r.Headers == nil {
			r.Headers = [][2]string{}
		}
		f.Requests = append(f.Requests, r)
	}

	for _, d := range []descriptorVector{
		{Name: "object", Workspace: "ten_01", Con: "con_github", Op: "github.issue.comment.create@1",
			Input: `{"repo": "o/r", "number": 1, "body": "Thanks — merged.", "labels": ["b", "a"], "n": 1.50}`},
		{Name: "numbers", Workspace: "ten_01", Con: "con_x", Op: "x.op@3", Input: `[1E30, 0.000001, 1e-7, -0, 9007199254740991]`},
		{Name: "empty-object", Workspace: "ten_01", Con: "con_x", Op: "x.op@1", Input: `{}`},
		{Name: "duplicate-key-refused", Workspace: "ten_01", Con: "con_x", Op: "x.op@1", Input: `{"a":1,"a":2}`},
		{Name: "unsafe-integer-refused", Workspace: "ten_01", Con: "con_x", Op: "x.op@1", Input: `{"id":9007199254740993}`},
		// RFC 8785 3.2.3: members sorted by UTF-16 code units (a non-BMP key sorts before U+FB33).
		{Name: "utf16-ordering", Workspace: "ten_01", Con: "con_x", Op: "x.op@1",
			Input: u(`{"%u20ac":"Euro","\r":"CR","%ufb33":"Dalet","1":"One","%ud83d%ude00":"Emoji","%u0080":"Ctl","%u00f6":"o"}`)},
		{Name: "escaped-controls", Workspace: "ten_01", Con: "con_x", Op: "x.op@1",
			Input: u(`["%u0000%u001f%u007f", "\b\f\n\r\t", "\"\\\/"]`)},
		{Name: "number-boundaries", Workspace: "ten_01", Con: "con_x", Op: "x.op@1",
			Input: `[1e20, 1e21, 1.5e21, 100000000000000000000, 0.000001, 0.0000001, 4.5e-7]`},
		{Name: "underflow-refused", Workspace: "ten_01", Con: "con_x", Op: "x.op@1", Input: `[1e-400]`},
	} {
		dh, err := DescriptorHash(d.Workspace, d.Con, d.Op, []byte(d.Input))
		if err != nil {
			d.Error = ErrorCode(err)
		} else {
			d.DH = hx(dh)
			c, _ := jsonCanon(d.Input)
			d.JCS = c
		}
		f.Descriptors = append(f.Descriptors, d)
	}
	return f
}

// u expands %uXXXX to the JSON escape backslash-u-XXXX, so escapes stay escapes in the source.
func u(s string) string { return strings.ReplaceAll(s, "%u", "\\"+"u") }

func sortByName(v []signedVector) {
	for i := range v {
		for j := i + 1; j < len(v); j++ {
			if v[j].Name < v[i].Name {
				v[i], v[j] = v[j], v[i]
			}
		}
	}
}

func TestVectors(t *testing.T) {
	got, err := json.MarshalIndent(buildGrantVectors(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	if *updateVectors {
		if err := os.WriteFile(vectorFile, got, 0o644); err != nil { //nolint:gosec // shared test data
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatalf("read vectors (run go test -update-vectors once): %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from what pkg/grant produces; a format changed", vectorFile)
	}
	// Independently of generation: every grant vector verifies (or not) as recorded.
	var f grantFile
	if err := json.Unmarshal(want, &f); err != nil {
		t.Fatal(err)
	}
	for _, v := range f.Grants {
		s, _ := hex.DecodeString(v.KeySeed)
		ks := Keyset{V: 1, Wsp: "ten_01", Seq: 1, Keys: []KeysetKey{{Kid: v.Kid, Alg: v.Alg, Pub: ed25519.NewKeyFromSeed(s).Public().(ed25519.PublicKey), Nbf: 0}}}
		b, _ := hex.DecodeString(v.COSE)
		if _, err := Verify(b, ks); (err == nil) != v.Accepted {
			t.Errorf("grant vector %s: err=%v accepted=%v", v.Name, err, v.Accepted)
		}
	}
}

func jsonCanon(s string) (string, error) {
	b, err := jcs.Canonicalize([]byte(s))
	return string(b), err
}
