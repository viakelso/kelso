package brokerlocal_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/passkey"
	"viakelso.com/kelso/pkg/passkey/passkeytest"
)

var updateVectors = flag.Bool("update-vectors", false, "rewrite the shared vectors in api/testvectors")

const connectionVectorFile = "../../api/testvectors/connection.json"

// connectionFile is api/testvectors/connection.json: an owner confirmation (26 Owner-confirmed connections) the web
// admin decodes and whose challenge it recomputes, with an Ed25519 assertion (deterministic) the broker accepts.
type connectionFile struct {
	Description string            `json:"description"`
	Statement   string            `json:"statement"`
	Challenge   string            `json:"challenge"`
	CheckCode   string            `json:"check_code"` // ConfirmationCheckCode(challenge), what the CLI and the page show (28)
	Record      string            `json:"record"`
	Workspace   string            `json:"tenant"`
	Broker      string            `json:"broker"`
	Label       string            `json:"label"`
	Connector   string            `json:"connector"`
	Config      map[string]string `json:"config"`
	FenceURLs   []string          `json:"fence_urls"`
	Now         int64             `json:"now"`
	Approvers   string            `json:"approvers"` // dCBOR approver-set
	Evidence    string            `json:"evidence"`  // dCBOR connection-evidence over the challenge
}

func vectorRecord() brokerlocal.ConnectionRecord {
	port := uint16(8443)
	return brokerlocal.ConnectionRecord{V: 1, ID: "con_01jexampleexampleexample01", Connector: "atlassian", Major: 1,
		Config: map[string]string{"host": "jira.kelso.test"},
		Fence: map[string][]brokerlocal.FenceEntry{"default": {{Scheme: "https", Host: "jira.kelso.test", PathPrefix: "/rest/api/2/"},
			{Scheme: "https", Host: "jira.kelso.test", Port: &port, PathPrefix: "/rest/api/2/"}}},
		Slots: []string{"default"}, Scope: brokerlocal.ScopeShared,
		Ceiling: brokerlocal.Ceiling{Access: brokerlocal.AccessRead, Ops: []string{"*"}, Raw: "deny", MCP: "deny",
			Rate: brokerlocal.Rate{RPS: 5, Burst: 10, Concurrency: 4}}, Status: brokerlocal.StatusActive}
}

func TestConnectionVectors(t *testing.T) {
	rec, err := brokerlocal.Marshal(vectorRecord())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	st, err := brokerlocal.MarshalStatement(brokerlocal.ConnectionStatement{V: 1, Wsp: "ten_vector", Brk: "brk_vector",
		Rec: rec, Label: "jira-dc", Iat: uint64(now.Unix()), Exp: uint64(now.Add(5 * time.Minute).Unix())})
	if err != nil {
		t.Fatal(err)
	}
	seed := sha256.Sum256([]byte("kelso-testvector\x00connection-ed25519"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	cose, _ := dcbor.Marshal(map[int]any{1: 1, 3: passkey.AlgEdDSA, -1: 6, -2: []byte(priv.Public().(ed25519.PublicKey))})
	set := brokerlocal.ApproverSet{V: 1, RPID: rpID, Origin: origin, Approvers: []brokerlocal.Approver{
		{User: "usr_owner", Cred: []byte("cred-connection-ed25519"), Key: cose, Name: "laptop"}}}
	pins, err := brokerlocal.MarshalApproverSet(set)
	if err != nil {
		t.Fatal(err)
	}
	ch := brokerlocal.ConfirmationChallenge(st)
	rp := sha256.Sum256([]byte(rpID))
	ad := binary.BigEndian.AppendUint32(append(rp[:], passkey.FlagUP|passkey.FlagUV), 1)
	cdj := passkeytest.ClientData(ch, origin)
	cdh := sha256.Sum256(cdj)
	ev, err := brokerlocal.MarshalEvidence(brokerlocal.ConnectionEvidence{Cred: set.Approvers[0].Cred, AD: ad, CDJ: cdj,
		Sig: ed25519.Sign(priv, append(slices.Clone(ad), cdh[:]...))})
	if err != nil {
		t.Fatal(err)
	}
	want := connectionFile{
		Description: "Owner confirmation (api/cddl/broker-local.cddl connection-statement): statement is deterministic CBOR " +
			"carrying the exact connection record; challenge = SHA-256(\"kelso-connection-v1\" || statement). evidence is an " +
			"Ed25519 WebAuthn assertion over it by the approver in approvers, valid at now. check_code = " +
			"base32(SHA-256(\"kelso connection check\\0\" || challenge))[:6] as XXX-XXX. Binary values are hex.",
		Statement: hex.EncodeToString(st), Challenge: hex.EncodeToString(ch), CheckCode: brokerlocal.ConfirmationCheckCode(ch), Record: hex.EncodeToString(rec),
		Workspace: "ten_vector", Broker: "brk_vector", Label: "jira-dc", Connector: "atlassian", Config: map[string]string{"host": "jira.kelso.test"},
		FenceURLs: []string{"https://jira.kelso.test/rest/api/2/", "https://jira.kelso.test:8443/rest/api/2/"},
		Now:       now.Unix() + 60, Approvers: hex.EncodeToString(pins), Evidence: hex.EncodeToString(ev),
	}
	if *updateVectors {
		b, _ := json.MarshalIndent(want, "", "  ")
		if err := os.WriteFile(connectionVectorFile, append(b, '\n'), 0o644); err != nil { //nolint:gosec // a repository file
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(connectionVectorFile)
	if err != nil {
		t.Fatal(err)
	}
	var got connectionFile
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Statement != want.Statement || got.Challenge != want.Challenge || got.CheckCode != want.CheckCode || got.Evidence != want.Evidence || got.Approvers != want.Approvers {
		t.Fatal("api/testvectors/connection.json is stale: go test ./brokerlocal -run TestConnectionVectors -update-vectors")
	}
	gst, _ := hex.DecodeString(got.Statement)
	gev, _ := hex.DecodeString(got.Evidence)
	gpins, _ := hex.DecodeString(got.Approvers)
	ps, err := brokerlocal.DecodeApproverSet(gpins)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := brokerlocal.VerifyConfirmation(gst, gev, brokerlocal.Expect{Workspace: got.Workspace, Broker: got.Broker,
		Object: rec, Now: time.Unix(got.Now, 0)}, ps); err != nil {
		t.Fatal(err)
	}
}
