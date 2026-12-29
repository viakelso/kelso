package brokerlocal

import "testing"

// The pre-files record shapes: a gateway before file support decodes
// connection records with these types and the same strict decoder (unknown keys refused).
type preFilesCeiling struct {
	Access         string   `cbor:"access"`
	Ops            []string `cbor:"ops"`
	Raw            string   `cbor:"raw"`
	MCP            string   `cbor:"mcp"`
	RootPrincipals []string `cbor:"root_principals,omitempty"`
	Rate           Rate     `cbor:"rate"`
}

type preFilesRecord struct {
	V                  uint                    `cbor:"v"`
	ID                 string                  `cbor:"id"`
	Connector          string                  `cbor:"connector"`
	Major              uint                    `cbor:"major"`
	Config             map[string]string       `cbor:"config"`
	Fence              map[string][]FenceEntry `cbor:"fence"`
	Slots              []string                `cbor:"slots"`
	Scope              string                  `cbor:"scope"`
	Owner              string                  `cbor:"owner,omitempty"`
	Account            string                  `cbor:"account,omitempty"`
	AllowSharedAccount *bool                   `cbor:"allow_shared_account,omitempty"`
	Ceiling            preFilesCeiling         `cbor:"ceiling"`
	Status             string                  `cbor:"status"`
}

type preFilesSettings struct {
	V           uint            `cbor:"v"`
	CreationCap preFilesCeiling `cbor:"creation_cap"`
	MaxInflight uint            `cbor:"max_inflight"`
}

// TestPreFilesGatewayDecodesRecords: a gateway before file support decodes a record or settings
// without file fields, and refuses one with any of them. That is why a broker puts file fields in only under a gateway
// that announces Welcome.file_protocol (HasFileFields, CodeGatewayUpgradeNeeded), and why gateways upgrade first.
func TestPreFilesGatewayDecodesRecords(t *testing.T) {
	n := uint64(1 << 20)
	for _, c := range []struct {
		name    string
		ceiling Ceiling
		ok      bool
	}{
		{"no file fields", DefaultCreationCap(), true},
		{"files", filesCeiling(TierRead, nil), false},
		{"files off with a cap", filesCeiling("", &n), false},
		{"file hosts", filesCeiling("", nil, entry("objects.example", "/b/")), false},
	} {
		if HasFileFields(c.ceiling) == c.ok {
			t.Errorf("%s: HasFileFields = %v", c.name, !c.ok)
		}
		r := baseRecord()
		r.Ceiling = c.ceiling
		b, err := Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var old preFilesRecord
		if err := decodeStrict(b, &old); (err == nil) != c.ok {
			t.Errorf("%s: a pre-files gateway decodes the record: %v", c.name, err)
		}
		s := BrokerSettings{V: Version, CreationCap: c.ceiling, MaxInflight: 8}
		if b, err = Marshal(s); err != nil {
			t.Fatal(err)
		}
		var olds preFilesSettings
		if err := decodeStrict(b, &olds); (err == nil) != c.ok {
			t.Errorf("%s: a pre-files gateway decodes the settings: %v", c.name, err)
		}
	}
}
