package store

import (
	"encoding/json"
	"testing"

	"viakelso.com/kelso/gateway/internal/store/identitydb"
)

// A stale epoch, settlement or missing receipt cannot become an affirmative service result in the permanent record.
func TestRemovalAccessCountsNeedCurrentStoreProof(t *testing.T) {
	for _, tc := range []struct {
		name, connector, broker  string
		proofs                   []identitydb.RemovalAccessProofsRow
		ended, notEnded, unknown int64
	}{
		{"confirmed", "github", "pool", []identitydb.RemovalAccessProofsRow{{BrokerID: "pool", Confirmed: true, ServiceEndings: json.RawMessage(`[{"connection":"connection","service":"github","state":"ended"}]`)}}, 1, 0, 0},
		{"stale epoch", "github", "pool", []identitydb.RemovalAccessProofsRow{{BrokerID: "pool", ServiceEndings: json.RawMessage(`[{"connection":"connection","service":"github","state":"ended"}]`)}}, 0, 0, 1},
		{"operator settlement", "github", "pool", []identitydb.RemovalAccessProofsRow{{BrokerID: "pool"}}, 0, 0, 1},
		{"old pool", "github", "pool", []identitydb.RemovalAccessProofsRow{{BrokerID: "pool", Confirmed: true}}, 0, 0, 1},
		{"former unknown", "github", "pool", []identitydb.RemovalAccessProofsRow{{BrokerID: "pool", Confirmed: true, ServiceEndings: json.RawMessage(`[{"connection":"connection","service":"github","state":"ended"}]`)}, {BrokerID: "former", Confirmed: true}}, 0, 0, 1},
		{"former refused", "github", "pool", []identitydb.RemovalAccessProofsRow{{BrokerID: "pool", Confirmed: true, ServiceEndings: json.RawMessage(`[{"connection":"connection","service":"github","state":"ended"}]`)}, {BrokerID: "former", Confirmed: true, ServiceEndings: json.RawMessage(`[{"connection":"connection","service":"github","state":"not_ended"}]`)}}, 0, 1, 0},
		{"standalone", "github", "standalone", nil, 0, 1, 0},
		{"manual service", "google", "pool", []identitydb.RemovalAccessProofsRow{{BrokerID: "pool", Confirmed: true, ServiceEndings: json.RawMessage(`[{"connection":"connection","service":"google","state":"ended"}]`)}}, 0, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, _ := json.Marshal([]serviceCount{{Service: tc.connector, Page: "https://example.com", Instructions: "End the access."}})
			raw, err := (OutsideServices{Summary: base, Connections: []RemovalAccessInventoryRow{{ID: "connection", Connector: tc.connector, BrokerID: tc.broker}}}).counts(tc.proofs)
			if err != nil {
				t.Fatal(err)
			}
			var got []serviceCount
			if err = json.Unmarshal(raw, &got); err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || got[0].Ended != tc.ended || got[0].NotEnded != tc.notEnded || got[0].NotKnown != tc.unknown {
				t.Fatalf("wrong service counts: %s", raw)
			}
		})
	}
}
