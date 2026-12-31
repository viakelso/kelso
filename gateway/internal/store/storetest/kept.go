package storetest

import (
	"encoding/json"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
)

// Keep makes kelso keep scheduled drafts in a workspace, on a connection of their own.
func Keep(t testing.TB, st *store.Store, wsp ids.WorkspaceID, items ...string) {
	t.Helper()
	now, group, con := time.Now(), ids.New(ids.PrefixBrokerGroup), ids.New(ids.PrefixConnection)
	if err := st.WithWorkspace(t.Context(), wsp, func(q *store.Queries) error {
		if _, err := q.BrokerGroupInsert(t.Context(), store.BrokerGroupInsertParams{WorkspaceID: string(wsp), ID: group,
			Name: "drafts", Labels: json.RawMessage(`{}`), RequiredAssurance: "none", Now: now}); err != nil {
			return err
		}
		if _, err := q.ConnectionInsert(t.Context(), store.ConnectionInsertParams{WorkspaceID: string(wsp), ID: con, Label: "drafts",
			Connector: "slack", ConnectorMajor: 1, Scope: "shared", BrokerGroupID: &group, Config: json.RawMessage(`{}`),
			Status: "active", Health: "ok", Origin: "tunnel", Now: now}); err != nil {
			return err
		}
		for _, item := range items {
			if err := q.KeptPut(t.Context(), store.KeptPutParams{WorkspaceID: string(wsp), ConnectionID: con, Op: "slack.draft.renew",
				Item: item, Input: json.RawMessage(`{}`), RenewAt: now, CallID: "call_1", Chain: []string{"usr_1"}, Now: now}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
