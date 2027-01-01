package store

import (
	"encoding/json"

	"viakelso.com/kelso/gateway/internal/store/identitydb"
	"viakelso.com/kelso/pkg/poolwire"
)

// OutsideServices carries the inventory only until it is reduced to permanent service counts.
type OutsideServices struct {
	Summary     json.RawMessage
	Connections []RemovalAccessInventoryRow
}

type serviceCount struct {
	Service      string `json:"service"`
	NotEnded     int64  `json:"not_ended"`
	Ended        int64  `json:"ended"`
	NotKnown     int64  `json:"not_known"`
	Page         string `json:"page"`
	Instructions string `json:"instructions"`
}

func (a OutsideServices) counts(proofs []identitydb.RemovalAccessProofsRow) (json.RawMessage, error) {
	counts := []serviceCount{}
	if err := json.Unmarshal(a.Summary, &counts); err != nil {
		return nil, err
	}
	byService := map[string]*serviceCount{}
	for i := range counts {
		c := &counts[i]
		c.NotEnded, c.Ended, c.NotKnown = 0, 0, 0
		byService[c.Service] = c
	}
	type word struct {
		broker    string
		confirmed bool
		items     []poolwire.AccessEnding
	}
	words := make([]word, 0, len(proofs))
	for _, proof := range proofs {
		w := word{broker: proof.BrokerID, confirmed: proof.Confirmed}
		if json.Unmarshal(proof.ServiceEndings, &w.items) != nil {
			w.items = nil
		}
		words = append(words, w)
	}
	for _, connection := range a.Connections {
		c := byService[connection.Connector]
		if c == nil {
			continue
		}
		if c.Service != "github" {
			c.NotEnded++
			continue
		}
		currentPool := false
		for _, w := range words {
			if w.broker == connection.BrokerID {
				currentPool = true
			}
		}
		// A standalone broker receives no ending order, whatever an earlier pool held.
		state := "not_ended"
		if currentPool {
			state = "ended"
		}
		for _, w := range words {
			found := false
			for _, it := range w.items {
				if it.Connection != connection.ID || it.Service != connection.Connector {
					continue
				}
				found = true
				result := it.State
				if !w.confirmed {
					result = "not_known"
				}
				state = worseEnding(state, result)
			}
			if !found && (w.broker == connection.BrokerID || w.items == nil && currentPool) {
				state = worseEnding(state, "not_known")
			}
		}
		switch state {
		case "ended":
			c.Ended++
		case "not_ended":
			c.NotEnded++
		default:
			c.NotKnown++
		}
	}
	return json.Marshal(counts)
}

func worseEnding(a, b string) string {
	if a == "not_ended" || b == "not_ended" {
		return "not_ended"
	}
	if a != "ended" || b != "ended" {
		return "not_known"
	}
	return "ended"
}
