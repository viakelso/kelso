package tunnel

import (
	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/watch"
)

// This file holds two of the broker's watch frames: the SourceStatus frame that
// reports a source's health to the gateway (tunnel.proto BrokerFrame.source_status), and the BudgetShare frame that
// reports a connection's shared poll budget (BrokerFrame.budget_share).

var (
	_ watch.StatusSender = sessionSender{}
	_ watch.BudgetSender = sessionSender{}
)

// SendSourceStatus sends a source's state on the session.
func (x sessionSender) SendSourceStatus(st *brokerv1.SourceStatus) error {
	if !x.s.send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_SourceStatus{SourceStatus: st}}) {
		return watch.ErrNoSession
	}
	return nil
}

// SendBudgetShare sends which poll budget a connection draws on.
func (x sessionSender) SendBudgetShare(b *brokerv1.BudgetShare) error {
	if !x.s.send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_BudgetShare{BudgetShare: b}}) {
		return watch.ErrNoSession
	}
	return nil
}
