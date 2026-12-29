package tunnelhub

import (
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/grant"
)

// filePeer is the gateway's last check before it hands a grant to a broker session (docs/design/25-files.md, Grant and
// verification): a grant with the xfer marker goes only to a broker whose Hello says file_protocol 1 or later. Any
// other broker would refuse it as grant_invalid; the gateway refuses first with broker_upgrade_needed and sends
// nothing. A grant that doesn't parse carries no marker the gate can see; it goes on, and the broker refuses it as
// before.
//
// A mail grant with a file marker (32 Attachments) needs grant.MailFilesProtocol, and an upload of several files
// grant.UploadFilesProtocol (grant.CheckFilePeer).
func filePeer(signed []byte, fileProtocol uint32) error {
	if fileProtocol >= grant.MailFilesProtocol {
		return nil
	}
	if err := grant.CheckSignedFilePeer(signed, fileProtocol); err != nil {
		return kelso.New(problem.BrokerUpgradeNeeded, "the connection's broker does not speak the file protocol of this step")
	}
	return nil
}
