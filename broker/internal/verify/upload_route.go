package verify

import (
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// uploadProtocol is the highest file protocol this broker speaks once it runs upload steps (Hello.file_protocol 2).
const uploadProtocol = grant.UploadProtocol

// uploadRoute is step 8's check of a matched typed route for an upload step (25 Grant and broker): an upload:
// true route runs only as an upload step and an upload step only on such a route (xfer_mismatch), on a connection
// whose ceiling says files: allow (ceiling_denied), on a broker that streams uploads.
func uploadRoute(g grant.Grant, rt manifest.Route, c brokerlocal.Ceiling) *refusal {
	if err := grant.CheckUploadXfer(g, rt.Upload); err != nil {
		return refused(8, err)
	}
	if !brokerlocal.FilesAllowUpload(c) {
		return refusedCode(8, grant.RefusalCeilingDenied)
	}
	if fileProtocol < uploadProtocol {
		return refusedCode(8, grant.RefusalXferMismatch)
	}
	return nil
}
