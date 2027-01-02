// Package microsoft is the Microsoft connector's Go side: reading mail of Outlook.com and Microsoft 365 through Microsoft
// Graph (32 Microsoft Graph). Its manifest is api/manifests/microsoft/v1.yaml, which the broker enforces without trusting
// this code.
//
// A connection is one Microsoft account, and every request is below /me, so a credential reaches its own mailbox only,
// never a shared one or one delegated to it. The ops are:
//
//   - microsoft.message.list, microsoft.message.search: messages of a folder, or those matching a search, newest first;
//   - microsoft.message.get: one message with its body as plain text, and its attachments by name;
//   - microsoft.thread.get: the messages of a conversation;
//   - microsoft.folder.list: the mailbox's folders;
//   - microsoft.mail.attachment.download: one attached file.
//
// Message ids are Graph's immutable ids, which stay when a message moves to another folder. The manifest fixes the header
// that asks for them (Prefer: IdType="ImmutableId"), so the broker sends it with every request.
//
// Outputs are projections, never the service's JSON. They carry what the content pipeline needs for the auth_mail item
// class (10 Item classes): sender, subject, date and the automation headers in SignalHeaders.
//
// Like every connector, the package imports only connectors/kit, api and the standard library, and reaches Microsoft
// only through kit.Ctx.
package microsoft

import (
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// ID and Major identify the connector and the manifest major it implements.
const (
	ID    = "microsoft"
	Major = 1
)

// Connector returns the connector's Go side.
func Connector() kit.Connector {
	return kit.Connector{ID: ID, Major: Major,
		Ops: []kit.AnyOp{MessageList, MessageSearch, MessageGet, ThreadGet, FolderList, AttachmentDownload}}
}

// Graph routes, relative to the default fence base https://graph.microsoft.com/v1.0/me.
const (
	routeMessages       = "/messages"
	routeMessage        = "/messages/{id}"
	routeFolderMessages = "/mailFolders/{folder}/messages"
	routeFolders        = "/mailFolders"
	routeChildFolders   = "/mailFolders/{parent}/childFolders"
	routeAttachments    = "/messages/{id}/attachments"
	routeAttachment     = "/messages/{message}/attachments/{attachment_id}"
)

// invalidInput is a refusal of an input the schema let through. reason is fixed text, never the input.
func invalidInput(reason string) error {
	return &kit.CallError{Code: problem.InvalidInput, Reason: reason}
}

// validID reports whether s looks like a Graph id (the get op's input pattern). Ids from answers are checked before they
// go into a path, so a broken or hostile answer can't steer a request.
func validID(s string) bool {
	if s == "" || len(s) > maxID {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' && c != '-' && c != '=' {
			return false
		}
	}
	return true
}

// maxID bounds an id, as the input schemas do.
const maxID = 512
