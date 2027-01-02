package microsoft

import (
	"encoding/json"
	"time"

	"viakelso.com/kelso/connectors/kit"
)

// Graph's error bodies look like {"error": {"code", "message", "innerError"}}. kit.ErrorFor classifies by status and scrubs
// the message; graphError corrects the classes that Graph expresses through codes.

type errorBody struct {
	Error struct {
		Code string `json:"code"`
	} `json:"error"`
}

func graphError(resp *kit.Response, now time.Time) *kit.Error {
	e := kit.ErrorFor(resp, now)
	var b errorBody
	if resp == nil || len(resp.Body) > 64<<10 || json.Unmarshal(resp.Body, &b) != nil {
		return e
	}
	switch b.Error.Code {
	case "ErrorInvalidIdMalformed", "ErrorInvalidIdMalformedEwsIdFormat", "ErrorItemNotFound", "ErrorFolderNotFound":
		e.Class = kit.ErrNotFound // an id of another mailbox, or one that was never an id
	case "MailboxNotEnabledForRESTAPI", "MailboxNotSupportedForRESTAPI":
		// A 404 otherwise, which reads as if the message were missing.
		e.Class, e.Message = kit.ErrConflict, "Microsoft gives no access to a mailbox for this account: it has none, or the mailbox isn't in Exchange Online or Outlook.com"
	}
	return e
}

// do sends one request and decodes a 2xx JSON answer into out; other statuses become a classified *kit.Error.
func do(ctx kit.Ctx, req *kit.Request, out any) error {
	resp, err := ctx.DoRaw(req)
	if err != nil {
		return err
	}
	if resp.Status < 200 || resp.Status > 299 {
		return graphError(resp, now(ctx))
	}
	return kit.Decode(ctx, resp, out)
}

// now is the Ctx's clock when it has one, else the system clock.
func now(ctx kit.Ctx) time.Time {
	if c, ok := ctx.(kit.Clock); ok {
		return c.Now()
	}
	return time.Now()
}
