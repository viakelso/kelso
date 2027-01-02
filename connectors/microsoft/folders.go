package microsoft

import (
	"net/url"
	"strconv"

	"viakelso.com/kelso/connectors/kit"
)

// FolderListIn pages through folders.
type FolderListIn struct {
	kit.PageInput
	Parent string `json:"parent,omitempty" kelso:"summary" doc:"List the folders inside this one (inbox, or an id from this op). None: the top folders." jsonschema:"minLength=1,maxLength=512,pattern=^[A-Za-z0-9_=-]+$"`
}

// Folder is one mail folder.
type Folder struct {
	ID        string        `json:"id" doc:"Folder id; microsoft.message.list and microsoft.message.search take it as folder."`
	Name      string        `json:"name" doc:"Folder name, in the mailbox's language."`
	ParentID  string        `json:"parent_id,omitempty" doc:"The folder it is in."`
	Children  int           `json:"children,omitempty" doc:"How many folders are inside; list them with parent."`
	Messages  int           `json:"messages" doc:"How many messages it holds."`
	Unread    int           `json:"unread" doc:"How many of them are not read yet."`
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// FolderList lists mail folders, one level at a time.
var FolderList = kit.Op[FolderListIn, kit.Page[Folder]]{
	ID: "microsoft.folder.list", Version: 1, Title: "List mail folders",
	Summary: "List mail folders in {connection}",
	Run: func(ctx kit.Ctx, in FolderListIn) (kit.Page[Folder], error) {
		none := kit.Page[Folder]{}
		z, err := sizesOf(ctx)
		if err != nil {
			return none, err
		}
		limit := min(z.items, folderPage)
		q := url.Values{"$top": {strconv.Itoa(kit.Limit(in.Limit, limit, limit))},
			"$select": {"id,displayName,parentFolderId,childFolderCount,totalItemCount,unreadItemCount"}}
		served := 0
		if in.Cursor != "" {
			if served, q, err = readCursor(in.Cursor); err != nil {
				return none, err
			}
		}
		opts, route := []kit.RequestOption{kit.QueryValues(q)}, routeFolders
		if in.Parent != "" {
			opts, route = append(opts, kit.Path(in.Parent)), routeChildFolders
		}
		var list struct {
			Value []struct {
				ID       string `json:"id"`
				Name     string `json:"displayName"`
				Parent   string `json:"parentFolderId"`
				Children int    `json:"childFolderCount"`
				Total    int    `json:"totalItemCount"`
				Unread   int    `json:"unreadItemCount"`
			} `json:"value"`
			Next string `json:"@odata.nextLink"`
		}
		if err := do(ctx, ctx.Request("GET", route, opts...), &list); err != nil {
			return none, err
		}
		out := kit.Page[Folder]{Items: make([]Folder, 0, len(list.Value)), PageState: kit.PageState{Complete: true}}
		for _, f := range list.Value {
			if !validID(f.ID) {
				out.Withhold()
				continue
			}
			v := Folder{ID: f.ID, Children: f.Children, Messages: f.Total, Unread: f.Unread}
			if validID(f.Parent) {
				v.ParentID = f.Parent
			}
			v.Name = cutText(oneLine(f.Name), z.chars, "name", &v.Truncated)
			out.Items = append(out.Items, v)
		}
		if list.Next != "" {
			next, err := nextQuery(list.Next)
			if err != nil {
				return none, err
			}
			out.Next, out.Complete = strconv.Itoa(served+len(list.Value))+"?"+next, false
		}
		return out, nil
	},
}

// folderPage is the most folders asked for in one page.
const folderPage = 100
