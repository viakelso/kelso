package confluence

import "viakelso.com/kelso/connectors/kit"

// --- spaces ---

// Space is the projection of a space.
type Space struct {
	ID   string `json:"id"`
	Key  string `json:"key"`
	Name string `json:"name"`
	// Type is global, personal, collaboration, knowledge_base or another type Confluence names.
	Type        string `json:"type,omitempty" kelso:"view=standard"`
	Status      string `json:"status,omitempty" kelso:"view=standard"`
	Description string `json:"description,omitempty" kelso:"view=standard"`
	Homepage    string `json:"homepage_id,omitempty" kelso:"view=standard"`
	URL         string `json:"url,omitempty" kelso:"view=full"`
}

type jSpace struct {
	ID          string `json:"id"`
	Key         string `json:"key"`
	Name        string `json:"name"`
	Type        string `json:"type"`
	Status      string `json:"status"`
	HomepageID  string `json:"homepageId"`
	Description *struct {
		Plain *struct {
			Value string `json:"value"`
		} `json:"plain"`
	} `json:"description"`
	Links struct {
		WebUI string `json:"webui"`
	} `json:"_links"`
}

func projectSpace(s jSpace, host string) Space {
	out := Space{ID: s.ID, Key: s.Key, Name: s.Name, Type: s.Type, Status: s.Status, Homepage: s.HomepageID,
		URL: siteURL(host, s.Links.WebUI)}
	if s.Description != nil && s.Description.Plain != nil {
		out.Description = s.Description.Plain.Value
	}
	return out
}

// SpaceListIn lists spaces.
type SpaceListIn struct {
	kit.PageInput
	kit.View
}

// SpaceList lists the spaces the account can view, in Confluence's order (by id).
var SpaceList = kit.Op[SpaceListIn, kit.Page[Space]]{
	ID: "atlassian.confluence.space.list", Version: 1, Title: "List spaces", Summary: "List Confluence spaces",
	Run: func(ctx kit.Ctx, in SpaceListIn) (kit.Page[Space], error) {
		if err := cloudOnly(ctx); err != nil {
			return kit.Page[Space]{}, err
		}
		var raw struct {
			Results []jSpace `json:"results"`
			Links   links    `json:"_links"`
		}
		err := do(ctx, request(ctx, "GET", "/spaces", kit.Query("limit", pageLimit(in.Limit)), kit.QueryIf("cursor", in.Cursor),
			kit.Query("description-format", "plain")), &raw)
		if err != nil {
			return kit.Page[Space]{}, err
		}
		host := ctx.Connection().Config["host"]
		page := kit.Page[Space]{Items: make([]Space, 0, len(raw.Results)), Complete: true}
		for _, s := range raw.Results {
			if _, err := canonicalID(s.ID); err != nil {
				page.Withhold() // not a space id: nothing an op could name
				continue
			}
			page.Items = append(page.Items, projectSpace(s, host))
		}
		if page.Next, err = cursorOf(raw.Links.Next); err != nil {
			return kit.Page[Space]{}, err
		}
		return page, nil
	},
}

// SpaceGetIn reads a space.
type SpaceGetIn struct {
	SpaceRef
	kit.View
}

// SpaceGet reads one space by id.
var SpaceGet = kit.Op[SpaceGetIn, Space]{
	ID: "atlassian.confluence.space.get", Version: 1, Title: "Get a space", Summary: "Read Confluence space {space}",
	Targets: spaceTargets,
	Run: func(ctx kit.Ctx, in SpaceGetIn) (Space, error) {
		if err := cloudOnly(ctx); err != nil {
			return Space{}, err
		}
		var s jSpace
		if err := do(ctx, request(ctx, "GET", "/spaces/{space}", kit.Path(in.Space), kit.Query("description-format", "plain")), &s); err != nil {
			return Space{}, err
		}
		if s.ID != in.Space {
			return Space{}, &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: "space not found"}
		}
		return projectSpace(s, ctx.Connection().Config["host"]), nil
	},
}
