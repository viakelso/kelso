package manifest

import (
	"net/url"
	"time"
)

// MCPConfirmations records public service documentation, never a permission for kelso to answer. Unknown choice
// lifetimes remain lasting for eligibility; a local timeout is used when the service documents no duration.
type MCPConfirmations struct {
	URL          string                           `json:"url"`
	ExpiresAfter string                           `json:"expires_after,omitempty"`
	Choices      map[string]MCPConfirmationChoice `json:"choices,omitempty"`
}

type MCPConfirmationChoice struct {
	Lifetime string `json:"lifetime"` // once or lasting, established by the service's public documentation
	Memory   string `json:"memory,omitempty"`
}

func (l *linter) mcpConfirmations(at string, c *MCPConfirmations) {
	if c == nil {
		return
	}
	const code = "mcp_confirmations"
	if u, err := url.Parse(c.URL); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		l.add(at+".url", code, "an https address for the public service documentation")
	}
	if c.ExpiresAfter != "" {
		d, err := time.ParseDuration(c.ExpiresAfter)
		if err != nil || d <= 0 || d > 30*24*time.Hour {
			l.add(at+".expires_after", code, "a documented duration, greater than zero and at most 720h")
		}
	}
	if len(c.Choices) > 32 {
		l.add(at+".choices", code, "at most 32 documented choice values")
	}
	for value, choice := range c.Choices {
		if value == "" || len(value) > 256 || choice.Lifetime != "once" && choice.Lifetime != "lasting" || len(choice.Memory) > 1024 || choice.Lifetime == "once" && choice.Memory != "" {
			l.add(at+".choices", code, "a documented value with lifetime once or lasting; memory applies only to lasting choices")
		}
	}
}
