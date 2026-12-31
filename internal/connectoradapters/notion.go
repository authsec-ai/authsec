package connectoradapters

import (
	"context"
	"fmt"
	"net/http"

	"github.com/google/uuid"
)

func init() { Register(&notionAdapter{}) }

var notionHeaders = map[string]string{"Notion-Version": "2026-12-01"}

// notionAdapter implements Notion actions. It reaches only the pages the
// person who connected Notion shared with the integration.
type notionAdapter struct{}

func (a *notionAdapter) Key() string { return "notion" }

func (a *notionAdapter) Execute(ctx context.Context, cred Credential, req Request) (*Result, error) {
	switch req.ActionKey {
	case "search":
		query, err := requiredString(req.Input, "query")
		if err != nil {
			return nil, err
		}
		n, err := optionalInt(req.Input, "page_size", 10, 50)
		if err != nil {
			return nil, err
		}
		return doJSONWith(ctx, http.MethodPost, "https://api.notion.com/v1/search", cred,
			map[string]interface{}{"query": query, "page_size": n}, notionHeaders)
	case "createPage":
		parent, err := requiredString(req.Input, "parent_page_id")
		if err != nil {
			return nil, err
		}
		if _, err := uuid.Parse(parent); err != nil {
			return nil, inputErrorf("parent_page_id must be a page id")
		}
		title, err := requiredString(req.Input, "title")
		if err != nil {
			return nil, err
		}
		page := map[string]interface{}{
			"parent": map[string]string{"type": "page_id", "page_id": parent},
			"properties": map[string]interface{}{"title": map[string]interface{}{
				"title": []interface{}{map[string]interface{}{"text": map[string]string{"content": title}}}}},
		}
		if md := optionalString(req.Input, "markdown"); md != "" {
			page["markdown"] = md
		}
		return doJSONWith(ctx, http.MethodPost, "https://api.notion.com/v1/pages", cred, page, notionHeaders)
	default:
		return nil, fmt.Errorf("unknown notion action %q", req.ActionKey)
	}
}
