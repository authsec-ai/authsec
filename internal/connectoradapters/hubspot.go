package connectoradapters

import (
	"context"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
)

func init() { Register(&hubspotAdapter{}) }

// hubspotContacts is the date-versioned contacts API.
const hubspotContacts = "https://api.hubapi.com/crm/objects/2026-09/contacts"

// hubspotAdapter implements HubSpot CRM actions.
type hubspotAdapter struct{}

func (a *hubspotAdapter) Key() string { return "hubspot" }

func (a *hubspotAdapter) Execute(ctx context.Context, cred Credential, req Request) (*Result, error) {
	if req.ActionKey != "getContact" && req.ActionKey != "createContact" {
		return nil, fmt.Errorf("unknown hubspot action %q", req.ActionKey)
	}
	email, err := requiredString(req.Input, "email")
	if err != nil {
		return nil, err
	}
	if addr, perr := mail.ParseAddress(email); perr != nil || addr.Address != email {
		return nil, inputErrorf("email must be one email address")
	}
	if req.ActionKey == "getContact" {
		return doJSON(ctx, http.MethodGet, hubspotContacts+"/"+url.PathEscape(email)+"?idProperty=email", cred, nil)
	}
	props := map[string]string{"email": email}
	for _, k := range []string{"firstname", "lastname", "company", "jobtitle", "phone"} {
		if v := optionalString(req.Input, k); v != "" {
			props[k] = v
		}
	}
	return doJSON(ctx, http.MethodPost, hubspotContacts, cred, map[string]interface{}{"properties": props})
}
