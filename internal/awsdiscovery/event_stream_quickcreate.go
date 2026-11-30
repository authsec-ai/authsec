package awsdiscovery

import (
	"fmt"
	"sync"
)

// Event stream templates: where they are published, and Quick Create links
// for them (SecOps C1, SPEC-authsec-iga-backend.md §6.1).
//
// Both templates are published under the deployment's template base URL (the
// one the discovery role's Quick Create uses) at a versioned, immutable key:
//
//	<base>/aws/agent-runtime/<AgentEventStreamTemplateVersion>/<file>
//
// The StackSet launcher names the per-region template's URL as its
// MemberTemplateUrl parameter, so the StackSet deploys exactly the version
// published beside it.
//
// The event secret is a NoEcho parameter of both templates: Quick Create
// ignores NoEcho values, and AuthSec never puts a secret in a URL, so a link
// that names EventSecret is refused (buildQuickCreateURL). The customer
// pastes the secret, shown once by AuthSec, into the console.

// Event stream template variants (GET .../event-stream/template?variant=).
const (
	EventStreamVariantRegion   = "region"
	EventStreamVariantStackSet = "stackset"
)

// EventStreamTemplateURLFor returns the published URL of an event stream
// template variant, or "" when the deployment has no template base URL (no
// Quick Create then; the template can still be downloaded).
func (c CallbackConfig) EventStreamTemplateURLFor(variant string) string {
	if c.TemplateBaseURL == "" {
		return ""
	}
	file := AgentEventStreamTemplateFile
	if variant == EventStreamVariantStackSet {
		file = AgentEventStreamStackSetTemplateFile
	}
	return c.TemplateBaseURL + "/aws/agent-runtime/" + AgentEventStreamTemplateVersion + "/" + file
}

var (
	eventStreamParamsOnce sync.Once
	eventStreamDeclared   map[string]struct{}
	eventStreamNoEcho     map[string]struct{}
	stackSetDeclared      map[string]struct{}
	stackSetNoEcho        map[string]struct{}
)

// EventStreamTemplateParameters returns the declared and NoEcho parameters
// of a variant's embedded template.
func EventStreamTemplateParameters(variant string) (declared, noEcho map[string]struct{}) {
	eventStreamParamsOnce.Do(func() {
		eventStreamDeclared, eventStreamNoEcho = scanTemplateParameters(AgentEventStreamTemplate)
		stackSetDeclared, stackSetNoEcho = scanTemplateParameters(AgentEventStreamStackSetTemplate)
	})
	if variant == EventStreamVariantStackSet {
		return stackSetDeclared, stackSetNoEcho
	}
	return eventStreamDeclared, eventStreamNoEcho
}

// EventStreamQuickCreateURL builds a Quick Create link for an event stream
// template variant, with the checks of the discovery link: commercial
// partition, https template, valid stack name, and every parameter declared
// by that variant's embedded template and none NoEcho (so never the secret).
func EventStreamQuickCreateURL(variant, region, templateURL, stackName string, params map[string]string) (string, error) {
	if variant != EventStreamVariantRegion && variant != EventStreamVariantStackSet {
		return "", fmt.Errorf("unknown event stream template variant %q", variant)
	}
	declared, noEcho := EventStreamTemplateParameters(variant)
	return buildQuickCreateURL(region, templateURL, stackName, params, declared, noEcho)
}
