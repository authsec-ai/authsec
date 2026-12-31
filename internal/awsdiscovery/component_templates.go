package awsdiscovery

import (
	"context"
	_ "embed"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
)

// Complete setup's component templates (AWS unified onboarding P3, design §9,
// wt/CONTRACT-aws-health.md Part U): for an integration that is already
// connected, a trail-only stack and a detector-only stack, each one small
// template the customer launches with Quick Create, so the connector id, the
// event secret, the bindings, scans and graph all stay. Published at
//
//	<base>/aws/components/<ComponentTemplateVersion>/<file>
//
// Both declare ConnectorId (the provenance refresh reads every stack whose
// ConnectorId is the connector, so their resources are recorded as AuthSec's
// own) and AuthSecComponent (trail | guardduty), which keeps them from being
// read as an event stream member (isEventStreamMember).

// ComponentTemplateVersion is the version of both component templates. Must
// match each YAML's Metadata.AuthSec.TemplateVersion and TemplateVersion
// output (the template test checks both).
const ComponentTemplateVersion = "2026-12-19"

// Published file names.
const (
	TrailTemplateFile     = "authsec-aws-trail.yaml"
	GuardDutyTemplateFile = "authsec-aws-guardduty.yaml"
)

// AuthSecComponent parameter values.
const (
	ComponentTrail     = "trail"
	ComponentGuardDuty = "guardduty"
)

// ComponentParam is the parameter that names a component stack.
const ComponentParam = "AuthSecComponent"

// TrailTemplate is the trail-only stack: the event stream template's trail
// and its retained bucket, nothing else.
//
//go:embed authsec-aws-trail.yaml
var TrailTemplate string

// GuardDutyTemplate is the detector-only stack: one detector, every optional
// protection plan DISABLED (GuardDutyDetectorDisabledFeatures).
//
//go:embed authsec-aws-guardduty.yaml
var GuardDutyTemplate string

// TrailStackName is the trail stack of a connector (8 hex of its id).
func TrailStackName(short8 string) string { return "AuthSec-Trail-" + short8 }

// GuardDutyStackName is the detector stack of a connector in a region.
func GuardDutyStackName(short8, region string) string {
	return "AuthSec-GuardDuty-" + short8 + "-" + region
}

// ComponentTemplateURL returns a component template's published URL, or ""
// without a template base URL.
func (c CallbackConfig) ComponentTemplateURL(file string) string {
	if c.TemplateBaseURL == "" {
		return ""
	}
	return c.TemplateBaseURL + "/aws/components/" + ComponentTemplateVersion + "/" + file
}

var (
	componentParamsOnce sync.Once
	trailDeclared       map[string]struct{}
	trailNoEcho         map[string]struct{}
	gdDeclared          map[string]struct{}
	gdNoEcho            map[string]struct{}
)

// ComponentQuickCreateURL builds a Quick Create link for a component
// template (file is TrailTemplateFile or GuardDutyTemplateFile), with every
// AuthSec link's checks.
func ComponentQuickCreateURL(file, region, templateURL, stackName string, params map[string]string) (string, error) {
	componentParamsOnce.Do(func() {
		trailDeclared, trailNoEcho = scanTemplateParameters(TrailTemplate)
		gdDeclared, gdNoEcho = scanTemplateParameters(GuardDutyTemplate)
	})
	switch file {
	case TrailTemplateFile:
		return buildQuickCreateURL(region, templateURL, stackName, params, trailDeclared, trailNoEcho)
	case GuardDutyTemplateFile:
		return buildQuickCreateURL(region, templateURL, stackName, params, gdDeclared, gdNoEcho)
	}
	return "", errors.New("unknown component template " + file)
}

/* ------------------------------ stack reads ------------------------------- */

// AuthSecStack is one live root-or-nested stack of a region as Complete
// setup and the reconnect guard read it (DescribeStacks, every stack of the
// region): only names, ids, statuses, the parameters that tell AuthSec's
// stacks apart and the outputs (never a parameter value beyond those).
type AuthSecStack struct {
	Region          string
	StackID         string
	StackName       string
	StackStatus     string
	RootID          string
	ParentID        string
	ConnectorID     string // ConnectorId parameter ("" when absent)
	Component       string // AuthSecComponent parameter ("" when absent)
	Launcher        bool   // carries MemberTemplateUrl
	Parent          bool   // carries DiscoveryExternalId (the integration stack)
	TemplateVersion string // TemplateVersion output
	Outputs         map[string]string
	CreatedAt       time.Time
}

// Deleting reports whether the stack is being (or was) deleted.
func (s AuthSecStack) Deleting() bool {
	return strings.HasPrefix(s.StackStatus, "DELETE_IN_PROGRESS") || s.StackStatus == "DELETE_COMPLETE"
}

// Nested reports whether the stack is a nested stack of another.
func (s AuthSecStack) Nested() bool {
	return s.ParentID != "" || (s.RootID != "" && s.RootID != s.StackID)
}

// AuthSecStackNamePrefixes are the names AuthSec's links give its stacks.
var AuthSecStackNamePrefixes = []string{
	"AuthSec-Integration-", "AuthSec-Discovery-", "AuthSec-EventStream-", "AuthSec-Enforcement-",
	"AuthSec-Remediation-", "AuthSec-Trail-", "AuthSec-GuardDuty-",
}

// HasAuthSecName reports whether the stack's name is one AuthSec's links give.
func (s AuthSecStack) HasAuthSecName() bool {
	for _, p := range AuthSecStackNamePrefixes {
		if strings.HasPrefix(s.StackName, p) {
			return true
		}
	}
	return false
}

func authSecStackOf(region string, st cfnStack) AuthSecStack {
	s := AuthSecStack{Region: region, StackID: st.StackID, StackName: st.StackName, StackStatus: st.StackStatus,
		RootID: st.RootID, ParentID: st.ParentID}
	for _, p := range st.Parameters {
		switch p.Key {
		case "ConnectorId":
			s.ConnectorID = strings.ToLower(strings.TrimSpace(p.Value))
		case ComponentParam:
			s.Component = strings.TrimSpace(p.Value)
		case "MemberTemplateUrl":
			s.Launcher = true
		case IntegrationParamDiscoveryExternalId:
			s.Parent = true
		}
	}
	for _, o := range st.Outputs {
		if s.Outputs == nil {
			s.Outputs = map[string]string{}
		}
		s.Outputs[o.Key] = o.Value
		if o.Key == "TemplateVersion" {
			s.TemplateVersion = strings.TrimSpace(o.Value)
		}
	}
	if t, err := time.Parse(time.RFC3339, st.CreationTime); err == nil {
		s.CreatedAt = t.UTC()
	}
	return s
}

// DescribeRegionStacks lists every live stack of a region with cfg (a
// discovery role), as AuthSecStack. Stacks of no interest are returned too;
// callers filter.
func DescribeRegionStacks(ctx context.Context, cfg aws.Config, region string) ([]AuthSecStack, error) {
	if err := ValidateRegion(region); err != nil {
		return nil, err
	}
	if cfg.Credentials == nil {
		return nil, errors.New("no AWS credentials")
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	var out []AuthSecStack
	token := ""
	for page := 0; page < describeStacksMaxPages; page++ {
		form := url.Values{"Action": {"DescribeStacks"}, "Version": {"2010-05-15"}}
		if token != "" {
			form.Set("NextToken", token)
		}
		resp, err := describeStacksPage(ctx, cfg, client, region, form.Encode())
		if err != nil {
			return nil, err
		}
		for _, st := range resp.Stacks {
			if st.StackID == "" {
				continue
			}
			out = append(out, authSecStackOf(region, st))
		}
		if resp.NextToken == "" {
			break
		}
		token = resp.NextToken
	}
	return out, nil
}
