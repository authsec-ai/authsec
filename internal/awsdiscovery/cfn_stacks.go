package awsdiscovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

/* cfn_stacks.go: is the event stream's stack there? (SPEC-authsec-iga-backend
   §5.4 item 5; SecOps review fix F4: "stack found" from CloudFormation, not
   inferred from the first delivery.)

   One read per region with the connector's discovery role:
   cloudformation:DescribeStacks (no stack name: every live stack of the
   region, paginated). The stream's member stack -- launched alone or as a
   StackSet instance, whatever the customer named it -- is the one whose
   ConnectorId parameter is the connector and which is not the StackSet
   launcher (the launcher carries MemberTemplateUrl).

   The SDK's CloudFormation module is not a dependency of this build, so the
   call is the Query API (Action=DescribeStacks, Version=2010-05-15) signed
   with SigV4 from the role's credentials -- the same call the SDK makes.
   cloudformation:DescribeStacks is in the discovery role from template
   2026-12-01 (StackStatusRead); SecurityAudit grants it too
   (cloudformation:DescribeStack*), so older stacks normally have it. */

// Stack states as the setup read reports them.
const (
	StackFound      = "found"       // a complete stack (create/update/import complete)
	StackInProgress = "in_progress" // being created or updated
	StackFailed     = "failed"      // failed, rolled back, or being deleted
	StackNotFound   = "not_found"   // no stack of this connector in the region
)

// ErrStackReadDenied is DescribeStacks refused to the discovery role.
var ErrStackReadDenied = errors.New("the discovery role may not call cloudformation:DescribeStacks (update the discovery stack to template 2026-12-01)")

// StackStatus is the event stream stack of one region.
type StackStatus struct {
	Region      string     `json:"region"`
	State       string     `json:"state"`
	StackName   string     `json:"stack_name,omitempty"`
	StackStatus string     `json:"stack_status,omitempty"`
	At          *time.Time `json:"at,omitempty"`
	// StackID is the stack's ARN.
	StackID string `json:"stack_id,omitempty"`
	// Parameters are the stack's non-secret choices AuthSec reads
	// (StackChoiceParameters: CreateTrail, ForwardGuardDutyFindings,
	// ForwardAllManagementEvents); never EventSecret.
	Parameters map[string]string `json:"parameters,omitempty"`
	// Outputs are the stack's outputs (RuleArn, ApiDestinationArn,
	// DeadLetterQueueUrl, TrailArn, GuardDutyRuleArn, ...).
	Outputs map[string]string `json:"outputs,omitempty"`
	// Launcher is the region's StackSet launcher stack of this connector, when
	// there is one (it carries MemberTemplateUrl; it creates the trail).
	Launcher *StackStatus `json:"launcher,omitempty"`
}

// StackChoiceParameters are the stack parameters a read keeps.
var StackChoiceParameters = []string{"CreateTrail", "ForwardGuardDutyFindings", "ForwardAllManagementEvents"}

// CloudFormationEndpoint is the regional endpoint (tests replace it).
var CloudFormationEndpoint = func(region string) string {
	host := "cloudformation." + region + ".amazonaws.com"
	if PartitionForRegion(region) == PartitionChina {
		host += ".cn"
	}
	return "https://" + host + "/"
}

type cfnParameter struct {
	Key   string `xml:"ParameterKey"`
	Value string `xml:"ParameterValue"`
}

type cfnOutput struct {
	Key   string `xml:"OutputKey"`
	Value string `xml:"OutputValue"`
}

type cfnStack struct {
	StackID         string         `xml:"StackId"`
	StackName       string         `xml:"StackName"`
	StackStatus     string         `xml:"StackStatus"`
	RootID          string         `xml:"RootId"`
	ParentID        string         `xml:"ParentId"`
	CreationTime    string         `xml:"CreationTime"`
	LastUpdatedTime string         `xml:"LastUpdatedTime"`
	Parameters      []cfnParameter `xml:"Parameters>member"`
	Outputs         []cfnOutput    `xml:"Outputs>member"`
}

// statusOf is a stack's StackStatus with its kept parameters and outputs.
func statusOf(region string, st cfnStack) StackStatus {
	s := StackStatus{Region: region, State: StackStateFor(st.StackStatus), StackName: st.StackName, StackStatus: st.StackStatus,
		StackID: st.StackID}
	for _, ts := range []string{st.LastUpdatedTime, st.CreationTime} {
		if t, err := time.Parse(time.RFC3339, ts); err == nil {
			t = t.UTC()
			s.At = &t
			break
		}
	}
	for _, p := range st.Parameters {
		for _, k := range StackChoiceParameters {
			if p.Key == k {
				if s.Parameters == nil {
					s.Parameters = map[string]string{}
				}
				s.Parameters[k] = strings.TrimSpace(p.Value)
			}
		}
	}
	for _, o := range st.Outputs {
		if s.Outputs == nil {
			s.Outputs = map[string]string{}
		}
		s.Outputs[o.Key] = o.Value
	}
	return s
}

type describeStacksResponse struct {
	Stacks    []cfnStack `xml:"DescribeStacksResult>Stacks>member"`
	NextToken string     `xml:"DescribeStacksResult>NextToken"`
}

type cfnErrorResponse struct {
	Code    string `xml:"Error>Code"`
	Message string `xml:"Error>Message"`
}

const describeStacksMaxPages = 20

// DescribeEventStreamStack finds connectorID's event stream member stack in
// region with cfg (the connector's discovery role).
func DescribeEventStreamStack(ctx context.Context, cfg aws.Config, region, connectorID string) (out StackStatus, err error) {
	out = StackStatus{Region: region, State: StackNotFound}
	if err := ValidateRegion(region); err != nil {
		return out, err
	}
	if cfg.Credentials == nil {
		return out, errors.New("no AWS credentials")
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	token := ""
	var launcher *StackStatus
	defer func() {
		if err == nil {
			out.Launcher = launcher
		}
	}()
	for page := 0; page < describeStacksMaxPages; page++ {
		form := url.Values{"Action": {"DescribeStacks"}, "Version": {"2010-05-15"}}
		if token != "" {
			form.Set("NextToken", token)
		}
		resp, err := describeStacksPage(ctx, cfg, client, region, form.Encode())
		if err != nil {
			return out, err
		}
		for _, st := range resp.Stacks {
			if isEventStreamLauncher(st, connectorID) {
				l := statusOf(region, st)
				if launcher == nil || stackRank(l.State) > stackRank(launcher.State) {
					launcher = &l
				}
				continue
			}
			if !isEventStreamMember(st, connectorID) {
				continue
			}
			s := statusOf(region, st)
			// The best state wins when a region somehow has two.
			if stackRank(s.State) > stackRank(out.State) {
				out = s
			}
		}
		if resp.NextToken == "" {
			break
		}
		token = resp.NextToken
	}
	return out, nil
}

func describeStacksPage(ctx context.Context, cfg aws.Config, client aws.HTTPClient, region, body string) (*describeStacksResponse, error) {
	raw, err := cfnQuery(ctx, cfg, client, region, body, "DescribeStacks", ErrStackReadDenied)
	if err != nil {
		return nil, err
	}
	var out describeStacksResponse
	if err := xml.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("cloudformation DescribeStacks in %s: unreadable answer: %v", region, err)
	}
	return &out, nil
}

// cfnQuery makes one CloudFormation Query API call (body is the form) signed
// with cfg's credentials and returns the answer; an authorization refusal is
// denied.
func cfnQuery(ctx context.Context, cfg aws.Config, client aws.HTTPClient, region, body, action string, denied error) ([]byte, error) {
	creds, err := cfg.Credentials.Retrieve(ctx)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, CloudFormationEndpoint(region), strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	sum := sha256.Sum256([]byte(body))
	if err := v4.NewSigner().SignHTTP(ctx, creds, req, hex.EncodeToString(sum[:]), "cloudformation", region, time.Now().UTC()); err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		var e cfnErrorResponse
		_ = xml.Unmarshal(raw, &e)
		if e.Code == "AccessDenied" || e.Code == "AccessDeniedException" || e.Code == "UnauthorizedOperation" {
			return nil, denied
		}
		if e.Code == "" {
			e.Code = res.Status
		}
		return nil, fmt.Errorf("cloudformation %s in %s: %s", action, region, e.Code)
	}
	return raw, nil
}

// isEventStreamMember: the stack's ConnectorId parameter is connectorID and
// it is not the StackSet launcher, nor the unified onboarding's parent stack
// (which carries ConnectorId for its monitoring child; DESIGN §9).
func isEventStreamMember(st cfnStack, connectorID string) bool {
	match, launcher := false, false
	for _, p := range st.Parameters {
		switch p.Key {
		case "ConnectorId":
			match = strings.EqualFold(strings.TrimSpace(p.Value), connectorID)
		case "MemberTemplateUrl":
			launcher = true
		case ComponentParam:
			// Complete setup's trail-only / detector-only stack (P3):
			// AuthSec's, never the event stream.
			return false
		}
	}
	return match && !launcher && !isIntegrationParent(st)
}

// isIntegrationParent: the unified onboarding's parent stack, told apart by
// its DiscoveryExternalId parameter (no event stream template declares it).
func isIntegrationParent(st cfnStack) bool {
	for _, p := range st.Parameters {
		if p.Key == "DiscoveryExternalId" {
			return true
		}
	}
	return false
}

// DescribeStackByID reads one stack by its id (the unified onboarding's root
// stack) with cfg (the connector's discovery role). StackNotFound when AWS
// has no such stack.
func DescribeStackByID(ctx context.Context, cfg aws.Config, region, stackID string) (StackStatus, error) {
	out := StackStatus{Region: region, State: StackNotFound, StackID: stackID}
	if err := ValidateRegion(region); err != nil {
		return out, err
	}
	if cfg.Credentials == nil {
		return out, errors.New("no AWS credentials")
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	form := url.Values{"Action": {"DescribeStacks"}, "Version": {"2010-05-15"}, "StackName": {stackID}}
	resp, err := describeStacksPage(ctx, cfg, client, region, form.Encode())
	if err != nil {
		if strings.Contains(err.Error(), "ValidationError") {
			return out, nil // "Stack with id ... does not exist"
		}
		return out, err
	}
	for _, st := range resp.Stacks {
		if st.StackID == stackID {
			return statusOf(region, st), nil
		}
	}
	return out, nil
}

// isEventStreamLauncher: the connector's StackSet launcher (ConnectorId is
// connectorID and it carries MemberTemplateUrl), stand-alone or the
// integration stack's Monitoring child.
func isEventStreamLauncher(st cfnStack, connectorID string) bool {
	match, launcher, parent := eventStreamStackKind(st, connectorID)
	return match && launcher && !parent
}

// eventStreamStackKind reads the parameters that tell AuthSec's stacks of a
// connector apart: ConnectorId (match), MemberTemplateUrl (the launcher) and
// DiscoveryExternalId (only the integration stack declares it; the core
// track's isIntegrationParent reads the same parameter).
func eventStreamStackKind(st cfnStack, connectorID string) (match, launcher, parent bool) {
	for _, p := range st.Parameters {
		switch p.Key {
		case "ConnectorId":
			match = strings.EqualFold(strings.TrimSpace(p.Value), connectorID)
		case "MemberTemplateUrl":
			launcher = true
		case IntegrationParamDiscoveryExternalId:
			parent = true
		}
	}
	return match, launcher, parent
}

// StackStateFor maps a CloudFormation StackStatus to a setup state.
func StackStateFor(status string) string {
	switch status {
	case "CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE":
		return StackFound
	case "CREATE_IN_PROGRESS", "UPDATE_IN_PROGRESS", "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS", "REVIEW_IN_PROGRESS",
		"IMPORT_IN_PROGRESS", "UPDATE_ROLLBACK_IN_PROGRESS", "UPDATE_ROLLBACK_COMPLETE_CLEANUP_IN_PROGRESS", "IMPORT_ROLLBACK_IN_PROGRESS":
		return StackInProgress
	case "DELETE_COMPLETE":
		return StackNotFound
	}
	return StackFailed // CREATE_FAILED, ROLLBACK_*, DELETE_IN_PROGRESS/FAILED, UPDATE_FAILED, UPDATE_ROLLBACK_FAILED, ...
}

func stackRank(s string) int {
	switch s {
	case StackFound:
		return 3
	case StackInProgress:
		return 2
	case StackFailed:
		return 1
	}
	return 0
}
