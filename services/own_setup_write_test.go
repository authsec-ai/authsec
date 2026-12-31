package services

import (
	"testing"
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
)

// CloudFormation building the integration's own discovery role from
// AuthSec's template (the owner deploying the Quick Create stack) raises no
// D3; any other IAM change on that role, or the same change elsewhere, does.
func TestOwnSetupWriteBoundary(t *testing.T) {
	const acct = "268257862962"
	const role = "AuthSecCloudDiscovery-znnpnwlt"
	env := &agentDetectEnv{
		connectorAccount: acct,
		ownRoles:         map[string]bool{"arn:aws:iam::" + acct + ":role/authseccloud" + "discovery-znnpnwlt": true},
	}
	now := time.Now().UTC()
	base := func(name string, facts map[string]string) agentruntime.Event {
		f := map[string]string{agentruntime.FactRoleName: role}
		for k, v := range facts {
			f[k] = v
		}
		return agentruntime.Event{EventTime: now, EventID: name + "-1", EventType: "AwsApiCall",
			EventSource: "iam.amazonaws.com", EventName: name, AccountID: acct, InvokedBy: "cloudformation.amazonaws.com",
			PrincipalType: "AssumedRole", PrincipalAccountID: acct,
			PrincipalARN: "arn:aws:sts::" + acct + ":assumed-role/OrganizationAccountAccessRole/s", RequestFacts: f}
	}
	x := env.evalContext(agentruntime.Subject{Label: AgentAlertLabelUnresolved}, false, false)
	d3 := func(e agentruntime.Event) bool {
		for _, f := range detect.EvaluateCtx(detect.Config{}, detect.NewBaseline(now), e, now, x) {
			if f.Detection == detect.D3 {
				return true
			}
		}
		return false
	}

	quiet := []agentruntime.Event{
		base("CreateRole", nil),
		base("PutRolePolicy", map[string]string{agentruntime.FactPolicyName: "AuthSecCloudDiscoveryHardDenies"}),
		base("PutRolePolicy", map[string]string{agentruntime.FactPolicyName: "AuthSecCloudDiscoveryAdditionalReads"}),
		base("AttachRolePolicy", map[string]string{agentruntime.FactPolicyARN: "arn:aws:iam::aws:policy/SecurityAudit"}),
	}
	for _, e := range quiet {
		if d3(e) {
			t.Errorf("%s by CloudFormation on AuthSec's own role raised D3", e.EventName)
		}
	}

	loud := map[string]agentruntime.Event{
		"trust change":      base("UpdateAssumeRolePolicy", nil),
		"other policy name": base("PutRolePolicy", map[string]string{agentruntime.FactPolicyName: "Backdoor"}),
		"admin attached":    base("AttachRolePolicy", map[string]string{agentruntime.FactPolicyARN: "arn:aws:iam::aws:policy/AdministratorAccess"}),
	}
	notCFN := base("CreateRole", nil)
	notCFN.InvokedBy = ""
	loud["not by CloudFormation"] = notCFN
	otherRole := base("CreateRole", map[string]string{agentruntime.FactRoleName: "AuthSecCloudDiscovery-other"})
	loud["a role that is not the integration's"] = otherRole
	otherAcct := base("CreateRole", nil)
	otherAcct.AccountID = "111111111111"
	loud["another account"] = otherAcct
	for what, e := range loud {
		if !d3(e) {
			t.Errorf("%s: D3 not raised", what)
		}
	}
}
