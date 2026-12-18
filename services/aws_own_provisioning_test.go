package services

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
)

// AS-260: AuthSec's own event-stream setup raises no D1, D3 or D4 by
// verified provenance; the same calls on anything else, or anything else on
// the same resources, still do. The UberX events are sanitised copies
// (testdata/cloudtrail/own_stream_*.json: account and ids replaced).

const (
	ownAcct = "210987654321"
	ownConn = "3c2f4e87-0000-4000-8000-000000000001"
)

var (
	ownSingleCreated   = time.Date(2026, 12, 16, 11, 46, 50, 0, time.UTC)
	ownLauncherCreated = time.Date(2026, 12, 16, 13, 0, 0, 0, time.UTC)
	ownMemberCreated   = time.Date(2026, 12, 16, 13, 5, 0, 0, time.UTC)
)

func ownRoleARN(name string) string { return "arn:aws:iam::" + ownAcct + ":role/" + name }

var (
	ownInvokeRole       = "AuthSec-EventStream-3c2f4e87-AuthSecEventInvokeRole-bF5doi589GxS"
	ownAdminRole        = "AuthSecStreamAdmin-" + ownConn
	ownExecRole         = "AuthSecStreamExec-" + ownConn
	ownPlanRole         = "AuthSec-Launch-AuthSecStreamRegionPlanRole-PL1"
	ownPlanFunction     = "AuthSec-Launch-AuthSecStreamRegionPlanFunc-FN1"
	ownMemberInvokeRole = "StackSet-AuthSecEventStream-" + ownConn + "-ab12-AuthSecEventInvokeRole-EU1"
	ownTrail            = "AuthSecAgentRuntime-" + ownConn
)

// ownStacks are the connector's three stacks as DescribeStacks and
// DescribeStackResources report them: the single-region stack of the UberX
// incident, a StackSet launcher and one of its member stacks.
func ownStacks() map[awsdiscovery.EventStreamStack][]awsdiscovery.StackResource {
	res := func(logical, typ, physical string) awsdiscovery.StackResource {
		return awsdiscovery.StackResource{LogicalID: logical, Type: typ, PhysicalID: physical, Status: "CREATE_COMPLETE"}
	}
	stack := func(region, name string, created time.Time, launcher bool) awsdiscovery.EventStreamStack {
		return awsdiscovery.EventStreamStack{Region: region, StackID: "arn:aws:cloudformation:" + region + ":" + ownAcct + ":stack/" + name + "/1",
			StackName: name, StackStatus: "CREATE_COMPLETE", Launcher: launcher, CreatedAt: created, TemplateVersion: "2026-12-16"}
	}
	return map[awsdiscovery.EventStreamStack][]awsdiscovery.StackResource{
		stack("us-east-1", "AuthSec-EventStream-3c2f4e87", ownSingleCreated, false): {
			res("AuthSecEventInvokeRole", "AWS::IAM::Role", ownInvokeRole),
			res("AuthSecEventConnection", "AWS::Events::Connection", "AuthSecEventConnection-Ab12Cd34"),
			res("AuthSecEventApiDestination", "AWS::Events::ApiDestination", "AuthSecEventApiDestination-Xy12"),
			res("AuthSecEventRule", "AWS::Events::Rule", "AuthSecAgentRuntime-"+ownConn),
			// Not AuthSec's logical id: never recorded.
			res("SomethingElse", "AWS::IAM::Role", "SomethingElse-1"),
		},
		stack("us-east-1", "AuthSec-Launch", ownLauncherCreated, true): {
			res("AuthSecStackSetAdministrationRole", "AWS::IAM::Role", ownAdminRole),
			res("AuthSecStackSetExecutionRole", "AWS::IAM::Role", ownExecRole),
			res("AuthSecStreamRegionPlanRole", "AWS::IAM::Role", ownPlanRole),
			res("AuthSecStreamRegionPlanFunction", "AWS::Lambda::Function", ownPlanFunction),
			res("AuthSecTrail", "AWS::CloudTrail::Trail", ownTrail),
			res("AuthSecEventStreamStackSet", "AWS::CloudFormation::StackSet", "AuthSecEventStream-"+ownConn+":5e6f"),
		},
		stack("eu-west-1", "StackSet-AuthSecEventStream-"+ownConn+"-ab12", ownMemberCreated, false): {
			res("AuthSecEventInvokeRole", "AWS::IAM::Role", ownMemberInvokeRole),
			res("AuthSecEventConnection", "AWS::Events::Connection", "AuthSecEventConnection-Eu99"),
		},
	}
}

func ownEnv(t *testing.T, conn uuid.UUID) *agentDetectEnv {
	t.Helper()
	env := &agentDetectEnv{connectorAccount: ownAcct, ownRoles: map[string]bool{}, actuatorRoles: map[string]bool{}}
	for st, rs := range ownStacks() {
		env.managed = append(env.managed, managedRowsOf(conn, ownAcct, st, rs)...)
	}
	return env
}

// ctEvent parses a fixture after mutate changed its JSON.
func ctEvent(t *testing.T, file string, mutate func(m map[string]any)) agentruntime.Event {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "cloudtrail", file))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(m)
	}
	b, _ := json.Marshal(m)
	e, err := agentruntime.ParseCloudTrailRecord(b)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func req(m map[string]any) map[string]any { return m["requestParameters"].(map[string]any) }

func trustDoc(principal string) string {
	return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":` + principal + `,"Action":"sts:AssumeRole"}]}`
}

func policyDoc(actions ...string) string {
	b, _ := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": []any{map[string]any{"Effect": "Allow", "Action": actions, "Resource": "*"}}})
	return string(b)
}

// createRole is CloudFormation's CreateRole of name with trust at at.
func createRole(t *testing.T, name, trust string, at time.Time) agentruntime.Event {
	return ctEvent(t, "own_stream_invoke_role_create.json", func(m map[string]any) {
		req(m)["roleName"], req(m)["assumeRolePolicyDocument"] = name, trust
		m["eventTime"] = at.Format(time.RFC3339)
	})
}

// putPolicy is CloudFormation's PutRolePolicy of policy on name at at.
func putPolicy(t *testing.T, name, policy, doc string, at time.Time) agentruntime.Event {
	return ctEvent(t, "own_stream_invoke_role_put_policy.json", func(m map[string]any) {
		req(m)["roleName"], req(m)["policyName"], req(m)["policyDocument"] = name, policy, doc
		m["eventTime"] = at.Format(time.RFC3339)
	})
}

// cfnCall is another service's call made by CloudFormation (the account
// owner's session) at at.
func cfnCall(t *testing.T, source, name string, params map[string]any, at time.Time) agentruntime.Event {
	return ctEvent(t, "own_stream_invoke_role_put_policy.json", func(m map[string]any) {
		m["eventSource"], m["eventName"], m["requestParameters"] = source, name, params
		m["eventTime"] = at.Format(time.RFC3339)
	})
}

func secretRead(t *testing.T, mutate func(m map[string]any)) agentruntime.Event {
	return ctEvent(t, "own_stream_connection_secret_read.json", mutate)
}

// raised is the detections env's context raises on e for an unresolved
// subject, on a fresh baseline.
func raised(env *agentDetectEnv, e agentruntime.Event) map[detect.ID]string {
	x := env.evalContext(agentruntime.Subject{Label: AgentAlertLabelUnresolved}, false, false)
	now := e.EventTime.Add(time.Minute)
	out := map[detect.ID]string{}
	for _, f := range detect.EvaluateCtx(detect.Config{}, detect.NewBaseline(now.Add(-48*time.Hour)), e, now, x) {
		out[f.Detection] = f.Severity
	}
	return out
}

func TestOwnProvisioningQuietAndLoud(t *testing.T) {
	conn := uuid.MustParse(ownConn)
	env := ownEnv(t, conn)
	none := &agentDetectEnv{connectorAccount: ownAcct, ownRoles: map[string]bool{}, actuatorRoles: map[string]bool{}}
	in := func(base time.Time) time.Time { return base.Add(40 * time.Second) }
	adminARN := ownRoleARN(ownAdminRole)

	selectors := func(advanced string) map[string]any {
		var v any
		_ = json.Unmarshal([]byte(advanced), &v)
		return map[string]any{"trailName": ownTrail, "advancedEventSelectors": v}
	}
	mgmtSelectors := `[{"name":"Management events","fieldSelectors":[{"field":"eventCategory","equals":["Management"]}]},
	                   {"name":"S3 objects","fieldSelectors":[{"field":"eventCategory","equals":["Data"]},{"field":"resources.type","equals":["AWS::S3::Object"]}]}]`

	memberCreate := createRole(t, ownMemberInvokeRole, trustDoc(`{"Service":"events.amazonaws.com"}`), in(ownMemberCreated))
	memberCreate.PrincipalARN = "arn:aws:sts::" + ownAcct + ":assumed-role/" + ownExecRole + "/AWSCloudFormation"
	memberCreate.SessionIssuerARN = ownRoleARN(ownExecRole)

	quiet := map[string]struct {
		e    agentruntime.Event
		want detect.ID // what the same event raises with no provenance
	}{
		"UberX CreateRole of the invoke role":             {ctEvent(t, "own_stream_invoke_role_create.json", nil), detect.D3},
		"UberX PutRolePolicy InvokeAuthSecApiDestination": {ctEvent(t, "own_stream_invoke_role_put_policy.json", nil), detect.D3},
		"StackSet admin role created":                     {createRole(t, ownAdminRole, trustDoc(`{"Service":"cloudformation.amazonaws.com"}`), in(ownLauncherCreated)), detect.D3},
		"StackSet admin role policy":                      {putPolicy(t, ownAdminRole, "AssumeAuthSecStreamExecution", policyDoc("sts:AssumeRole"), in(ownLauncherCreated)), detect.D3},
		"StackSet exec role created":                      {createRole(t, ownExecRole, trustDoc(`{"AWS":"`+adminARN+`"}`), in(ownLauncherCreated)), detect.D3},
		"StackSet exec role policy": {putPolicy(t, ownExecRole, "AuthSecEventStreamResources",
			policyDoc("cloudformation:*", "iam:CreateRole", "iam:PutRolePolicy", "events:PutRule", "secretsmanager:CreateSecret"), in(ownLauncherCreated)), detect.D3},
		"planner role created": {createRole(t, ownPlanRole, trustDoc(`{"Service":"lambda.amazonaws.com"}`), in(ownLauncherCreated)), detect.D3},
		"planner role policy": {putPolicy(t, ownPlanRole, "ListEnabledRegions",
			policyDoc("ec2:DescribeRegions", "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"), in(ownLauncherCreated)), detect.D3},
		"per-region invoke role made by the StackSet": {memberCreate, detect.D3},
		"CreateStackSet passing the admin role": {cfnCall(t, "cloudformation.amazonaws.com", "CreateStackSet",
			map[string]any{"stackSetName": "AuthSecEventStream-" + ownConn, "administrationRoleARN": adminARN, "executionRoleName": ownExecRole},
			in(ownLauncherCreated)), detect.D3},
		"CreateFunction passing the planner role": {cfnCall(t, "lambda.amazonaws.com", "CreateFunction20150331",
			map[string]any{"functionName": ownPlanFunction, "role": ownRoleARN(ownPlanRole), "runtime": "python3.12"},
			in(ownLauncherCreated)), detect.D3},
		"the trail's selectors keep management events": {cfnCall(t, "cloudtrail.amazonaws.com", "PutEventSelectors",
			selectors(mgmtSelectors), in(ownLauncherCreated)), detect.D4},
		"EventBridge's API destinations role reads the connection secret": {secretRead(t, nil), detect.D1},
		"ongoing delivery, a day later": {secretRead(t, func(m map[string]any) {
			m["eventTime"] = "2026-12-17T09:00:00Z"
		}), detect.D1},
		"the member connection's secret in its region": {secretRead(t, func(m map[string]any) {
			m["awsRegion"] = "eu-west-1"
			req(m)["secretId"] = "arn:aws:secretsmanager:eu-west-1:" + ownAcct + ":secret:events!connection/AuthSecEventConnection-Eu99/1-a"
			m["eventTime"] = "2026-12-16T14:00:00Z"
		}), detect.D1},
	}
	for what, c := range quiet {
		if got := raised(none, c.e); got[c.want] == "" {
			t.Errorf("%s: without provenance %s is not raised (%v): the case proves nothing", what, c.want, got)
		}
		got := raised(env, c.e)
		for _, id := range []detect.ID{detect.D1, detect.D3, detect.D4} {
			if got[id] != "" {
				t.Errorf("%s: %s raised on AuthSec's own provisioning", what, id)
			}
		}
	}

	invokeCreate := func(mut func(m map[string]any)) agentruntime.Event {
		return ctEvent(t, "own_stream_invoke_role_create.json", mut)
	}
	// Another connector's stacks are recorded under its own connector:
	// this connector's provenance does not hold them.
	other := uuid.New()
	otherRole := "AuthSec-EventStream-9f9f9f9f-AuthSecEventInvokeRole-OTHER"
	otherRows := managedRowsOf(other, ownAcct, awsdiscovery.EventStreamStack{Region: "us-east-1",
		StackID: "arn:aws:cloudformation:us-east-1:" + ownAcct + ":stack/x/2", CreatedAt: ownSingleCreated},
		[]awsdiscovery.StackResource{{LogicalID: "AuthSecEventInvokeRole", Type: "AWS::IAM::Role", PhysicalID: otherRole}})
	if len(otherRows) != 1 || otherRows[0].ConnectorID != other {
		t.Fatalf("another connector's rows: %+v", otherRows)
	}

	loud := map[string]struct {
		e    agentruntime.Event
		want detect.ID
		sev  string
	}{
		"UpdateAssumeRolePolicy on the invoke role": {cfnCall(t, "iam.amazonaws.com", "UpdateAssumeRolePolicy",
			map[string]any{"roleName": ownInvokeRole, "policyDocument": trustDoc(`{"Service":"events.amazonaws.com"}`)}, in(ownSingleCreated)), detect.D3, ""},
		"PutRolePolicy of another name": {putPolicy(t, ownInvokeRole, "Backdoor", policyDoc("events:InvokeApiDestination"), in(ownSingleCreated)), detect.D3, ""},
		"the template's policy name with wider actions": {putPolicy(t, ownInvokeRole, "InvokeAuthSecApiDestination",
			policyDoc("events:InvokeApiDestination", "iam:PassRole"), in(ownSingleCreated)), detect.D3, ""},
		"AttachRolePolicy AdministratorAccess": {cfnCall(t, "iam.amazonaws.com", "AttachRolePolicy",
			map[string]any{"roleName": ownInvokeRole, "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}, in(ownSingleCreated)), detect.D3, ""},
		"the same CreateRole not made by CloudFormation": {invokeCreate(func(m map[string]any) {
			delete(m["userIdentity"].(map[string]any), "invokedBy")
		}), detect.D3, ""},
		"the same CreateRole outside the stack's window": {invokeCreate(func(m map[string]any) {
			m["eventTime"] = "2026-12-17T11:47:18Z"
		}), detect.D3, ""},
		"the invoke role created trusting more than EventBridge": {invokeCreate(func(m map[string]any) {
			req(m)["assumeRolePolicyDocument"] = trustDoc(`{"Service":"events.amazonaws.com","AWS":"arn:aws:iam::999999999999:root"}`)
		}), detect.D3, ""},
		"an unrelated role named like AuthSec's": {createRole(t, "AuthSec-EventStream-x-AuthSecEventInvokeRole-y",
			trustDoc(`{"Service":"events.amazonaws.com"}`), in(ownSingleCreated)), detect.D3, ""},
		"a role carrying AuthSec's tags with no provenance": {createRole(t, "payments-runner",
			trustDoc(`{"Service":"events.amazonaws.com"}`), in(ownSingleCreated)), detect.D3, ""},
		"another connector's managed role": {createRole(t, otherRole, trustDoc(`{"Service":"events.amazonaws.com"}`), in(ownSingleCreated)), detect.D3, ""},
		"another account": {invokeCreate(func(m map[string]any) {
			m["recipientAccountId"] = "111111111111"
		}), detect.D3, ""},
		"CreateStackSet passing another role": {cfnCall(t, "cloudformation.amazonaws.com", "CreateStackSet",
			map[string]any{"administrationRoleARN": ownRoleARN("SomeAdmin")}, in(ownLauncherCreated)), detect.D3, ""},
		"CreateFunction passing the planner role outside CloudFormation": {func() agentruntime.Event {
			e := cfnCall(t, "lambda.amazonaws.com", "CreateFunction20150331",
				map[string]any{"functionName": "evil", "role": ownRoleARN(ownPlanRole)}, in(ownLauncherCreated))
			e.InvokedBy = ""
			return e
		}(), detect.D3, ""},
		"the AuthSec trail's selectors stop management events": {cfnCall(t, "cloudtrail.amazonaws.com", "PutEventSelectors",
			map[string]any{"trailName": ownTrail, "eventSelectors": []any{map[string]any{"readWriteType": "All", "includeManagementEvents": false}}},
			in(ownLauncherCreated)), detect.D4, detect.SeverityHigh},
		"the API destinations role reads another secret": {secretRead(t, func(m map[string]any) {
			req(m)["secretId"] = "arn:aws:secretsmanager:us-east-1:" + ownAcct + ":secret:prod/db-AbCd"
		}), detect.D1, ""},
		"the API destinations role reads another connection's secret": {secretRead(t, func(m map[string]any) {
			req(m)["secretId"] = "arn:aws:secretsmanager:us-east-1:" + ownAcct + ":secret:events!connection/Other-1/2-b"
		}), detect.D1, ""},
		"the connection secret read in another region than its connection": {secretRead(t, func(m map[string]any) {
			m["awsRegion"] = "eu-west-1"
			req(m)["secretId"] = "arn:aws:secretsmanager:eu-west-1:" + ownAcct + ":secret:events!connection/AuthSecEventConnection-Ab12Cd34/1-a"
		}), detect.D1, ""},
		"another actor reads the connection secret": {secretRead(t, func(m map[string]any) {
			id := m["userIdentity"].(map[string]any)
			delete(id, "invokedBy")
			id["arn"] = "arn:aws:sts::" + ownAcct + ":assumed-role/OrganizationAccountAccessRole/s"
			id["sessionContext"].(map[string]any)["sessionIssuer"].(map[string]any)["arn"] = ownRoleARN("OrganizationAccountAccessRole")
			m["sourceIPAddress"] = "203.0.113.7"
		}), detect.D1, ""},
		"a role named like the API destinations role in another path": {secretRead(t, func(m map[string]any) {
			id := m["userIdentity"].(map[string]any)
			id["sessionContext"].(map[string]any)["sessionIssuer"].(map[string]any)["arn"] = ownRoleARN("AWSServiceRoleForAmazonEventBridgeApiDestinations")
		}), detect.D1, ""},
	}
	for what, c := range loud {
		got := raised(env, c.e)
		if got[c.want] == "" {
			t.Errorf("%s: %s not raised (%v)", what, c.want, got)
		} else if c.sev != "" && got[c.want] != c.sev {
			t.Errorf("%s: %s %s, want %s", what, c.want, got[c.want], c.sev)
		}
	}
}

// The exec role's trust names the admin role of the same stack: recorded
// as that role's ARN, never the template's placeholder.
func TestManagedRowsResolveStackTrust(t *testing.T) {
	env := ownEnv(t, uuid.MustParse(ownConn))
	var execExp, invokeExp awsdiscovery.ManagedExpected
	n := 0
	for i := range env.managed {
		r := &env.managed[i]
		n++
		switch r.PhysicalARN {
		case ownRoleARN(ownExecRole):
			execExp = r.expected()
		case ownRoleARN(ownInvokeRole):
			invokeExp = r.expected()
		}
		if strings.Contains(r.PhysicalARN, "SomethingElse") {
			t.Errorf("a logical id that is not AuthSec's was recorded: %s", r.PhysicalARN)
		}
	}
	if n != 12 {
		t.Errorf("%d rows, want 12", n)
	}
	if len(execExp.TrustPrincipals) != 1 || execExp.TrustPrincipals[0] != "aws:"+ownRoleARN(ownAdminRole) {
		t.Errorf("exec role trust: %v", execExp.TrustPrincipals)
	}
	if invokeExp.PolicyName != "InvokeAuthSecApiDestination" {
		t.Errorf("invoke role: %+v", invokeExp)
	}
	// A stack of another account records nothing.
	if rows := managedRowsOf(uuid.New(), ownAcct, awsdiscovery.EventStreamStack{Region: "us-east-1",
		StackID: "arn:aws:cloudformation:us-east-1:111111111111:stack/x/1", CreatedAt: ownSingleCreated},
		[]awsdiscovery.StackResource{{LogicalID: "AuthSecEventInvokeRole", Type: "AWS::IAM::Role", PhysicalID: "r"}}); len(rows) != 0 {
		t.Errorf("another account's stack recorded: %+v", rows)
	}
}

// A name like AuthSec's only triggers a refresh; with provenance in place
// nothing is missing.
func TestProvenanceMissTrigger(t *testing.T) {
	none := &agentDetectEnv{connectorAccount: ownAcct}
	uberx := ctEvent(t, "own_stream_invoke_role_create.json", nil)
	if !none.provenanceMiss([]agentruntime.Event{uberx}) {
		t.Error("the UberX CreateRole with no provenance did not trigger a refresh")
	}
	if !none.provenanceMiss([]agentruntime.Event{secretRead(t, nil)}) {
		t.Error("the connection secret read with no provenance did not trigger a refresh")
	}
	if ownEnv(t, uuid.MustParse(ownConn)).provenanceMiss([]agentruntime.Event{uberx, secretRead(t, nil)}) {
		t.Error("covered events triggered a refresh")
	}
	plain := createRole(t, "payments-runner", trustDoc(`{"Service":"events.amazonaws.com"}`), ownSingleCreated)
	if none.provenanceMiss([]agentruntime.Event{plain}) {
		t.Error("an ordinary role triggered a refresh")
	}
}

// EventBridge's delivery (UberX: ~100 reads of the connection secret, bursts
// of 31 a minute, by the API destinations role): with provenance a burst
// raises nothing at all -- no finding means no alert and so no case or
// suggested link -- while the evidence sink still stores every event (it is
// a separate sink). The same role's other calls around the read raise
// nothing either, with or without provenance: DescribeSecret and a KMS
// Decrypt made by Secrets Manager on its behalf are not secret reads (D1
// takes only a Decrypt the caller made itself), and its own AssumeRole is
// made by the service (userIdentity AWSService), which the alert sink never
// evaluates.
func TestOwnConnectionSecretDeliveryIsQuiet(t *testing.T) {
	env := ownEnv(t, uuid.MustParse(ownConn))
	x := env.evalContext(agentruntime.Subject{Label: AgentAlertLabelUnresolved}, false, false)
	start := time.Date(2026, 12, 16, 12, 5, 0, 0, time.UTC)
	b := detect.NewBaseline(start.Add(-48 * time.Hour))
	for i := 0; i < 100; i++ {
		at := start.Add(time.Duration(i%31)*time.Second + time.Duration(i/31)*time.Minute)
		e := secretRead(t, func(m map[string]any) {
			m["eventTime"] = at.Format(time.RFC3339)
			m["eventID"] = uuid.NewString()
		})
		if fs := detect.EvaluateCtx(detect.Config{}, b, e, at.Add(time.Second), x); len(fs) != 0 {
			t.Fatalf("read %d raised %+v", i, fs)
		}
	}

	none := &agentDetectEnv{connectorAccount: ownAcct, ownRoles: map[string]bool{}, actuatorRoles: map[string]bool{}}
	describe := secretRead(t, func(m map[string]any) { m["eventName"] = "DescribeSecret" })
	decrypt := secretRead(t, func(m map[string]any) {
		m["eventSource"], m["eventName"] = "kms.amazonaws.com", "Decrypt"
		m["userIdentity"].(map[string]any)["invokedBy"] = "secretsmanager.amazonaws.com"
		m["requestParameters"] = map[string]any{"encryptionContext": map[string]any{"SecretARN": "arn:aws:secretsmanager:us-east-1:" + ownAcct + ":secret:events!connection/x"}}
	})
	for what, e := range map[string]agentruntime.Event{"DescribeSecret": describe, "kms Decrypt by Secrets Manager": decrypt} {
		if got := raised(none, e); len(got) != 0 {
			t.Errorf("%s by the API destinations role raised %v", what, got)
		}
	}
	assume := secretRead(t, func(m map[string]any) {
		m["eventSource"], m["eventName"] = "sts.amazonaws.com", "AssumeRole"
		m["userIdentity"] = map[string]any{"type": "AWSService", "invokedBy": "apidestinations.events.amazonaws.com"}
	})
	if _, _, ok := unresolvedPrincipalKey(assume); ok || assume.Attribution().How != "" {
		t.Error("EventBridge assuming its own role is evaluated as a principal")
	}
}
