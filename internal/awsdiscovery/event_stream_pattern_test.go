package awsdiscovery_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/awsenforce/enforcetest"
)

// AS-270: the event stream rule must not forward EventBridge's own reads of
// the connection's secret (made on every delivery, so each forwarded read is
// one more delivery: a loop), and must still forward everything else it
// forwarded before, another principal's GetSecretValue (D1) above all.
//
// The rule's EventPattern is resolved from the embedded template (both
// values of ForwardAllManagementEvents) and evaluated by a small matcher
// that follows EventBridge's documented content-filter semantics (the same
// answers `aws events test-event-pattern` gives for these filters):
//   - every field of a pattern object must match (AND); $or: any branch;
//   - a leaf is a list of filters, any of which may match (OR); a value
//     filter, a prefix or an anything-but never matches an absent field;
//     {exists: false} matches only an absent field;
//   - an array value in the event matches when any element matches.

// testInvokeRoleARN stands for the stack's own invoke role: the value
// CloudFormation gives `!GetAtt AuthSecEventInvokeRole.Arn` (AS-334).
const testInvokeRoleARN = "arn:aws:iam::268257862962:role/StackSet-AuthSecEventStream--AuthSecEventInvokeRole-YgNLo8qgxY"

// resolvePattern resolves Fn::If on ForwardAllCond, Ref MantleEventSource
// (its default), Fn::GetAtt AuthSecEventInvokeRole.Arn (testInvokeRoleARN)
// and drops AWS::NoValue.
func resolvePattern(v any, forwardAll bool, mantle string) (any, bool) {
	switch x := v.(type) {
	case map[string]any:
		if ga, ok := x["Fn::GetAtt"].([]any); ok && len(x) == 1 {
			if len(ga) != 2 || ga[0] != "AuthSecEventInvokeRole" || ga[1] != "Arn" {
				panic(fmt.Sprintf("unexpected Fn::GetAtt %v in the event pattern", ga))
			}
			return testInvokeRoleARN, true
		}
		if args, ok := x["Fn::If"].([]any); ok && len(args) == 3 {
			if args[0] != "ForwardAllCond" {
				panic(fmt.Sprintf("unexpected condition %v in the event pattern", args[0]))
			}
			if forwardAll {
				return resolvePattern(args[1], forwardAll, mantle)
			}
			return resolvePattern(args[2], forwardAll, mantle)
		}
		if r, ok := x["Ref"].(string); ok && len(x) == 1 {
			switch r {
			case "AWS::NoValue":
				return nil, false
			case "MantleEventSource":
				return mantle, true
			}
			panic("unexpected Ref " + r)
		}
		out := map[string]any{}
		for k, e := range x {
			if r, ok := resolvePattern(e, forwardAll, mantle); ok {
				out[k] = r
			}
		}
		return out, true
	case []any:
		out := []any{}
		for _, e := range x {
			if r, ok := resolvePattern(e, forwardAll, mantle); ok {
				out = append(out, r)
			}
		}
		return out, true
	}
	return v, true
}

func eventPattern(t *testing.T, forwardAll bool) map[string]any {
	t.Helper()
	tpl, err := enforcetest.ParseTemplate(awsdiscovery.AgentEventStreamTemplate)
	if err != nil {
		t.Fatal(err)
	}
	mantle, _ := enforcetest.Dig(tpl, "Parameters", "MantleEventSource", "Default").(string)
	raw := enforcetest.Dig(tpl, "Resources", "AuthSecEventRule", "Properties", "EventPattern")
	p, _ := resolvePattern(raw, forwardAll, mantle)
	m, ok := p.(map[string]any)
	if !ok {
		t.Fatalf("event pattern is not an object: %T", p)
	}
	if !forwardAll {
		return m
	}
	// Forward-all mode adds AuthSecEventRuleAll (its own rule since the
	// 2048-character EventPattern limit): what AuthSec receives is the union
	// of both rules' branches (detail-type is the same in both).
	all := rulePattern(t, "AuthSecEventRuleAll", true)
	or, _ := enforcetest.Dig(m, "detail", "$or").([]any)
	more, _ := enforcetest.Dig(all, "detail", "$or").([]any)
	detail, _ := m["detail"].(map[string]any)
	detail["$or"] = append(append([]any{}, more...), or...)
	return m
}

// rulePattern is one rule's resolved EventPattern.
func rulePattern(t *testing.T, rule string, forwardAll bool) map[string]any {
	t.Helper()
	tpl, err := enforcetest.ParseTemplate(awsdiscovery.AgentEventStreamTemplate)
	if err != nil {
		t.Fatal(err)
	}
	mantle, _ := enforcetest.Dig(tpl, "Parameters", "MantleEventSource", "Default").(string)
	raw := enforcetest.Dig(tpl, "Resources", rule, "Properties", "EventPattern")
	p, _ := resolvePattern(raw, forwardAll, mantle)
	m, ok := p.(map[string]any)
	if !ok {
		t.Fatalf("%s event pattern is not an object: %T", rule, p)
	}
	return m
}

// matchPattern reports whether event (a decoded JSON object, or nil when
// absent) matches pattern object p.
func matchPattern(p map[string]any, event any) bool {
	ev, _ := event.(map[string]any)
	for k, want := range p {
		if k == "$or" {
			branches, _ := want.([]any)
			matched := false
			for _, b := range branches {
				if bm, ok := b.(map[string]any); ok && matchPattern(bm, event) {
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
			continue
		}
		val, present := ev[k]
		switch w := want.(type) {
		case map[string]any:
			if !matchPattern(w, val) {
				return false
			}
		case []any:
			if !matchLeaf(w, val, present) {
				return false
			}
		default:
			panic(fmt.Sprintf("pattern field %s is neither an object nor a list", k))
		}
	}
	return true
}

func matchLeaf(filters []any, val any, present bool) bool {
	values := []any{val}
	if arr, ok := val.([]any); ok {
		values = arr
	}
	for _, f := range filters {
		if fm, ok := f.(map[string]any); ok {
			if ex, ok := fm["exists"].(bool); ok {
				if ex == present {
					return true
				}
				continue
			}
			if !present {
				continue
			}
			for _, v := range values {
				if ab, ok := fm["anything-but"]; ok {
					excluded := ab
					list, isList := ab.([]any)
					if !isList {
						list = []any{excluded}
					}
					hit := false
					for _, x := range list {
						if fmt.Sprint(x) == fmt.Sprint(v) {
							hit = true
						}
					}
					if !hit {
						return true
					}
				} else if pre, ok := fm["prefix"].(string); ok {
					if s, ok := v.(string); ok && strings.HasPrefix(s, pre) {
						return true
					}
				} else {
					panic(fmt.Sprintf("unsupported filter %v", fm))
				}
			}
			continue
		}
		if !present {
			continue
		}
		for _, v := range values {
			if fmt.Sprint(f) == fmt.Sprint(v) {
				return true
			}
		}
	}
	return false
}

func cloudTrailEvent(t *testing.T, detail string) map[string]any {
	t.Helper()
	var d map[string]any
	if err := json.Unmarshal([]byte(detail), &d); err != nil {
		t.Fatal(err)
	}
	return map[string]any{"detail-type": "AWS API Call via CloudTrail", "source": "aws.secretsmanager", "detail": d}
}

const (
	// The UberX evidence (2026-12-16): EventBridge reads the connection's
	// secret through its service-linked role on a delivery.
	slrSecretRead = `{"eventVersion":"1.11","eventSource":"secretsmanager.amazonaws.com","eventName":"GetSecretValue",
	  "eventCategory":"Management","readOnly":true,"sourceIPAddress":"apidestinations.events.amazonaws.com",
	  "userAgent":"apidestinations.events.amazonaws.com",
	  "userIdentity":{"type":"AssumedRole","invokedBy":"apidestinations.events.amazonaws.com",
	    "arn":"arn:aws:sts::268257862962:assumed-role/AWSServiceRoleForAmazonEventBridgeApiDestinations/x",
	    "sessionContext":{"sessionIssuer":{"type":"Role","userName":"AWSServiceRoleForAmazonEventBridgeApiDestinations",
	      "arn":"arn:aws:iam::268257862962:role/aws-service-role/apidestinations.events.amazonaws.com/AWSServiceRoleForAmazonEventBridgeApiDestinations"}}},
	  "requestParameters":{"secretId":"arn:aws:secretsmanager:us-east-1:268257862962:secret:events!connection/AuthSecEventConnection-abc/uuid"}}`
	// The same service assuming its role (if CloudTrail logs it), and a
	// DescribeSecret by it: the same invokedBy, so the same exclusion.
	slrAssumeRole = `{"eventSource":"sts.amazonaws.com","eventName":"AssumeRole","eventCategory":"Management","readOnly":true,
	  "sourceIPAddress":"apidestinations.events.amazonaws.com",
	  "userIdentity":{"type":"AWSService","invokedBy":"apidestinations.events.amazonaws.com"}}`
	slrDescribeSecret = `{"eventSource":"secretsmanager.amazonaws.com","eventName":"DescribeSecret","eventCategory":"Management","readOnly":true,
	  "userIdentity":{"type":"AssumedRole","invokedBy":"apidestinations.events.amazonaws.com"}}`
	// Another principal (a workload's role) reading a secret: D1 needs it.
	workloadSecretRead = `{"eventSource":"secretsmanager.amazonaws.com","eventName":"GetSecretValue","eventCategory":"Management","readOnly":true,
	  "sourceIPAddress":"203.0.113.7","userAgent":"Boto3/1.34",
	  "userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::268257862962:assumed-role/agent/i-1"}}`
	// Another principal reading EventBridge's own connection secret by hand.
	personConnectionSecretRead = `{"eventSource":"secretsmanager.amazonaws.com","eventName":"GetSecretValue","eventCategory":"Management","readOnly":true,
	  "sourceIPAddress":"198.51.100.4","userAgent":"aws-cli/2.15",
	  "userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::268257862962:user/mallory"},
	  "requestParameters":{"secretId":"events!connection/AuthSecEventConnection-abc/uuid"}}`
	// A secret read another AWS service makes for a principal (a Lambda
	// environment, CloudFormation dynamic reference): not EventBridge.
	serviceSecretRead = `{"eventSource":"secretsmanager.amazonaws.com","eventName":"GetSecretValue","eventCategory":"Management","readOnly":true,
	  "userIdentity":{"type":"AssumedRole","invokedBy":"cloudformation.amazonaws.com"}}`
	// An ordinary management write.
	iamCreateRole = `{"eventSource":"iam.amazonaws.com","eventName":"CreateRole","eventCategory":"Management","readOnly":false,
	  "userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::268257862962:user/alice"}}`
	// A management event of a service outside the selection (EC2).
	ec2RunInstances = `{"eventSource":"ec2.amazonaws.com","eventName":"RunInstances","eventCategory":"Management","readOnly":false,
	  "userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::268257862962:user/alice"}}`
	// The busy-source selection is unchanged: a workload's KMS Decrypt.
	workloadDecrypt = `{"eventSource":"kms.amazonaws.com","eventName":"Decrypt","eventCategory":"Management","readOnly":true,
	  "userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::268257862962:assumed-role/agent/i-1"}}`
	// A model call (always forwarded).
	modelCall = `{"eventSource":"bedrock.amazonaws.com","eventName":"Converse","eventCategory":"Management","readOnly":true,
	  "userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::268257862962:assumed-role/agent/i-1"}}`

	// AS-334: EventBridge assumes the stack's own invoke role to deliver
	// (one per delivery). Formatted with testInvokeRoleARN.
	ebAssumeRoleFmt = `{"eventSource":"sts.amazonaws.com","eventName":"AssumeRole","eventCategory":"Management","readOnly":true,
	  "sourceIPAddress":"events.amazonaws.com","userAgent":"events.amazonaws.com",
	  "userIdentity":{"type":"AWSService","invokedBy":"events.amazonaws.com"},
	  "requestParameters":{"roleArn":%q,"roleSessionName":"a1b2c3d4"}}`
	// EventBridge assumes a role that is not this stack's: a customer rule's
	// target role, the same name in another path, or another account.
	ebAssumeOtherRole = "arn:aws:iam::268257862962:role/orders-rule-target"
	ebAssumeLookalike = "arn:aws:iam::268257862962:role/copy/AuthSec-Stream-AuthSecEventInvokeRole-1A2B3C4D5E6F"
	ebAssumeOtherAcct = "arn:aws:iam::111122223333:role/AuthSec-Stream-AuthSecEventInvokeRole-1A2B3C4D5E6F"
	ebAssumeNoRoleArn = `{"eventSource":"sts.amazonaws.com","eventName":"AssumeRole","eventCategory":"Management","readOnly":true,
	  "errorCode":"ValidationError","userIdentity":{"type":"AWSService","invokedBy":"events.amazonaws.com"}}`
	ebOtherCall = `{"eventSource":"lambda.amazonaws.com","eventName":"GetFunction","eventCategory":"Management","readOnly":true,
	  "userIdentity":{"type":"AWSService","invokedBy":"events.amazonaws.com"}}`
	ebSchedulerWrite = `{"eventSource":"ec2.amazonaws.com","eventName":"StopInstances","eventCategory":"Management","readOnly":false,
	  "userIdentity":{"type":"AssumedRole","invokedBy":"events.amazonaws.com",
	    "arn":"arn:aws:sts::268257862962:assumed-role/scheduler-role/x"}}`
	// A principal assuming the invoke role itself (not EventBridge): kept.
	personAssumesInvokeRoleFmt = `{"eventSource":"sts.amazonaws.com","eventName":"AssumeRole","eventCategory":"Management","readOnly":true,
	  "userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::268257862962:user/mallory"},
	  "requestParameters":{"roleArn":%q,"roleSessionName":"m"}}`
)

func TestEventStreamPatternDropsOnlyOwnInvokeRoleAssumption(t *testing.T) {
	ebAssume := func(arn string) string { return fmt.Sprintf(ebAssumeRoleFmt, arn) }
	cases := []struct {
		name       string
		detail     string
		forwardAll bool
		want       bool
	}{
		{"EventBridge assumes this stack's invoke role (all management)", ebAssume(testInvokeRoleARN), true, false},
		{"EventBridge assumes this stack's invoke role (selection only)", ebAssume(testInvokeRoleARN), false, false},
		{"EventBridge assumes a customer rule's role", ebAssume(ebAssumeOtherRole), true, true},
		{"EventBridge assumes a same-named role in another path", ebAssume(ebAssumeLookalike), true, true},
		{"EventBridge assumes a same-named role in another account", ebAssume(ebAssumeOtherAcct), true, true},
		{"EventBridge assumes a role differing only in case", ebAssume(strings.ToLower(testInvokeRoleARN)), true, true},
		{"EventBridge AssumeRole without roleArn", ebAssumeNoRoleArn, true, true},
		{"EventBridge makes another call", ebOtherCall, true, true},
		{"a write made through EventBridge Scheduler", ebSchedulerWrite, true, true},
		{"a person assumes the invoke role", fmt.Sprintf(personAssumesInvokeRoleFmt, testInvokeRoleARN), true, true},
		{"a person assumes the invoke role (selection only)", fmt.Sprintf(personAssumesInvokeRoleFmt, testInvokeRoleARN), false, true},
		// AS-270 still holds next to the new branches.
		{"SLR reads the connection secret", slrSecretRead, true, false},
		{"API destination service assumes its role", slrAssumeRole, true, false},
	}
	for _, c := range cases {
		p := eventPattern(t, c.forwardAll)
		if got := matchPattern(p, cloudTrailEvent(t, c.detail)); got != c.want {
			t.Errorf("%s: forwarded=%v, want %v", c.name, got, c.want)
		}
	}
}

// The invoke-role exclusion names the role by the stack's own exact ARN
// (!GetAtt AuthSecEventInvokeRole.Arn), never by a name, prefix, wildcard,
// !Sub or tag, and only in branches that admit exactly events.amazonaws.com
// under ForwardAllCond.
func TestEventStreamPatternInvokeRoleMatchedByExactArn(t *testing.T) {
	tpl, err := enforcetest.ParseTemplate(awsdiscovery.AgentEventStreamTemplate)
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := enforcetest.Dig(tpl, "Resources", "AuthSecEventRuleAll", "Condition").(string); c != "ForwardAllCond" {
		t.Errorf("AuthSecEventRuleAll condition %q, want ForwardAllCond", c)
	}
	for i, b := range enforcetest.Dig(tpl, "Resources", "AuthSecEventRule", "Properties", "EventPattern", "detail", "$or").([]any) {
		if bm, _ := b.(map[string]any); bm["requestParameters"] != nil {
			t.Errorf("AuthSecEventRule branch %d: a requestParameters filter outside the forward-all rule", i)
		}
	}
	branches, _ := enforcetest.Dig(tpl, "Resources", "AuthSecEventRuleAll", "Properties", "EventPattern", "detail", "$or").([]any)
	found := 0
	for i, b := range branches {
		bm, _ := b.(map[string]any)
		rp, ok := bm["requestParameters"]
		if ok {
			{
				inner := bm
				{
					if inv, _ := enforcetest.Dig(inner, "userIdentity", "invokedBy").([]any); len(inv) != 1 || inv[0] != "events.amazonaws.com" {
						t.Errorf("branch %d: requestParameters filter on a branch whose invokedBy is %v, want exactly [events.amazonaws.com]", i, inv)
					}
					if names, _ := inner["eventName"].([]any); len(names) != 1 || names[0] != "AssumeRole" {
						t.Errorf("branch %d: requestParameters filter with eventName %v, want exactly [AssumeRole]", i, names)
					}
				}
			}
		}
		if !ok {
			continue
		}
		leaf, _ := enforcetest.Dig(rp, "roleArn").([]any)
		if len(leaf) != 1 {
			t.Errorf("branch %d: roleArn filter %v, want exactly one filter", i, leaf)
			continue
		}
		fm, _ := leaf[0].(map[string]any)
		if ex, ok := fm["exists"].(bool); ok && !ex && len(fm) == 1 {
			continue
		}
		ab, _ := fm["anything-but"].([]any)
		if len(fm) != 1 || len(ab) != 1 {
			t.Errorf("branch %d: roleArn filter %v, want anything-but [!GetAtt AuthSecEventInvokeRole.Arn] alone", i, fm)
			continue
		}
		ga, _ := ab[0].(map[string]any)
		ref, _ := ga["Fn::GetAtt"].([]any)
		if len(ga) != 1 || len(ref) != 2 || ref[0] != "AuthSecEventInvokeRole" || ref[1] != "Arn" {
			t.Errorf("branch %d: roleArn anything-but %v, want exactly !GetAtt AuthSecEventInvokeRole.Arn", i, ab[0])
			continue
		}
		found++
	}
	if found != 1 {
		t.Errorf("branches excluding the invoke role by !GetAtt: %d, want 1", found)
	}
}

func TestEventStreamPatternExcludesEventBridgeOwnDeliveryActivity(t *testing.T) {
	cases := []struct {
		name       string
		detail     string
		forwardAll bool
		want       bool
	}{
		{"SLR reads the connection secret (all management)", slrSecretRead, true, false},
		{"SLR reads the connection secret (selection only)", slrSecretRead, false, false},
		{"API destination service assumes its role", slrAssumeRole, true, false},
		{"API destination service describes the secret", slrDescribeSecret, true, false},
		{"API destination service describes the secret (selection only)", slrDescribeSecret, false, false},
		{"workload reads a secret (all management)", workloadSecretRead, true, true},
		{"workload reads a secret (selection only)", workloadSecretRead, false, true},
		{"a person reads the connection secret", personConnectionSecretRead, true, true},
		{"a person reads the connection secret (selection only)", personConnectionSecretRead, false, true},
		{"another AWS service reads a secret", serviceSecretRead, true, true},
		{"another AWS service reads a secret (selection only)", serviceSecretRead, false, true},
		{"normal management write", iamCreateRole, true, true},
		{"normal management write (selection only)", iamCreateRole, false, true},
		{"EC2 management event (all management)", ec2RunInstances, true, true},
		{"EC2 management event (selection only)", ec2RunInstances, false, false},
		{"workload KMS Decrypt (selection only)", workloadDecrypt, false, true},
		{"model call", modelCall, false, true},
	}
	for _, c := range cases {
		p := eventPattern(t, c.forwardAll)
		if got := matchPattern(p, cloudTrailEvent(t, c.detail)); got != c.want {
			t.Errorf("%s: forwarded=%v, want %v", c.name, got, c.want)
		}
	}
}

// Every branch of the rule's $or must exclude the API destination service's
// own calls: one branch that forgets would forward the read and restart the
// loop. A branch either admits only calls without invokedBy, or admits
// invokedBy with an anything-but that names the API destination service, or
// (AS-334) admits exactly events.amazonaws.com, which is not the API
// destination service. No other exact invokedBy value is allowed.
func TestEventStreamPatternEveryBranchGuardsInvokedBy(t *testing.T) {
	exactAllowed := map[string]bool{"events.amazonaws.com": true}
	anythingButAllowed := map[string]bool{awsdiscovery.APIDestinationsInvoker: true, "events.amazonaws.com": true}
	for _, forwardAll := range []bool{true, false} {
		p := eventPattern(t, forwardAll)
		branches, _ := enforcetest.Dig(p, "detail", "$or").([]any)
		if len(branches) == 0 {
			t.Fatal("no $or branches")
		}
		for i, b := range branches {
			f, _ := enforcetest.Dig(b, "userIdentity", "invokedBy").([]any)
			if len(f) != 1 {
				t.Errorf("forwardAll=%v branch %d: invokedBy filter %v, want exactly one filter", forwardAll, i, f)
				continue
			}
			if s, ok := f[0].(string); ok {
				if !exactAllowed[s] || s == awsdiscovery.APIDestinationsInvoker {
					t.Errorf("forwardAll=%v branch %d: exact invokedBy %q is not allowed", forwardAll, i, s)
				}
				continue
			}
			fm, _ := f[0].(map[string]any)
			if ex, ok := fm["exists"].(bool); ok && !ex {
				continue
			}
			ab, _ := fm["anything-but"].([]any)
			names := false
			for _, x := range ab {
				s, _ := x.(string)
				if !anythingButAllowed[s] {
					t.Errorf("forwardAll=%v branch %d: unexpected anything-but value %v", forwardAll, i, x)
				}
				if s == awsdiscovery.APIDestinationsInvoker {
					names = true
				}
			}
			if len(fm) != 1 || !names {
				t.Errorf("forwardAll=%v branch %d: invokedBy filter %v must be exists:false, an anything-but naming %s, or exactly events.amazonaws.com",
					forwardAll, i, fm, awsdiscovery.APIDestinationsInvoker)
			}
		}
	}
}

// AS-397: DynamoDB events reach AuthSec in both modes, data events
// included (eventCategory Data, which AuthSecEventRuleAll never admits),
// with the same EventBridge delivery exclusion as every branch.
func TestEventStreamPatternForwardsDynamoDBDataEvents(t *testing.T) {
	ddbEvent := func(category, name, invokedBy, errorCode string) string {
		inv, errc := "", ""
		if invokedBy != "" {
			inv = fmt.Sprintf(`,"invokedBy":%q`, invokedBy)
		}
		if errorCode != "" {
			errc = fmt.Sprintf(`,"errorCode":%q`, errorCode)
		}
		return fmt.Sprintf(`{"eventSource":"dynamodb.amazonaws.com","eventName":%q,"eventCategory":%q,"readOnly":true%s,
		  "userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::268257862962:assumed-role/agent/i-1"%s},
		  "resources":[{"type":"AWS::DynamoDB::Table","ARN":"arn:aws:dynamodb:us-east-1:268257862962:table/orders"}]}`,
			name, category, errc, inv)
	}
	cases := []struct {
		name   string
		detail string
		want   bool
	}{
		{"a workload's GetItem (data event)", ddbEvent("Data", "GetItem", "", ""), true},
		{"a refused GetItem (data event)", ddbEvent("Data", "GetItem", "", "AccessDeniedException"), true},
		{"a PutItem made through another service (data event)", ddbEvent("Data", "PutItem", "lambda.amazonaws.com", ""), true},
		{"CreateTable (management)", ddbEvent("Management", "CreateTable", "", ""), true},
		{"the API destination service's DynamoDB call", ddbEvent("Data", "GetItem", awsdiscovery.APIDestinationsInvoker, ""), false},
	}
	for _, forwardAll := range []bool{true, false} {
		for _, c := range cases {
			// The selection rule alone must carry data events: the
			// forward-all rule admits Management only.
			for _, rule := range []string{"AuthSecEventRule", "combined"} {
				p := eventPattern(t, forwardAll)
				if rule == "AuthSecEventRule" {
					p = rulePattern(t, "AuthSecEventRule", forwardAll)
				}
				if got := matchPattern(p, cloudTrailEvent(t, c.detail)); got != c.want {
					t.Errorf("%s (%s, forwardAll=%v): forwarded=%v, want %v", c.name, rule, forwardAll, got, c.want)
				}
			}
		}
	}
	if matchPattern(rulePattern(t, "AuthSecEventRuleAll", true), cloudTrailEvent(t, ddbEvent("Data", "GetItem", "", ""))) {
		t.Error("AuthSecEventRuleAll admits a data event: it is meant for management events only")
	}
}

// EventBridge refuses an EventPattern over 2048 characters ("Parameter
// EventPattern ... exceeds limit of 2048": the UberX lab update of
// 2026-12-21 rolled back on it at 2396). Each rule is checked on its own,
// with the invoke role ARN at IAM's longest role name, and a margin.
func TestEventStreamPatternFitsPutRule(t *testing.T) {
	const limit, margin = 2048, 100
	for _, c := range []struct {
		rule       string
		forwardAll bool
	}{{"AuthSecEventRule", true}, {"AuthSecEventRule", false}, {"AuthSecEventRuleAll", true}} {
		b, err := json.Marshal(rulePattern(t, c.rule, c.forwardAll))
		if err != nil {
			t.Fatal(err)
		}
		if len(b) > limit-margin {
			t.Errorf("%s forwardAll=%v: event pattern is %d characters, over %d (EventBridge's %d less a %d margin)",
				c.rule, c.forwardAll, len(b), limit-margin, limit, margin)
		}
	}
}

// The coverage selection parsed from the template (stream_selection.go)
// reads the paired branches: the caller-only half and the anything-but half
// together, with the same sources.
func TestStreamSelectionReadsInvokerExclusion(t *testing.T) {
	sel, err := awsdiscovery.StreamSelection()
	if err != nil {
		t.Fatal(err)
	}
	var callerOnly, excl bool
	for _, b := range sel {
		if !b.Sources["secretsmanager.amazonaws.com"] {
			continue
		}
		if b.CallerOnly && b.ExcludeInvokers == nil {
			callerOnly = true
		}
		if !b.CallerOnly && b.ExcludeInvokers[awsdiscovery.APIDestinationsInvoker] {
			excl = true
		}
	}
	if !callerOnly || !excl {
		t.Errorf("secretsmanager branches: caller-only %v, anything-but %v; want both", callerOnly, excl)
	}
	if !awsdiscovery.StreamSelectedForwards("secretsmanager.amazonaws.com", []string{"GetSecretValue"}, false) {
		t.Error("the selection must still forward GetSecretValue (D1)")
	}
}
