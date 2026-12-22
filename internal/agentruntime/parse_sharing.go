package agentruntime

import (
	"encoding/json"
	"net/url"
	"sort"
	"strings"
)

// The accounts a sharing call grants to (FactSharedAccounts), read from the
// request fields that ARE account ids, per API (PR #114 review §1.3, L2):
//
//   - an attribute or permission list of account ids (EC2 snapshot and AMI
//     permissions, RDS snapshot "restore" values, SNS/SQS AddPermission, RAM
//     principals);
//   - a principal parameter (Lambda AddPermission, KMS CreateGrant's grantee):
//     an account id or the account segment of an ARN;
//   - a resource or trust policy document: the AWS principals of its Allow
//     statements, as account ids or the account segment of their ARNs.
//
// Never any 12-digit number elsewhere in the request: an ExternalId, a
// condition value, a description or a resource name that happens to be 12
// digits is not an account (the old reading took every 12-digit run of the
// whole request, so a CreateRole whose policy mentioned one raised
// R-XACCOUNT). A Service, Federated or CanonicalUser principal is not an
// account; "*" (public) is not one either.

// accountOf is v as an account id: v itself when it is 12 digits, else the
// account segment of an ARN; "" otherwise.
func accountOf(v string) string {
	v = strings.TrimSpace(v)
	if len(v) == 12 && allDigits(v) {
		return v
	}
	return AccountOfARN(v)
}

// policyDocument decodes a policy given as a JSON object or as a JSON string
// holding one (IAM documents may arrive URL-encoded).
func policyDocument(raw json.RawMessage) map[string]json.RawMessage {
	var doc map[string]json.RawMessage
	if json.Unmarshal(raw, &doc) == nil && doc != nil {
		return doc
	}
	s := rawString(raw)
	if s == "" {
		return nil
	}
	if json.Unmarshal([]byte(s), &doc) == nil && doc != nil {
		return doc
	}
	if u, err := url.QueryUnescape(s); err == nil && json.Unmarshal([]byte(u), &doc) == nil {
		return doc
	}
	return nil
}

// policyPrincipalAccounts are the accounts the Allow statements of a policy
// name as AWS principals.
func policyPrincipalAccounts(raw json.RawMessage) []string {
	doc := policyDocument(raw)
	if doc == nil {
		return nil
	}
	var stmts []map[string]json.RawMessage
	if json.Unmarshal(doc["Statement"], &stmts) != nil {
		var one map[string]json.RawMessage
		if json.Unmarshal(doc["Statement"], &one) != nil || one == nil {
			return nil
		}
		stmts = []map[string]json.RawMessage{one}
	}
	var out []string
	for _, st := range stmts {
		if !strings.EqualFold(rawString(st["Effect"]), "Allow") {
			continue
		}
		var p map[string]json.RawMessage
		if json.Unmarshal(st["Principal"], &p) != nil {
			continue // "*" or absent
		}
		for k, v := range p {
			if k != "AWS" {
				continue
			}
			for _, s := range rawStrings(v) {
				if a := accountOf(s); a != "" {
					out = append(out, a)
				}
			}
		}
	}
	return out
}

// userIDItems reads {"items": [{"userId": ...}]}.
func userIDItems(raw json.RawMessage) []string {
	var v struct {
		Items []struct {
			UserID string `json:"userId"`
		} `json:"items"`
	}
	if json.Unmarshal(raw, &v) != nil {
		return nil
	}
	var out []string
	for _, it := range v.Items {
		out = append(out, it.UserID)
	}
	return out
}

// addedPermission reads EC2's {"add": {"items": [{"userId": ...}]}}.
func addedPermission(raw json.RawMessage) []string {
	var v map[string]json.RawMessage
	if json.Unmarshal(raw, &v) != nil {
		return nil
	}
	return userIDItems(v["add"])
}

// sharedAccountsOf is the sorted, deduplicated accounts a sharing call grants
// to (at most 10), per API.
func sharedAccountsOf(src, name string, req map[string]json.RawMessage) []string {
	str := func(k string) string { return rawString(req[k]) }
	var cands []string
	switch src {
	case "ec2.amazonaws.com":
		cands = append(cands, addedPermission(req["createVolumePermission"])...)
		cands = append(cands, addedPermission(req["launchPermission"])...)
		if strings.EqualFold(str("operationType"), "add") {
			cands = append(cands, userIDItems(req["userIds"])...)
		}
	case "rds.amazonaws.com":
		if strings.EqualFold(str("attributeName"), "restore") {
			cands = append(cands, rawStrings(req["valuesToAdd"])...)
		}
	case "lambda.amazonaws.com":
		cands = append(cands, str("principal"))
	case "s3.amazonaws.com":
		if name == "PutBucketPolicy" {
			cands = append(cands, policyPrincipalAccounts(req["bucketPolicy"])...)
			cands = append(cands, policyPrincipalAccounts(req["policy"])...)
		}
	case "secretsmanager.amazonaws.com":
		cands = append(cands, policyPrincipalAccounts(req["resourcePolicy"])...)
	case "kms.amazonaws.com":
		if name == "CreateGrant" {
			cands = append(cands, str("granteePrincipal"))
		} else {
			cands = append(cands, policyPrincipalAccounts(req["policy"])...)
		}
	case "sns.amazonaws.com", "sqs.amazonaws.com":
		switch name {
		case "AddPermission":
			cands = append(cands, rawStrings(req["aWSAccountId"])...)
			cands = append(cands, rawStrings(req["aWSAccountIds"])...)
		case "SetTopicAttributes":
			if strings.EqualFold(str("attributeName"), "Policy") {
				cands = append(cands, policyPrincipalAccounts(req["attributeValue"])...)
			}
		case "SetQueueAttributes":
			var attrs map[string]json.RawMessage
			if json.Unmarshal(req["attributes"], &attrs) == nil {
				cands = append(cands, policyPrincipalAccounts(attrs["Policy"])...)
			}
		}
	case "ecr.amazonaws.com":
		cands = append(cands, policyPrincipalAccounts(req["policyText"])...)
	case "ram.amazonaws.com":
		cands = append(cands, rawStrings(req["principals"])...)
	case "iam.amazonaws.com":
		cands = append(cands, policyPrincipalAccounts(req["policyDocument"])...)
		cands = append(cands, policyPrincipalAccounts(req["assumeRolePolicyDocument"])...)
	case "glacier.amazonaws.com":
		var p map[string]json.RawMessage
		if json.Unmarshal(req["policy"], &p) == nil {
			cands = append(cands, policyPrincipalAccounts(p["policy"])...)
			cands = append(cands, policyPrincipalAccounts(p["Policy"])...)
		}
	case "backup.amazonaws.com":
		cands = append(cands, policyPrincipalAccounts(req["policy"])...)
	}
	set := map[string]bool{}
	for _, c := range cands {
		if a := accountOf(c); a != "" {
			set[a] = true
		}
	}
	out := make([]string, 0, len(set))
	for a := range set {
		out = append(out, a)
	}
	sort.Strings(out)
	if len(out) > 10 {
		out = out[:10]
	}
	return out
}

// longFactCap bounds a detection-only fact that must not be cut short at the
// evidence cap (an inline policy's action list): a list longer than this is
// dropped whole, so a comparison against it fails rather than matching a
// prefix.
const longFactCap = 8192

// setLongFact sets a detection-only fact (never part of the evidence record)
// without setFact's 512-character cap; "" or a value over longFactCap sets
// nothing.
func setLongFact(e *Event, k, v string) {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > longFactCap {
		return
	}
	if e.RequestFacts == nil {
		e.RequestFacts = map[string]string{}
	}
	e.RequestFacts[k] = v
}

// policyStatements are a policy document's statements (one or a list).
func policyStatements(raw json.RawMessage) ([]map[string]json.RawMessage, bool) {
	doc := policyDocument(raw)
	if doc == nil {
		return nil, false
	}
	var stmts []map[string]json.RawMessage
	if json.Unmarshal(doc["Statement"], &stmts) != nil {
		var one map[string]json.RawMessage
		if json.Unmarshal(doc["Statement"], &one) != nil || one == nil {
			return nil, false
		}
		stmts = []map[string]json.RawMessage{one}
	}
	return stmts, true
}

// TrustPrincipals are the principals a trust policy's Allow statements name,
// sorted and deduplicated, each as "<kind>:<value>" with the kind lower-cased
// ("service:events.amazonaws.com", "aws:arn:aws:iam::1:role/x",
// "federated:..."); a bare "*" principal is "*". An Allow statement with
// NotPrincipal adds "!notprincipal", which no expected trust holds. Nil when
// the document cannot be read.
func TrustPrincipals(raw json.RawMessage) []string {
	stmts, ok := policyStatements(raw)
	if !ok {
		return nil
	}
	set := map[string]bool{}
	for _, st := range stmts {
		if !strings.EqualFold(rawString(st["Effect"]), "Allow") {
			continue
		}
		if _, has := st["NotPrincipal"]; has {
			set["!notprincipal"] = true
		}
		if rawString(st["Principal"]) == "*" {
			set["*"] = true
			continue
		}
		var p map[string]json.RawMessage
		if json.Unmarshal(st["Principal"], &p) != nil {
			continue
		}
		for k, v := range p {
			for _, s := range rawStrings(v) {
				if s = strings.TrimSpace(s); s != "" {
					set[strings.ToLower(k)+":"+s] = true
				}
			}
		}
	}
	return sortedSet(set)
}

// PolicyActions are the actions an inline policy's Allow statements grant,
// lower-cased, sorted and deduplicated. An Allow statement with NotAction adds
// "!notaction", which no expected policy holds. Nil when the document cannot
// be read.
func PolicyActions(raw json.RawMessage) []string {
	stmts, ok := policyStatements(raw)
	if !ok {
		return nil
	}
	set := map[string]bool{}
	for _, st := range stmts {
		if !strings.EqualFold(rawString(st["Effect"]), "Allow") {
			continue
		}
		if _, has := st["NotAction"]; has {
			set["!notaction"] = true
		}
		for _, a := range rawStrings(st["Action"]) {
			if a = strings.ToLower(strings.TrimSpace(a)); a != "" {
				set[a] = true
			}
		}
	}
	return sortedSet(set)
}

// Classes of what a policy document grants (PolicyAdminClass).
const (
	// PolicyAdminFull: an Allow statement, with no Condition, of "*",
	// "*:*" or "iam:*" on Resource "*" (iam:* on everything grants itself
	// anything else).
	PolicyAdminFull = "admin"
	// PolicyAdminConditional: the same, or an administrative NotAction
	// (PolicyAdminBroad), under a Condition: whether it is in effect depends
	// on what the condition restricts (PolicyAdminConditionClass).
	PolicyAdminConditional = "admin_conditional"
	// PolicyAdminBroad: an Allow statement of NotAction on Resource "*",
	// with no Condition, whose exclusions leave IAM privilege escalation
	// reachable (NotActionLeavesEscalation): administrative potential.
	PolicyAdminBroad = "broad"
	// PolicyAdminBroadLimited: an Allow statement of NotAction on Resource
	// "*" whose exclusions cover every IAM escalation action (AWS's
	// PowerUserAccess: iam:*, organizations:*, account:*): wide, but below
	// administrator (tracking/4, Aditya 2026-12-22).
	PolicyAdminBroadLimited = "broad_below_admin"
	// PolicyAdminNone: a readable document with none of the above.
	PolicyAdminNone = "not_admin"
)

// policyAdminRank orders the classes: an unconditional path to
// administrative potential (broad) outranks a conditional full grant.
var policyAdminRank = map[string]int{PolicyAdminNone: 0, PolicyAdminBroadLimited: 1, PolicyAdminConditional: 2,
	PolicyAdminBroad: 3, PolicyAdminFull: 4}

// iamEscalationActions are the IAM writes that let an identity grant itself
// more (a NotAction that leaves one of them reachable is administrative
// potential). sts:AssumeRole is not among them: it needs a role that
// already trusts the caller.
var iamEscalationActions = []string{"iam:AttachUserPolicy", "iam:AttachRolePolicy", "iam:AttachGroupPolicy",
	"iam:PutUserPolicy", "iam:PutRolePolicy", "iam:PutGroupPolicy", "iam:CreatePolicyVersion",
	"iam:SetDefaultPolicyVersion", "iam:UpdateAssumeRolePolicy", "iam:PassRole", "iam:CreateAccessKey",
	"iam:CreateLoginProfile", "iam:UpdateLoginProfile", "iam:AddUserToGroup"}

// actionGlob matches an IAM action pattern (* and ?, case-insensitive).
func actionGlob(pattern, action string) bool {
	p, a := strings.ToLower(strings.TrimSpace(pattern)), strings.ToLower(action)
	var match func(i, j int) bool
	match = func(i, j int) bool {
		for i < len(p) {
			switch p[i] {
			case '*':
				for k := j; k <= len(a); k++ {
					if match(i+1, k) {
						return true
					}
				}
				return false
			case '?':
				if j >= len(a) {
					return false
				}
			default:
				if j >= len(a) || p[i] != a[j] {
					return false
				}
			}
			i, j = i+1, j+1
		}
		return j == len(a)
	}
	return match(0, 0)
}

// escalationReachable are the IAM escalation actions an Allow NotAction
// list leaves reachable, less those the same document denies (denied:
// unconditional Deny patterns on every resource).
func escalationReachable(excluded, denied []string) []string {
	var out []string
	for _, act := range iamEscalationActions {
		covered := false
		for _, x := range append(append([]string(nil), excluded...), denied...) {
			if actionGlob(x, act) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, act)
		}
	}
	return out
}

// NotActionLeavesEscalation reports whether an Allow NotAction list leaves
// at least one IAM escalation action reachable.
func NotActionLeavesEscalation(excluded []string) bool {
	return len(escalationReachable(excluded, nil)) > 0
}

// policyDeniedPatterns are the action patterns of a document's
// unconditional Deny statements on every resource (Resource "*", no
// NotResource, no NotAction).
func policyDeniedPatterns(stmts []map[string]json.RawMessage) []string {
	var out []string
	for _, st := range stmts {
		if !strings.EqualFold(rawString(st["Effect"]), "Deny") {
			continue
		}
		if c, has := st["Condition"]; has && string(c) != "null" && string(c) != "{}" {
			continue
		}
		if _, has := st["NotResource"]; has {
			continue
		}
		if _, has := st["NotAction"]; has {
			continue
		}
		all := false
		for _, r := range rawStrings(st["Resource"]) {
			if strings.TrimSpace(r) == "*" {
				all = true
			}
		}
		if all {
			out = append(out, rawStrings(st["Action"])...)
		}
	}
	return out
}

// PolicyEscalationReachable lists the IAM escalation actions the document's
// administrative NotAction statements leave reachable after its own denies
// (sorted, AWS action names only); nil when it has none.
func PolicyEscalationReachable(raw json.RawMessage) []string {
	stmts, ok := policyStatements(raw)
	if !ok {
		return nil
	}
	denied := policyDeniedPatterns(stmts)
	set := map[string]bool{}
	for _, st := range stmts {
		if class, _ := policyAdminStatement(st, denied); class != PolicyAdminBroad && class != PolicyAdminConditional {
			continue
		}
		if na, has := st["NotAction"]; has {
			for _, a := range escalationReachable(rawStrings(na), denied) {
				set[a] = true
			}
		}
	}
	return sortedSet(set)
}

// PolicyDeniedActions are the given actions a document denies
// unconditionally on every resource.
func PolicyDeniedActions(raw json.RawMessage, actions []string) []string {
	stmts, ok := policyStatements(raw)
	if !ok {
		return nil
	}
	denied := policyDeniedPatterns(stmts)
	var out []string
	for _, act := range actions {
		for _, x := range denied {
			if actionGlob(x, act) {
				out = append(out, act)
				break
			}
		}
	}
	return out
}

// policyAdminStatement is the class one statement grants ("" for none) and
// whether it carries a Condition. denied: the document's unconditional Deny
// patterns on every resource (a Deny in the same policy can remove the
// escalation path a NotAction leaves).
func policyAdminStatement(st map[string]json.RawMessage, denied []string) (class string, cond bool) {
	if !strings.EqualFold(rawString(st["Effect"]), "Allow") {
		return "", false
	}
	if _, has := st["NotResource"]; has {
		return "", false
	}
	all := false
	for _, r := range rawStrings(st["Resource"]) {
		if strings.TrimSpace(r) == "*" {
			all = true
		}
	}
	if !all {
		return "", false
	}
	if c, has := st["Condition"]; has && string(c) != "null" && string(c) != "{}" {
		cond = true
	}
	if na, has := st["NotAction"]; has {
		if len(escalationReachable(rawStrings(na), denied)) == 0 {
			return PolicyAdminBroadLimited, cond
		}
		if cond {
			return PolicyAdminConditional, true
		}
		return PolicyAdminBroad, false
	}
	for _, a := range rawStrings(st["Action"]) {
		switch strings.ToLower(strings.TrimSpace(a)) {
		case "*", "*:*", "iam:*":
			if cond {
				return PolicyAdminConditional, true
			}
			return PolicyAdminFull, false
		}
	}
	return "", false
}

// PolicyAdminClass is the class of what a policy document grants
// (PolicyAdmin*); "" when the document cannot be read. Only the class is
// kept: never the document.
func PolicyAdminClass(raw json.RawMessage) string {
	stmts, ok := policyStatements(raw)
	if !ok {
		return ""
	}
	denied := policyDeniedPatterns(stmts)
	out := PolicyAdminNone
	for _, st := range stmts {
		if class, _ := policyAdminStatement(st, denied); class != "" && policyAdminRank[class] > policyAdminRank[out] {
			out = class
		}
	}
	return out
}

// Classes of what a policy document's Deny statements take away
// (PolicyDenyClass; tracking/4 effective privilege, AS-365).
const (
	// PolicyDenyAll: a Deny statement, with no Condition, of "*" or "*:*"
	// on Resource "*": nothing the identity is granted elsewhere survives.
	PolicyDenyAll = "deny_all"
	// PolicyDenyBroad: a Deny statement, with no Condition, of NotAction on
	// Resource "*": only the actions it names survive.
	PolicyDenyBroad = "deny_broad"
	// PolicyDenyPartial: some other Deny statement with no Condition: some
	// actions or resources are taken away.
	PolicyDenyPartial = "deny_partial"
	// PolicyDenyConditional: Deny statements only under a Condition, which
	// AuthSec does not evaluate.
	PolicyDenyConditional = "deny_conditional"
	// PolicyDenyNone: a readable document with no Deny statement.
	PolicyDenyNone = "no_deny"
)

// PolicyDenyClass is the class of what a policy document's Deny statements
// take away (PolicyDeny*), the strongest of its statements; "" when the
// document cannot be read. Only the class is kept: never the document.
func PolicyDenyClass(raw json.RawMessage) string {
	stmts, ok := policyStatements(raw)
	if !ok {
		return ""
	}
	rank := map[string]int{PolicyDenyNone: 0, PolicyDenyConditional: 1, PolicyDenyPartial: 2, PolicyDenyBroad: 3, PolicyDenyAll: 4}
	out := PolicyDenyNone
	for _, st := range stmts {
		if !strings.EqualFold(rawString(st["Effect"]), "Deny") {
			continue
		}
		class := PolicyDenyPartial
		if c, cond := st["Condition"]; cond && string(c) != "null" && string(c) != "{}" {
			class = PolicyDenyConditional
		} else if _, has := st["NotResource"]; !has {
			all := false
			for _, r := range rawStrings(st["Resource"]) {
				if strings.TrimSpace(r) == "*" {
					all = true
				}
			}
			if all {
				if _, has := st["NotAction"]; has {
					class = PolicyDenyBroad
				}
				for _, a := range rawStrings(st["Action"]) {
					switch strings.TrimSpace(a) {
					case "*", "*:*":
						class = PolicyDenyAll
					}
				}
			}
		}
		if rank[class] > rank[out] {
			out = class
		}
	}
	return out
}

func sortedSet(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
