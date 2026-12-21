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
	// PolicyAdminConditional: the same, under a Condition: whether it is in
	// effect cannot be told from the document alone.
	PolicyAdminConditional = "admin_conditional"
	// PolicyAdminBroad: an Allow statement of NotAction on Resource "*":
	// close to admin, or not, depending on what NotAction leaves out.
	PolicyAdminBroad = "broad"
	// PolicyAdminNone: a readable document with none of the above.
	PolicyAdminNone = "not_admin"
)

// PolicyAdminClass is the class of what a policy document grants
// (PolicyAdmin*); "" when the document cannot be read. Only the class is
// kept: never the document.
func PolicyAdminClass(raw json.RawMessage) string {
	stmts, ok := policyStatements(raw)
	if !ok {
		return ""
	}
	rank := map[string]int{PolicyAdminNone: 0, PolicyAdminBroad: 1, PolicyAdminConditional: 2, PolicyAdminFull: 3}
	out := PolicyAdminNone
	for _, st := range stmts {
		if !strings.EqualFold(rawString(st["Effect"]), "Allow") {
			continue
		}
		if _, has := st["NotResource"]; has {
			continue
		}
		all := false
		for _, r := range rawStrings(st["Resource"]) {
			if strings.TrimSpace(r) == "*" {
				all = true
			}
		}
		if !all {
			continue
		}
		_, cond := st["Condition"]
		class := ""
		if _, has := st["NotAction"]; has {
			class = PolicyAdminBroad
		}
		for _, a := range rawStrings(st["Action"]) {
			switch strings.ToLower(strings.TrimSpace(a)) {
			case "*", "*:*", "iam:*":
				class = PolicyAdminFull
				if cond {
					class = PolicyAdminConditional
				}
			}
		}
		if class != "" && rank[class] > rank[out] {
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
