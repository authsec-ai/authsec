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
