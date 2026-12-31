package agentruntime

import (
	"encoding/json"
	"sort"
	"strings"
)

// Typed, allowlisted request facts per service (SPEC-authsec-iga-backend
// §5.1.3). serviceFacts reads only named fields of requestParameters and
// responseElements and keeps typed values: ids, ARNs, counts, booleans,
// classes. Free text that the caller chose (S3 object keys, session names,
// log group names) is redacted (RedactFree); a log search's pattern is
// reduced to its class and never kept.
//
// DECISION C4-2: responseElements are read for ids only -- the access key id
// a call issued (sts credentials, iam CreateAccessKey, cognito-identity
// credentials) and the cognito identity id GetId returned. The secret key,
// session token and everything else are never read into the event.

// AccountOfARN is the 12-digit account of an ARN, "" when it names none.
func AccountOfARN(arn string) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 || parts[0] != "arn" {
		return ""
	}
	if a := parts[4]; len(a) == 12 && allDigits(a) {
		return a
	}
	return ""
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func setFact(e *Event, k, v string) {
	v = strings.TrimSpace(v)
	if v == "" {
		return
	}
	if e.RequestFacts == nil {
		e.RequestFacts = map[string]string{}
	}
	e.RequestFacts[k] = truncate(v, 512)
}

// rawString is v as a string ("" when v is not a JSON string).
func rawString(v json.RawMessage) string {
	var s string
	if json.Unmarshal(v, &s) == nil {
		return s
	}
	return ""
}

// rawStrings is v as a list of strings: a string, or an array of strings.
func rawStrings(v json.RawMessage) []string {
	if s := rawString(v); s != "" {
		return []string{s}
	}
	var arr []string
	if json.Unmarshal(v, &arr) == nil {
		return arr
	}
	return nil
}

func joinCapped(vs []string, f func(string) string) string {
	var out []string
	for _, v := range vs {
		if v = strings.TrimSpace(v); v == "" {
			continue
		}
		if f != nil {
			v = f(v)
		}
		out = append(out, v)
		if len(out) == 20 {
			break
		}
	}
	return strings.Join(out, ",")
}

// sharingCalls are the calls that share a resource with other accounts; their
// request names the accounts in account fields or as policy principals
// (sharedAccountsOf).
var sharingCalls = map[string]map[string]bool{
	"ec2.amazonaws.com":            {"ModifySnapshotAttribute": true, "ModifyImageAttribute": true},
	"rds.amazonaws.com":            {"ModifyDBSnapshotAttribute": true, "ModifyDBClusterSnapshotAttribute": true},
	"lambda.amazonaws.com":         {"AddPermission20150331v2": true, "AddPermission20150331": true, "AddPermission": true, "AddLayerVersionPermission20181031": true, "AddLayerVersionPermission": true},
	"s3.amazonaws.com":             {"PutBucketPolicy": true, "PutBucketAcl": true},
	"secretsmanager.amazonaws.com": {"PutResourcePolicy": true},
	"kms.amazonaws.com":            {"CreateGrant": true, "PutKeyPolicy": true},
	"sns.amazonaws.com":            {"AddPermission": true, "SetTopicAttributes": true},
	"sqs.amazonaws.com":            {"AddPermission": true, "SetQueueAttributes": true},
	"ecr.amazonaws.com":            {"SetRepositoryPolicy": true},
	"ram.amazonaws.com":            {"CreateResourceShare": true, "AssociateResourceShare": true},
	"iam.amazonaws.com":            {"UpdateAssumeRolePolicy": true, "CreateRole": true},
	"glacier.amazonaws.com":        {"SetVaultAccessPolicy": true},
	"backup.amazonaws.com":         {"PutBackupVaultAccessPolicy": true},
}

// EC2PassRoleCalls are the EC2 calls that attach an instance profile to an
// instance -- at launch, or to a running instance -- and so use iam:PassRole
// on the profile's role.
var EC2PassRoleCalls = map[string]bool{
	"RunInstances": true, "RequestSpotInstances": true,
	"AssociateIamInstanceProfile": true, "ReplaceIamInstanceProfileAssociation": true,
}

// IsSharingCall reports whether e is a call that can share a resource with
// another account (sharingCalls).
func IsSharingCall(e Event) bool { return sharingCalls[e.EventSource][e.EventName] }

// serviceFacts fills the typed facts of e from its request and response.
func serviceFacts(e *Event, req, resp map[string]json.RawMessage) {
	src, name := e.EventSource, e.EventName
	str := func(k string) string {
		if v, ok := req[k]; ok {
			return rawString(v)
		}
		return ""
	}
	switch src {
	case "ssm.amazonaws.com":
		if v := joinCapped(append(rawStrings(req["name"]), rawStrings(req["names"])...), nil); v != "" {
			setFact(e, FactParameter, v)
		}
		if p := str("path"); p != "" && e.RequestFacts[FactParameter] == "" {
			setFact(e, FactParameter, p)
		}
	case "cloudtrail.amazonaws.com":
		if v := str("name"); v != "" {
			setFact(e, FactTrailName, v)
		}
		if v := str("trailName"); v != "" && e.RequestFacts[FactTrailName] == "" {
			setFact(e, FactTrailName, v)
		}
		setFact(e, FactLoggingEffect, LoggingChangeEffect(name, req))
	case "secretsmanager.amazonaws.com":
		if v := joinCapped(rawStrings(req["secretIdList"]), nil); v != "" && e.RequestFacts[FactSecretID] == "" {
			setFact(e, FactSecretID, v)
		}
	case "logs.amazonaws.com":
		groups := append(rawStrings(req["logGroupName"]), rawStrings(req["logGroupNames"])...)
		groups = append(groups, rawStrings(req["logGroupIdentifier"])...)
		groups = append(groups, rawStrings(req["logGroupIdentifiers"])...)
		if v := joinCapped(groups, RedactFree); v != "" {
			setFact(e, FactLogGroup, v)
		}
		if v, ok := req["limit"]; ok {
			var n json.Number
			if json.Unmarshal(v, &n) == nil {
				setFact(e, FactLimit, n.String())
			}
		}
		if IsLogSearch(*e) {
			pattern := str("filterPattern") + "\n" + str("queryString") + "\n" + str("logEventFilterPattern")
			setFact(e, FactQueryClass, ClassifyLogQuery(pattern))
		}
	case "s3.amazonaws.com":
		if v := str("key"); v != "" {
			setFact(e, FactObjectKey, RedactFree(v))
		}
	case "cognito-idp.amazonaws.com":
		setFact(e, FactUserPoolID, str("userPoolId"))
		setFact(e, FactClientID, str("clientId"))
	case "cognito-identity.amazonaws.com":
		setFact(e, FactIdentityPoolID, str("identityPoolId"))
		setFact(e, FactCognitoIdentityID, str("identityId"))
		if name == "GetCredentialsForIdentity" || name == "GetId" || name == "GetOpenIdToken" {
			// L2 (PR #114 review §5): "false" only when the record STATES an
			// empty logins map; a record without the key says nothing, so D2's
			// unauthenticated-identity widening cannot fire on every app login
			// when CloudTrail leaves logins out. UNVERIFIED (§5.2 confirm row).
			if raw, has := req["logins"]; has {
				var m map[string]json.RawMessage
				switch t := strings.TrimSpace(string(raw)); {
				case t == "null", t == "{}":
					setFact(e, FactCognitoLogins, "false")
				case json.Unmarshal(raw, &m) == nil && len(m) == 0:
					setFact(e, FactCognitoLogins, "false")
				default:
					setFact(e, FactCognitoLogins, "true")
				}
				// The user pools the logins name (provider keys
				// "cognito-idp.<region>.amazonaws.com/<pool id>"): keys only,
				// never the token values.
				var pools []string
				for k := range m {
					if i := strings.Index(k, "cognito-idp."); i == 0 {
						if j := strings.LastIndex(k, "/"); j > 0 && j < len(k)-1 {
							pools = append(pools, k[j+1:])
						}
					}
				}
				sort.Strings(pools)
				setFact(e, FactCognitoLoginPools, joinCapped(pools, nil))
			}
		}
		if id := nestedString(resp, "identityId"); id != "" && e.RequestFacts[FactCognitoIdentityID] == "" {
			setFact(e, FactCognitoIdentityID, id)
		}
		setFact(e, FactIssuedKeyID, nestedString(resp, "credentials", "accessKeyId"))
	case "sts.amazonaws.com":
		if r := e.RequestFacts[FactRoleARN]; r != "" {
			setFact(e, FactTargetAccount, AccountOfARN(r))
		}
		setFact(e, FactRoleSessionName, RedactFree(str("roleSessionName")))
		if name == "AssumeRoleWithSAML" {
			setFact(e, FactSAMLSubjectType, rawString(resp["subjectType"]))
		}
		setFact(e, FactIssuedKeyID, nestedString(resp, "credentials", "accessKeyId"))
	case "iam.amazonaws.com":
		if name == "CreateAccessKey" {
			setFact(e, FactIssuedKeyID, nestedString(resp, "accessKey", "accessKeyId"))
		}
		// Detection only (AS-260): what a role's trust and an inline policy
		// say, so AuthSec's own provisioning can be told from a lookalike.
		if name == "CreateRole" || name == "UpdateAssumeRolePolicy" {
			setLongFact(e, FactTrustPrincipals, strings.Join(TrustPrincipals(req["assumeRolePolicyDocument"]), ","))
			if name == "UpdateAssumeRolePolicy" && e.RequestFacts[FactTrustPrincipals] == "" {
				setLongFact(e, FactTrustPrincipals, strings.Join(TrustPrincipals(req["policyDocument"]), ","))
			}
		}
		if name == "PutRolePolicy" || name == "PutUserPolicy" || name == "PutGroupPolicy" {
			setLongFact(e, FactPolicyActions, strings.Join(PolicyActions(req["policyDocument"]), ","))
		}
		// Tracking only (tracking/2 S07): the CLASS of what the document
		// grants, never the document; the version a call created or made
		// default.
		switch name {
		case "PutRolePolicy", "PutUserPolicy", "PutGroupPolicy", "CreatePolicyVersion":
			setShadowFact(e, FactPolicyAdmin, PolicyAdminClass(req["policyDocument"]))
			setShadowFact(e, FactPolicyDeny, PolicyDenyClass(req["policyDocument"]))
			// tracking/4: the conditions of a conditional administrative
			// grant and the escalation actions a NotAction leaves reachable,
			// in memory only (Event.Shadow is never serialised).
			holder := PolicyHolder{Account: e.AccountID}
			switch name {
			case "PutRolePolicy":
				holder.Kind, holder.Name = "role", str("roleName")
			case "PutUserPolicy":
				holder.Kind, holder.Name = "user", str("userName")
			}
			e.Shadow.AdminConditions = AssessAdminConditions(req["policyDocument"], holder)
			e.Shadow.EscalationReachable = PolicyEscalationReachable(req["policyDocument"])
		}
		switch name {
		case "CreatePolicyVersion":
			setShadowFact(e, FactPolicyVersionID, nestedString(resp, "policyVersion", "versionId"))
			switch strings.TrimSpace(string(req["setAsDefault"])) {
			case "true", `"true"`:
				setShadowFact(e, FactSetAsDefault, "true")
			case "false", `"false"`:
				setShadowFact(e, FactSetAsDefault, "false")
			}
		case "SetDefaultPolicyVersion":
			setShadowFact(e, FactPolicyVersionID, str("versionId"))
		}
		setShadowFact(e, FactGroupName, str("groupName"))
	case "lambda.amazonaws.com":
		if r := str("role"); r != "" {
			setFact(e, FactPassedRole, r)
		}
		if strings.HasPrefix(name, "UpdateFunctionConfiguration") {
			var changed []string
			for _, k := range []string{"role", "layers", "environment"} {
				if _, ok := req[k]; ok {
					changed = append(changed, k)
				}
			}
			setFact(e, FactLambdaChange, strings.Join(changed, ","))
		}
	case "ec2.amazonaws.com":
		// The EC2 calls that hand an instance profile, so its role, to an
		// instance (iam:PassRole use; SecOps N2). The record keeps the
		// profile; detection resolves it to its role(s) from the inventory.
		if !EC2PassRoleCalls[name] {
			break
		}
		v, ok := req["iamInstanceProfile"]
		if !ok && name == "RequestSpotInstances" {
			var spec struct {
				P json.RawMessage `json:"iamInstanceProfile"`
			}
			if json.Unmarshal(req["launchSpecification"], &spec) == nil && len(spec.P) > 0 {
				v, ok = spec.P, true
			}
		}
		if ok {
			var p struct {
				ARN  string `json:"arn"`
				Name string `json:"name"`
			}
			if json.Unmarshal(v, &p) == nil {
				if p.ARN != "" {
					setFact(e, FactInstanceProfile, p.ARN)
				} else {
					setFact(e, FactInstanceProfile, p.Name)
				}
			}
		}
	case "cloudformation.amazonaws.com":
		if r := str("roleARN"); r != "" {
			setFact(e, FactPassedRole, r)
		}
		if r := str("administrationRoleARN"); r != "" && e.RequestFacts[FactPassedRole] == "" {
			setFact(e, FactPassedRole, r)
		}
	case "ecs.amazonaws.com":
		if v := joinCapped([]string{str("taskRoleArn"), str("executionRoleArn")}, nil); v != "" {
			setFact(e, FactPassedRole, v)
		}
	}
	// Sharing: the accounts the request grants to, read from account fields
	// only (parse_sharing.go); the event's own account is dropped by the rule.
	if sharingCalls[src][name] && len(req) > 0 {
		setFact(e, FactSharedAccounts, strings.Join(sharedAccountsOf(src, name, req), ","))
	}
}

// nestedString reads m[k0][k1]... as a string ("" when absent).
func nestedString(m map[string]json.RawMessage, keys ...string) string {
	if len(m) == 0 || len(keys) == 0 {
		return ""
	}
	v, ok := m[keys[0]]
	if !ok {
		return ""
	}
	for _, k := range keys[1:] {
		var inner map[string]json.RawMessage
		if json.Unmarshal(v, &inner) != nil {
			return ""
		}
		if v, ok = inner[k]; !ok {
			return ""
		}
	}
	return rawString(v)
}

// logSearchCalls are the CloudWatch Logs calls that search or read log
// events. UNVERIFIED: whether CloudTrail records each as a management or a
// data event, and whether it keeps filterPattern / queryString
// (SPEC-authsec-iga-backend §5.2 confirm row).
var logSearchCalls = map[string]bool{
	"FilterLogEvents": true, "StartQuery": true, "GetLogEvents": true, "StartLiveTail": true,
}

// IsLogSearch reports whether e searches or reads CloudWatch Logs events.
func IsLogSearch(e Event) bool {
	return e.EventSource == "logs.amazonaws.com" && logSearchCalls[e.EventName]
}
