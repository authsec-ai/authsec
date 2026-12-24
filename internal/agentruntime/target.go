package agentruntime

import (
	"strings"
)

// Target recovery (tracking/1, Ritam-IGA-Tracking-and-Alerts §1.4).
//
// For a few operations whose target is one named resource (an SSM parameter
// read, a Secrets Manager secret read), the parser names that resource in
// Event.Target, with the evidence it came from in Event.TargetBasis, in this
// order of reliability:
//
//  1. resources[]: the record's own structured resource list
//     (TargetFromResources);
//  2. a validated request field: the parameter name, or a secretId that is a
//     full ARN (TargetFromRequest);
//  3. for an authorization denial only, the "on resource: <ARN>" of the
//     error message, parsed narrowly (TargetFromError).
//
// Every candidate is validated against the operation and the record: the
// ARN's partition, service, region, account and resource kind must be the
// operation's and the recipient account's; a case-sensitive resource path is
// kept as written. The caller's ARN is never a target. When the sources
// disagree, name more than one resource, are malformed or truncated, the
// target stays empty and TargetReason says why. The error message itself is
// never kept: only the validated ARN leaves this file, redacted by the
// record's RedactResource like every resource ARN.
//
// Target is NOT added to Resources or RequestFacts, so no detection, baseline
// or sink that reads those changes behaviour.

// Target bases (Event.TargetBasis).
const (
	TargetFromResources = "resources"
	TargetFromRequest   = "request_field"
	TargetFromError     = "validated_error_resource"
	TargetUnknown       = "unknown"
)

// Reasons a target stays unknown (Event.TargetReason).
const (
	TargetReasonMissing      = "no_target_evidence"
	TargetReasonAmbiguous    = "ambiguous"
	TargetReasonConflict     = "conflicting_sources"
	TargetReasonMalformed    = "malformed"
	TargetReasonTruncated    = "truncated"
	TargetReasonMismatch     = "scope_mismatch"
	TargetReasonNameOnly     = "name_without_arn"
	TargetReasonCallerARN    = "caller_arn"
	TargetReasonActionDiffer = "action_mismatch"
)

// targetKind is how one service names its single-resource targets.
type targetKind struct {
	service string // ARN service field
	prefix  string // resource field prefix: "parameter/", "secret:"
	fact    string // request fact holding the caller's name for it
}

var (
	ssmParameterKind = targetKind{service: "ssm", prefix: "parameter/", fact: FactParameter}
	smSecretKind     = targetKind{service: "secretsmanager", prefix: "secret:", fact: FactSecretID}
)

// targetOps lists the operations whose target is recovered. Narrow on
// purpose: a new operation is added with its own resource kind.
var targetOps = map[string]map[string]targetKind{
	"ssm.amazonaws.com": {
		"GetParameter": ssmParameterKind, "GetParameters": ssmParameterKind, "GetParameterHistory": ssmParameterKind,
	},
	"secretsmanager.amazonaws.com": {
		"GetSecretValue": smSecretKind, "DescribeSecret": smSecretKind,
	},
}

// TracksTarget reports whether the target of e's operation is recovered.
func TracksTarget(e Event) bool {
	_, ok := targetOps[e.EventSource][e.EventName]
	return ok
}

// partitionOf is the ARN partition of region.
func partitionOf(region string) string {
	switch {
	case strings.HasPrefix(region, "cn-"):
		return "aws-cn"
	case strings.HasPrefix(region, "us-gov-"):
		return "aws-us-gov"
	}
	return "aws"
}

// SSMParameterARN is the ARN of the SSM parameter name in region and account,
// built as target recovery builds it from a request's name (unredacted: the
// caller redacts with RedactResource, as the parser does, so an inventory row
// and an event's target join).
func SSMParameterARN(region, account, name string) string {
	return "arn:" + partitionOf(region) + ":ssm:" + region + ":" + account + ":parameter/" +
		strings.TrimPrefix(name, "/")
}

// validTargetARN reports whether arn names a resource of kind in e's region
// and recipient account, and why not.
func validTargetARN(e Event, k targetKind, arn string) (bool, string) {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" {
		return false, TargetReasonMalformed
	}
	if e.PrincipalARN != "" && arn == e.PrincipalARN {
		return false, TargetReasonCallerARN
	}
	if parts[1] != partitionOf(e.Region) || parts[2] != k.service || parts[3] != e.Region ||
		e.AccountID == "" || parts[4] != e.AccountID {
		return false, TargetReasonMismatch
	}
	if !strings.HasPrefix(parts[5], k.prefix) || len(parts[5]) == len(k.prefix) {
		return false, TargetReasonMismatch
	}
	return true, ""
}

// resolveTarget fills e.Target, e.TargetBasis and e.TargetReason from the
// record's resources, its request facts (before redaction) and, for a
// denial, errorMessage. It is a no-op for an operation targetOps does not
// list.
func resolveTarget(e *Event, errorMessage string) {
	k, ok := targetOps[e.EventSource][e.EventName]
	if !ok {
		return
	}
	unknown := func(reason string) {
		e.Target, e.TargetBasis, e.TargetReason = "", TargetUnknown, reason
	}

	// 1. resources[]: exactly one resource of the operation's kind.
	fromRes := ""
	for _, arn := range e.Resources {
		if ok, _ := validTargetARN(*e, k, arn); !ok {
			continue
		}
		if fromRes != "" && fromRes != arn {
			unknown(TargetReasonAmbiguous)
			return
		}
		fromRes = arn
	}

	// 2. the request field: one name (a comma means several).
	fromReq, reqName, reqReason := "", "", ""
	if v := strings.TrimSpace(e.RequestFacts[k.fact]); v != "" {
		switch {
		case strings.Contains(v, ","):
			reqReason = TargetReasonAmbiguous
		case strings.HasPrefix(v, "arn:"):
			if ok, why := validTargetARN(*e, k, v); ok {
				fromReq = v
			} else {
				reqReason = why
			}
		case k == ssmParameterKind:
			// An SSM parameter's ARN is fixed by its name.
			fromReq = SSMParameterARN(e.Region, e.AccountID, v)
			if e.Region == "" || e.AccountID == "" {
				fromReq, reqReason = "", TargetReasonMismatch
			}
		default:
			// A secret's name lacks the ARN's random suffix.
			reqName, reqReason = v, TargetReasonNameOnly
		}
	}

	// 3. the denial's "on resource: <ARN>", only when AWS refused the call.
	fromErr, errReason := "", ""
	if e.AuthorizationDenied && errorMessage != "" {
		fromErr, errReason = errorResourceARN(*e, k, errorMessage)
	}

	// Sources that name a target must agree.
	var named []string
	for _, c := range []string{fromRes, fromReq, fromErr} {
		if c != "" {
			named = append(named, c)
		}
	}
	for _, c := range named[min(len(named), 1):] {
		if c != named[0] {
			unknown(TargetReasonConflict)
			return
		}
	}
	// A secret named only by its name must match the ARN the denial names.
	if reqName != "" && fromErr != "" && !secretARNNames(fromErr, reqName) {
		unknown(TargetReasonConflict)
		return
	}
	switch {
	case fromRes != "":
		e.Target, e.TargetBasis = fromRes, TargetFromResources
	case fromReq != "":
		e.Target, e.TargetBasis = fromReq, TargetFromRequest
	case fromErr != "":
		e.Target, e.TargetBasis = fromErr, TargetFromError
	case reqReason != "":
		unknown(reqReason)
	case errReason != "":
		unknown(errReason)
	default:
		unknown(TargetReasonMissing)
	}
}

// TargetFromInventoryName is the basis tracking records (services side, never
// this parser) when a Secrets Manager read named its secret only by name and
// exactly one current secret of that name, in the event's workspace,
// connector, account and region, is in AuthSec's inventory (AS-386). It is
// weaker than every parser basis: the record never named the ARN.
const TargetFromInventoryName = "inventory_name_match"

// Reasons a name-only secret target stays unknown after the inventory match.
const (
	TargetReasonNameNotInInventory = "name_not_in_inventory"
	TargetReasonNameAmbiguous      = "name_ambiguous"
)

// SecretNameOfARN is the secret name of a full Secrets Manager secret ARN
// ("arn:<p>:secretsmanager:<region>:<account>:secret:<name>-<6 alphanumerics>").
// ok is false for anything else: a partial ARN, a wildcard pattern, another
// service.
func SecretNameOfARN(arn string) (string, bool) {
	parts := strings.SplitN(arn, ":", 7)
	if len(parts) != 7 || parts[0] != "arn" || parts[2] != "secretsmanager" || parts[5] != "secret" ||
		strings.ContainsAny(arn, "*?") {
		return "", false
	}
	res := parts[6]
	if len(res) < 8 || res[len(res)-7] != '-' {
		return "", false
	}
	for _, c := range res[len(res)-6:] {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return "", false
		}
	}
	return res[:len(res)-7], true
}

// secretARNNames reports whether a secret ARN names the secret name (its
// resource is "secret:<name>-<6 characters>").
func secretARNNames(arn, name string) bool {
	parts := strings.SplitN(arn, ":", 7)
	if len(parts) < 7 {
		return false
	}
	res := parts[6]
	return len(res) == len(name)+7 && strings.HasPrefix(res, name+"-")
}

// errorResourceARN parses an authorization error's "on resource: <ARN>" and
// validates it, or returns "" and why. Exactly one such phrase; the ARN must
// end at whitespace (an ARN at the very end may be truncated); when the
// message names the refused action ("perform: svc:Op") it must be e's.
func errorResourceARN(e Event, k targetKind, msg string) (string, string) {
	const marker = "on resource: "
	if strings.Count(msg, marker) != 1 {
		if strings.Contains(msg, marker) {
			return "", TargetReasonAmbiguous
		}
		return "", TargetReasonMissing
	}
	if i := strings.Index(msg, "perform: "); i >= 0 {
		rest := msg[i+len("perform: "):]
		action := rest
		if j := strings.IndexAny(rest, " \t\n"); j >= 0 {
			action = rest[:j]
		}
		if action != k.service+":"+e.EventName {
			return "", TargetReasonActionDiffer
		}
	}
	rest := msg[strings.Index(msg, marker)+len(marker):]
	j := strings.IndexAny(rest, " \t\n")
	if j < 0 {
		return "", TargetReasonTruncated
	}
	arn := rest[:j]
	if !strings.HasPrefix(arn, "arn:") {
		// Secrets Manager may echo the secretId as the caller passed it.
		return "", TargetReasonNameOnly
	}
	if ok, why := validTargetARN(e, k, arn); !ok {
		return "", why
	}
	return arn, ""
}
