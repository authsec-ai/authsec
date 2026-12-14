package detect

import (
	"strings"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// OwnUnexpectedDetail prefixes the detail of a finding on one of AuthSec's
// own roles doing what it never does by design.
const OwnUnexpectedDetail = "AuthSec's own role, outside what it does: "

// readOnlyPrefixes name read calls when a record does not state readOnly.
var readOnlyPrefixes = []string{"Get", "List", "Describe", "Head", "Lookup", "BatchGet", "Search", "Scan", "Query"}

// OwnExpected reports whether e, made by one of AuthSec's own roles, is what
// that role does by design (DECISION C4-3, narrowed 2026-12-14):
//
//   - a refused or failed call, from any own role: discovery probes surfaces
//     it may not read, and the self-test role proves denies;
//   - a read (readOnly, or a Get/List/Describe-style call when the record
//     does not say), from any own role: that is discovery (Logs Insights
//     queries included: the discovery template grants StartQuery only on
//     the DNS query-log groups the customer names and aws/spans);
//   - a write from a role AuthSec writes with (actuator: enforcement,
//     self-test, remediation): AuthSec's stops, access policies and fixes,
//     recorded with intent in AuthSec and proven by CloudTrail.
//
// Never expected, from any own role, when it succeeded: reading a secret
// value or parameter (AuthSec never does), calling a model, weakening logging, assuming another role, or -- for a read-only
// role (discovery, or a role learned from trust or from AuthSec's principal
// assuming it) -- any write. Those are evaluated like any principal's.
func OwnExpected(e agentruntime.Event, actuator bool) bool {
	if e.ErrorCode != "" || e.AuthorizationDenied {
		return true
	}
	if _, ok := SecretRead(e); ok {
		return false
	}
	if _, ok := WeakensLogging(e); ok {
		return false
	}
	if e.IsModelCall() ||
		(e.EventSource == "sts.amazonaws.com" && strings.HasPrefix(e.EventName, "AssumeRole")) {
		return false
	}
	if readCall(e) || agentruntime.IsLogSearch(e) {
		return true
	}
	return actuator
}

func readCall(e agentruntime.Event) bool {
	if e.ReadOnly != nil {
		return *e.ReadOnly
	}
	for _, p := range readOnlyPrefixes {
		if strings.HasPrefix(e.EventName, p) {
			return true
		}
	}
	return false
}
