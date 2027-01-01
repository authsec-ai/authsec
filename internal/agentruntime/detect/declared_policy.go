package detect

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// DeclaredPolicy is what a workspace says one identity is for: the operations
// it may perform, for the time that was in force
// (services/agent_declared_policy.go).
type DeclaredPolicy struct {
	// Allow are patterns over PolicyOperation, in NormalPolicyPattern's form.
	Allow []string
	// Since and Until (zero: still in force): only a call made between them is
	// judged by it, however late its record arrives.
	Since, Until time.Time
}

// policyAt is the one of list in force at t, nil when none was.
func policyAt(list []DeclaredPolicy, t time.Time) *DeclaredPolicy {
	for i := range list {
		if p := &list[i]; !t.Before(p.Since) && (p.Until.IsZero() || t.Before(p.Until)) {
			return p
		}
	}
	return nil
}

// PolicyOperation is the operation a declared policy judges: "s3:getobject",
// "microsoft.storage/storageaccounts/delete" or
// "storage.googleapis.com:storage.buckets.delete". "" when e is not an
// operation that succeeded, or its record doesn't say so.
func PolicyOperation(e agentruntime.Event) string {
	switch e.Provider {
	case "", agentruntime.ProviderAWS:
		if e.ErrorCode == "" && e.IsAPICall() && e.InvokedBy == "" {
			return strings.ToLower(api(e))
		}
	case agentruntime.ProviderAzure:
		// Sign-ins are no operation, and the Graph log names only the method.
		if e.Succeeded && (e.EventType == "AzureActivity" || e.EventType == "AzureAudit") {
			// Azure Policy logs its own check of a change under who made it.
			if op := CloudOperation(e); !strings.HasPrefix(op, "microsoft.authorization/policies/") {
				return op
			}
		}
	case agentruntime.ProviderGCP:
		if e.Succeeded {
			return CloudOperation(e)
		}
	}
	return ""
}

// NormalPolicyPattern is p as PolicyOperation writes operations; "*" matches
// any run of characters.
func NormalPolicyPattern(p string) string {
	return strings.Replace(AzureOperation(p), ".amazonaws.com:", ":", 1)
}

// PolicyAllows reports whether one of allow covers op. op may itself be a
// pattern: it is covered when everything it matches is.
func PolicyAllows(allow []string, op string) bool {
	for _, p := range allow {
		if GlobMatch(p, op) {
			return true
		}
	}
	return false
}

// gcpReads are how the methods that only read begin.
var gcpReads = []string{"get", "list", "aggregatedlist", "search", "read", "batchget", "batchread", "lookup", "access"}

// onlyReads reports whether e's record shows that it changed nothing.
func onlyReads(e agentruntime.Event) bool {
	if e.ReadOnly != nil {
		return *e.ReadOnly
	}
	if e.Provider != agentruntime.ProviderGCP || e.EventCategory != agentruntime.GCPLogData {
		return false
	}
	// The Data Access log also has the writes and deletes of data.
	m := strings.ToLower(strings.TrimSpace(e.EventName))
	m = m[strings.LastIndexAny(m, "./")+1:]
	return slices.ContainsFunc(gcpReads, func(r string) bool { return strings.HasPrefix(m, r) })
}

// outsidePolicy is R-OUTSIDE-POLICY: an identity with a declared policy
// succeeds in an operation the policy doesn't list. It doesn't learn and
// doesn't wait for other rules: the workspace said what is expected. Quiet are
// refused calls (D5 counts them), calls a service made for the identity,
// AuthSec's own setup, and sts:GetCallerIdentity, which every SDK makes and
// which gives nothing.
func (r *ruleRun) outsidePolicy() {
	e, p := r.e, policyAt(r.x.Policies, r.at)
	if p == nil || r.x.ownProvisioning(e) || r.x.ownRoleOpened(e) || r.x.AzureOwnApp != nil && r.x.AzureOwnApp(e) {
		return
	}
	op := PolicyOperation(e)
	if op == "" || op == "sts:getcalleridentity" || PolicyAllows(p.Allow, op) {
		return
	}
	sev := SeverityHigh
	if onlyReads(e) {
		sev = SeverityMedium
	}
	r.add(ROutsidePolicy, sev, fmt.Sprintf("succeeded: %s, not in the policy declared for this identity", op))
}
