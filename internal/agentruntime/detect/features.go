package detect

import (
	"strings"
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// Thin exported wrappers for the aws_event/1 features
// (internal/agentruntime/awsevent, AS-360). Each returns exactly what the
// rules above compute; none changes a rule, a baseline or a finding. The
// Baseline readers below only read: they never learn or note anything.

// API is the baseline's action key of e: "service:EventName"
// ("secretsmanager:GetSecretValue"), EventName alone without a source.
func API(e agentruntime.Event) string { return api(e) }

// ResourceKey is the resource baseline's key of e ("" when the call names no
// resource): the typed fact (secret and parameter names hashed), else the
// first ARN.
func ResourceKey(e agentruntime.Event) string { return resourceKey(e) }

// IsReadCall reports whether e is a read: the record's readOnly when stated,
// else a Get/List/Describe-style name (what OwnExpected reads).
func IsReadCall(e agentruntime.Event) bool { return readCall(e) }

// ClassOf is the action class of e as R-MODEL-THEN-ACT classes it: x's
// classifier, else the installed one, else MinimalClassifier.
func ClassOf(x EvalContext, e agentruntime.Event) string {
	return classifierOf(x).ClassOf(e.EventSource, e.EventName)
}

// DeclaredAny reports whether e falls in any active automation declaration
// of list, of any kind (iac, secrets_sync, ci_oidc).
func DeclaredAny(list []Automation, e agentruntime.Event) bool {
	for _, k := range []string{DeclIaC, DeclSecretsSync, DeclCIOIDC} {
		if declared(list, k, e) != nil {
			return true
		}
	}
	return false
}

// SeenService reports whether the identity made any call of service svc
// before ("svc:" action keys).
func (b *Baseline) SeenService(svc string) bool {
	p := svc + ":"
	for k := range b.seen[KindAction] {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}

// SeenCount is how many keys of kind the identity has learned.
func (b *Baseline) SeenCount(kind string) int { return len(b.seen[kind]) }

// DeniedInWindow is the authorization denials in the minutes-long window
// ending at at's minute (the loaded per-minute buckets, as D5 counts them).
func (b *Baseline) DeniedInWindow(at time.Time, minutes int) int {
	return b.deniedInWindow(at.UTC().Unix()/60, minutes)
}
