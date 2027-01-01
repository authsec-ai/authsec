package detect

import (
	"regexp"
	"strings"
	"sync"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// Known automation (PR #114 review §1.3, L2). Two separate things:
//
//   - RECOGNITION (RecognizeAutomation): what a record says about the
//     client -- a Terraform, CDK or CloudFormation user agent, a call
//     CloudFormation made with its service role, a GitHub Actions OIDC
//     session, the External Secrets operator's user agent. It is CONTEXT on
//     the finding (Finding.Automation, agent_alert.automation) and never
//     changes a severity by itself: a user agent is caller-chosen, so an
//     attacker can claim to be Terraform (DECISION L2-3). The one built-in
//     effect is R-FAST-PIVOT's for GitHub Actions OIDC sessions, which rests
//     on the session's web-identity provider (set by STS, not the caller).
//   - DECLARATION (Automation): a workspace states, as data approved by a
//     second person, that a principal pattern (optionally narrowed by a
//     user-agent product or an OIDC provider) is its IaC, secrets-sync or CI
//     identity. Declarations change what the rules do for that principal:
//       iac           D3 is lowered to "low" (D3Effect "low") or quiet -- no
//                     alert, the hit counted on the declaration (D3Effect
//                     "quiet");
//       secrets_sync  R-SECRET-SWEEP at its normal cadence (every secret the
//                     sweep reads has been read by the identity before) is
//                     quiet; a sweep that reads a secret it never read fires;
//       ci_oidc       R-FAST-PIVOT for its GitHub Actions OIDC sessions
//                     fires only on a user-agent family new for the role
//                     (network changes of hosted runners are ignored).

// Recognised automation kinds (Finding.Automation).
const (
	AutoTerraform       = "terraform"
	AutoCDK             = "cdk"
	AutoCloudFormation  = "cloudformation"
	AutoGitHubActions   = "github_actions"
	AutoExternalSecrets = "external_secrets"
)

// Declaration kinds and D3 effects.
const (
	DeclIaC         = "iac"
	DeclSecretsSync = "secrets_sync"
	DeclCIOIDC      = "ci_oidc"

	EffectLow   = "low"
	EffectQuiet = "quiet"

	// GitHubOIDCProvider is GitHub Actions' OIDC issuer host.
	GitHubOIDCProvider = "token.actions.githubusercontent.com"
)

// ValidDeclKind reports whether k is a declaration kind.
func ValidDeclKind(k string) bool { return k == DeclIaC || k == DeclSecretsSync || k == DeclCIOIDC }

// UAProducts are the product names a user agent lists, lower case: the part
// before "/" of every token outside parentheses ("APN/1.0 HashiCorp/1.0
// Terraform/1.9.0 (+https://www.terraform.io) terraform-provider-aws/5.50.0"
// -> apn, hashicorp, terraform, terraform-provider-aws).
func UAProducts(ua string) map[string]bool {
	out := map[string]bool{}
	depth := 0
	for _, tok := range strings.Fields(ua) {
		if strings.HasPrefix(tok, "(") {
			depth++
		}
		if depth == 0 {
			t := strings.Trim(tok, "[]")
			if i := strings.IndexByte(t, '/'); i >= 0 {
				t = t[:i]
			}
			if t = strings.ToLower(strings.TrimSpace(t)); t != "" && len(t) <= 64 {
				out[t] = true
			}
		}
		if strings.HasSuffix(tok, ")") && depth > 0 {
			depth--
		}
	}
	return out
}

// IsGitHubActionsOIDC reports whether e was made with a session obtained
// through GitHub Actions' OIDC provider (sessionContext.webIdFederationData).
func IsGitHubActionsOIDC(e agentruntime.Event) bool {
	return strings.Contains(strings.ToLower(e.WebIDProvider), GitHubOIDCProvider)
}

// RecognizeAutomation is the automation e's record names ("" = none).
func RecognizeAutomation(e agentruntime.Event) string {
	if IsGitHubActionsOIDC(e) {
		return AutoGitHubActions
	}
	if e.InvokedBy == "cloudformation.amazonaws.com" || strings.EqualFold(strings.TrimSpace(e.SourceIP), "cloudformation.amazonaws.com") {
		return AutoCloudFormation
	}
	p := UAProducts(e.UserAgent)
	switch {
	case p["terraform"] || p["terraform-provider-aws"] || p["opentofu"]:
		return AutoTerraform
	case p["aws-cdk"] || p["cdk"]:
		return AutoCDK
	case p["cloudformation.amazonaws.com"] || p["aws-cloudformation"]:
		return AutoCloudFormation
	case p["external-secrets"] || p["externalsecrets"]:
		return AutoExternalSecrets
	}
	return ""
}

/* ------------------------------------------------------------------------- */
/*                               Scope matching                               */
/* ------------------------------------------------------------------------- */

var globCache sync.Map // pattern -> *regexp.Regexp

// GlobMatch reports whether s matches pattern, where "*" matches any run of
// characters (including "/" and ":") and everything else is literal.
func GlobMatch(pattern, s string) bool {
	if pattern == "" {
		return false
	}
	if !strings.Contains(pattern, "*") {
		return pattern == s
	}
	v, ok := globCache.Load(pattern)
	if !ok {
		parts := strings.Split(pattern, "*")
		for i, p := range parts {
			parts[i] = regexp.QuoteMeta(p)
		}
		re, err := regexp.Compile("^" + strings.Join(parts, ".*") + "$")
		if err != nil {
			return false
		}
		v, _ = globCache.LoadOrStore(pattern, re)
	}
	return v.(*regexp.Regexp).MatchString(s)
}

// PrincipalARNs are the ARNs a principal pattern is matched against: the
// attribution ARN (the session issuer's role, or the IAM user) and the
// caller's own ARN (an assumed-role session ARN).
func PrincipalARNs(e agentruntime.Event) []string {
	var out []string
	if a := e.Attribution().ARN; a != "" {
		out = append(out, a)
	}
	if e.PrincipalARN != "" {
		out = append(out, e.PrincipalARN)
	}
	return out
}

// CloudPrincipal is an Azure or Google Cloud caller as a scope names it:
// "azure:<object id>", or "gcp:<address>" ("gcp:principal://..." for a
// federated one). "" when the record states no id, or for another provider.
// A display name is never used: any app can take it.
func CloudPrincipal(e agentruntime.Event) string {
	switch {
	case strings.TrimSpace(e.PrincipalID) == "":
	case e.Provider == agentruntime.ProviderAzure:
		return NormalCloudPrincipal("azure:" + e.PrincipalID)
	case e.Provider == agentruntime.ProviderGCP:
		return NormalCloudPrincipal("gcp:" + e.PrincipalID)
	}
	return ""
}

// NormalCloudPrincipal is p as CloudPrincipal writes it. Only a federated
// subject is case-sensitive.
func NormalCloudPrincipal(p string) string {
	if p = strings.TrimSpace(p); strings.HasPrefix(p, "gcp:principal://") {
		return p
	}
	return strings.ToLower(p)
}

// CloudOperation is an Azure or Google Cloud event's operation as a scope names
// it: AzureOperation's form, or "<service>:<method>" for Google Cloud, the
// method whole: storage.buckets.delete is not storage.objects.delete.
func CloudOperation(e agentruntime.Event) string {
	switch e.Provider {
	case agentruntime.ProviderAzure:
		return AzureOperation(e.EventName)
	case agentruntime.ProviderGCP:
		return strings.ToLower(strings.TrimPrefix(e.EventSource, "gcp:") + ":" + strings.TrimSpace(e.EventName))
	}
	return ""
}

// Scope is a principal scope shared by scoped suppressions and automation
// declarations. Empty narrowing fields match anything; PrincipalPattern is
// required. For AWS it is a glob over an ARN; for Azure and Google Cloud it
// names one caller (CloudPrincipal) and Operation is the narrowing.
type Scope struct {
	PrincipalPattern   string `json:"principal_pattern"`
	SessionNamePattern string `json:"session_name_pattern,omitempty"`
	UserAgentProduct   string `json:"user_agent_product,omitempty"`
	OIDCProvider       string `json:"oidc_provider,omitempty"`
	Operation          string `json:"operation,omitempty"`
}

// Matches reports whether e falls in the scope.
func (s Scope) Matches(e agentruntime.Event) bool {
	if s.PrincipalPattern == "" {
		return false
	}
	if e.Provider == agentruntime.ProviderAzure || e.Provider == agentruntime.ProviderGCP {
		// Access given to everyone is never a pipeline's routine.
		return s.PrincipalPattern == CloudPrincipal(e) && (s.Operation == "" || s.Operation == CloudOperation(e)) &&
			e.RequestFacts[agentruntime.FactAccessChange] != agentruntime.AccessPublic
	}
	if s.Operation != "" {
		return false
	}
	hit := false
	for _, a := range PrincipalARNs(e) {
		if GlobMatch(s.PrincipalPattern, a) {
			hit = true
			break
		}
	}
	if !hit {
		return false
	}
	if s.SessionNamePattern != "" && !GlobMatch(s.SessionNamePattern, e.SessionName) {
		return false
	}
	if s.UserAgentProduct != "" && !UAProducts(e.UserAgent)[strings.ToLower(s.UserAgentProduct)] {
		return false
	}
	if s.OIDCProvider != "" && !strings.Contains(strings.ToLower(e.WebIDProvider), strings.ToLower(s.OIDCProvider)) {
		return false
	}
	return true
}

// Automation is one ACTIVE declaration of a workspace.
type Automation struct {
	ID       string
	Kind     string // DeclIaC | DeclSecretsSync | DeclCIOIDC
	Scope    Scope
	D3Effect string // iac: EffectLow | EffectQuiet
}

// declared is the first active declaration of kind that e falls in.
func declared(list []Automation, kind string, e agentruntime.Event) *Automation {
	for i := range list {
		a := &list[i]
		if a.Kind != kind {
			continue
		}
		sc := a.Scope
		if kind == DeclCIOIDC && sc.OIDCProvider == "" {
			sc.OIDCProvider = GitHubOIDCProvider
		}
		if sc.Matches(e) {
			return a
		}
	}
	return nil
}
