package detect

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// The SecOps C4 rules (SPEC-authsec-iga-backend §6.5.3) and the widened D3
// (§6.5.2). Every rule here runs for every principal; what a rule needs to
// remember between batches (a key's refused services, a session's rhythm, an
// identity's last model call) is a Window, keyed by SessionKey or "*" for the
// identity, which the caller loads and persists with the baseline.
//
// Claim boundaries (§3): a refused call is "attempted and refused", a log
// search is "searched for secrets", a successful harmful call "succeeded".
// Details never carry a secret value, a secret's name, a search pattern or
// an object key (only that the key looks like a probe).

/* ------------------------------------------------------------------------- */
/*                                 Context                                    */
/* ------------------------------------------------------------------------- */

// EvalContext is what the caller knows about the subject and the workspace.
type EvalContext struct {
	// DiscoveryAssume matches only the platform caller opening this connector's
	// discovery role. It applies to R-XACCOUNT, R-RHYTHM and D7
	// (ownRoleOpened), before baseline learning.
	DiscoveryAssume func(agentruntime.Event) bool
	// ConnectorRoleAssume matches only the platform caller opening one of the
	// roles this connector's bindings record (enforcement, self-test,
	// remediation) by exact ARN (AS-385). It applies where DiscoveryAssume does.
	ConnectorRoleAssume func(agentruntime.Event) bool
	// OwnSetupRefusal matches only AWS refusing AuthSec's own setup role, as
	// recorded from this connector's stack, a read CloudFormation makes while
	// it creates or updates that stack and the role's policy does not allow.
	// It applies to D5 alone: a burst of nothing else is a gap in the setup
	// role's permissions (integration health), not behaviour.
	OwnSetupRefusal func(agentruntime.Event) bool
	// OwnSetupWrite matches only CloudFormation building one of this
	// connector's own AuthSec roles from AuthSec's template (the account
	// owner deploying the Quick Create, enforcement or remediation stack). It
	// applies to D3 alone.
	OwnSetupWrite func(agentruntime.Event) bool
	// OwnProvisioning matches only an event that verified provenance shows is
	// AuthSec's own event-stream stack building what it records for this
	// connector (AS-260): the resource is recorded from the connector's own
	// CloudFormation stacks, the action is in that resource's expected set
	// (trust, policy name and actions, passed role, a logging change that
	// keeps management events, EventBridge reading its connection's secret)
	// and the event is inside the stack's create or update window. Never a
	// name or a tag. It applies to D1, D3 (IAM and widened) and D4 alone.
	OwnProvisioning func(agentruntime.Event) bool
	// AzureOwnApp reports whether an Azure call was made with the app AuthSec
	// is connected with. It lowers D3 on a role assignment, which connecting
	// a tenant makes (azure.go), and nothing else.
	AzureOwnApp func(agentruntime.Event) bool
	// AzureSignInsRead reports whether the connection's service principal
	// sign-in logs reached AuthSec without a break since from. Nil: not known,
	// and an unused Entra credential is not reported.
	AzureSignInsRead func(from time.Time) bool
	// GCPKeyUseRead reports whether a Google Cloud project's Data Access logs
	// reached AuthSec without a break since from. Nil: not known, and an unused
	// service account key is not reported.
	GCPKeyUseRead func(project string, from time.Time) bool
	// VendorApp: the caller is one of Microsoft's own apps in the tenant.
	VendorApp bool
	// AdminRole reports whether the role e opened is an administrator, from
	// the inventory (nil: not known). It applies to D7 in the identity's
	// learning period alone (AS-447).
	AdminRole func(agentruntime.Event) bool
	// FederatedAdmin reports whether e is the first time its caller opened an
	// administrator role by signing in through an identity provider (AS-458).
	// Such a caller has no AWS identity, so its baseline can't say.
	FederatedAdmin func(agentruntime.Event) bool
	// AI: the subject is labelled AI workload, suggested agent or agent.
	AI bool
	// Compute: the subject runs a workload (Lambda, ECS, EC2, AgentCore).
	Compute bool
	// AuthSecOwn: the principal is one of AuthSec's own roles.
	AuthSecOwn bool
	// AuthSecActuator: that own role is one AuthSec writes with
	// (enforcement, self-test, remediation); otherwise it is read-only by
	// design (OwnExpected).
	AuthSecActuator bool
	// Unresolved: the principal is not in the inventory (an unknown key, a
	// principal of another account, an anonymous caller).
	Unresolved bool
	// ConnectorAccount is the connected account the event was read from.
	ConnectorAccount string
	// Classifier classes actions (nil: the minimal fallback).
	Classifier ActionClassifier
	// Indicators is the effective indicator list (nil: none).
	Indicators *Indicators
	// Outside reports whether a source address is outside AWS (ok false when
	// it cannot tell: no ranges loaded). nil: R-OFF-AWS-ROLE-CREDS is off.
	Outside func(sourceIP string) (outside, ok bool)
	// Unread reports whether part of CloudTrail since from was not read for
	// the event's connector, so silence since then proves nothing
	// (R-DORMANT-KEY). nil: nothing is known to be missing.
	Unread func(from time.Time) bool
	// Chain is the workspace's issuance and Cognito sign-up state (nil: none).
	Chain *Chain
	// ProfileRoles resolves an EC2 instance profile (ARN or name) in account
	// to the role(s) it holds, from the inventory (nil, or no answer: the
	// profile is unresolved and D3 learns the profile itself).
	ProfileRoles func(account, profile string) []string
	// OwnAccounts are the workspace's connected AWS accounts (its
	// organisation, as far as AuthSec knows it): R-XACCOUNT does not treat
	// them as external (L2).
	OwnAccounts map[string]bool
	// Automations are the workspace's active automation declarations
	// (automation.go).
	Automations []Automation
	// Policies are what the workspace declared this identity may do, now and
	// before (none: nothing was).
	Policies []DeclaredPolicy
}

// ownProvisioning reports whether x says e is AuthSec's own provisioning.
func (x EvalContext) ownProvisioning(e agentruntime.Event) bool {
	return x.OwnProvisioning != nil && x.OwnProvisioning(e)
}

// ownRoleOpened reports whether x says e is the platform caller opening one
// of the roles this connector records as AuthSec's.
func (x EvalContext) ownRoleOpened(e agentruntime.Event) bool {
	return e.EventName == "AssumeRole" && e.EventSource == "sts.amazonaws.com" &&
		((x.DiscoveryAssume != nil && x.DiscoveryAssume(e)) || (x.ConnectorRoleAssume != nil && x.ConnectorRoleAssume(e)))
}

// AdminRoleDetail ends the detail of a D7 raised in the learning period. It
// does not say "for the first time": AuthSec has watched the identity for less
// than a day.
const AdminRoleDetail = ", an administrator role, while AuthSec was still learning this identity"

// FederatedAdminDetail ends the detail of a D7 raised by a sign-in through an
// identity provider.
const FederatedAdminDetail = ", an administrator role, by signing in through an identity provider"

// adminRoleOpened reports whether x says the role e opened is an
// administrator. A caller of another account is R-XACCOUNT's, which has no
// learning period: one call, one alert.
func (x EvalContext) adminRoleOpened(e agentruntime.Event) bool {
	if caller := callerAccount(e); caller != "" && e.AccountID != "" && caller != e.AccountID {
		return false
	}
	return x.AdminRole != nil && x.AdminRole(e)
}

// ownEntry is the item (Entry.K) of a call in Window.Calls that ownRoleOpened
// matched: a rhythm of nothing but these is AuthSec's schedule.
const ownEntry = "own"

// Window is one key's, session's or identity's rule state (persisted as
// JSON in agent_detect_state). Times are unix seconds (Rhythm: millis).
type Window struct {
	// N1: the events each window rule saw, by event time (windows.go).
	Refused []Entry `json:"dr,omitempty"` // R-REFUSED-SWEEP: K = service
	Lists   []Entry `json:"sl,omitempty"` // R-SECRET-SWEEP: ListSecrets / DescribeParameters
	Secrets []Entry `json:"sr,omitempty"` // R-SECRET-SWEEP: reads, K = hashed secret or parameter
	Objects []Entry `json:"ob,omitempty"` // R-WRITE-DELETE: K = "p:" / "d:" (or "x:" once paired) + hashed object
	Calls   []Entry `json:"yc,omitempty"` // R-RHYTHM: every call of the key or session
	Denials []Entry `json:"dn,omitempty"` // D5: the identity's refusals (cited only)
	// OwnDenied: of a minute's denials, how many OwnSetupRefusal matched
	// (unix minute -> count). D5 stays quiet only for a window of nothing else.
	OwnDenied map[int64]int `json:"od,omitempty"`
	ModelEv   string        `json:"mi,omitempty"` // R-MODEL-THEN-ACT: the event id of the call at ModelAt

	// Before N1 (read once, then moved into the lists above by upgrade).
	Denied  map[string]int64 `json:"d,omitempty"` // service -> last refusal (R-REFUSED-SWEEP)
	ListAt  int64            `json:"l,omitempty"` // last ListSecrets / DescribeParameters (R-SECRET-SWEEP)
	Reads   map[string]int64 `json:"r,omitempty"` // secret or parameter hash -> last read
	Puts    map[string]int64 `json:"p,omitempty"` // object hash -> last PutObject (R-WRITE-DELETE)
	ModelAt int64            `json:"m,omitempty"` // last model call (R-MODEL-THEN-ACT)
	First   int64            `json:"f,omitempty"` // first call seen of this key or session
	Rhythm  *Rhythm          `json:"y,omitempty"`
	// NewAt: the last read of a secret or parameter the identity never read
	// before (R-SECRET-SWEEP's "normal cadence" for a secrets_sync
	// declaration, L2).
	NewAt int64            `json:"n,omitempty"`
	Fired map[string]int64 `json:"x,omitempty"` // rule -> when it last fired for this window
	// Tried: R-KEY-NEW-PLACE's refused or failed attempts of a long-term key
	// from a place it never succeeded from ("n:<network>", "u:<family>" ->
	// last attempt); never a baseline (DECISION F2-4).
	Tried map[string]int64 `json:"k,omitempty"`
	// Places: R-SESSION-TWO-PLACES' calls of a temporary key, K = "<network>
	// <client family>", thinned (insertPlace).
	Places []Entry `json:"pl,omitempty"`
}

// Rhythm is R-RHYTHM's state.
type Rhythm struct {
	Last    int64   `json:"t"` // unix millis of the last call
	Burst   int     `json:"b"` // calls in the current burst
	Pauses  []int64 `json:"p,omitempty"`
	Cycles  int     `json:"c"`
	FiredAt int64   `json:"f,omitempty"`
}

// LoadWindow installs a stored window.
func (b *Baseline) LoadWindow(key string, w *Window) {
	if w != nil {
		w.upgrade()
		b.windows[key] = w
	}
}

// DirtyWindows are the windows changed since load, to persist.
func (b *Baseline) DirtyWindows() map[string]*Window {
	out := map[string]*Window{}
	for k := range b.dirty {
		out[k] = b.windows[k]
	}
	return out
}

func (b *Baseline) window(key string) *Window {
	w, ok := b.windows[key]
	if !ok {
		w = &Window{}
		b.windows[key] = w
	}
	b.dirty[key] = true
	return w
}

// Prune drops window entries older than keep before now (the caller calls it
// before persisting).
func (w *Window) Prune(now time.Time, keep time.Duration) {
	cut := now.Add(-keep).Unix()
	for _, m := range []map[string]int64{w.Denied, w.Reads, w.Puts, w.Tried} {
		for k, t := range m {
			if t < cut {
				delete(m, k)
			}
		}
	}
	for m := range w.OwnDenied {
		if m*60 < cut {
			delete(w.OwnDenied, m)
		}
	}
	if w.ListAt < cut {
		w.ListAt = 0
	}
	if w.ModelAt < cut {
		w.ModelAt = 0
	}
	w.pruneEntries(cut)
}

// IdentityWindow is the key of the identity-wide window.
const IdentityWindow = "*"

// SessionKey is the key or session a call belongs to (§6.6.1's strong
// indicator): the access key id when the record states one (an ASIA key is
// one session), else the session issuer, session name and issue time, else
// the principal.
func SessionKey(e agentruntime.Event) string {
	switch {
	case e.AccessKeyID != "":
		return "key:" + e.AccessKeyID
	case e.SessionIssuerARN != "":
		t := ""
		if e.SessionCreatedAt != nil {
			t = e.SessionCreatedAt.UTC().Format(time.RFC3339)
		}
		return "sess:" + e.SessionIssuerARN + "/" + e.SessionName + "@" + t
	case e.PrincipalARN != "":
		return "principal:" + e.PrincipalARN
	}
	return "unknown"
}

// NetworkOf is the network of an address, AuthSec's stand-in for an ASN
// (no ASN data is available here, DECISION C4-4): the /24 of an IPv4
// address, the /48 of an IPv6 one; "" for anything else.
func NetworkOf(ip string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return ""
	}
	bits := 24
	if a.Is6() && !a.Is4In6() {
		bits = 48
	}
	p, err := a.Unmap().Prefix(bits)
	if err != nil {
		return ""
	}
	return p.String()
}

// UAFamily is a user agent's family: its first product token, lower case
// ("aws-cli/2.15 Python/3.11" -> "aws-cli", "Boto3/1.34" -> "boto3",
// "[S3Console/0.4]" -> "s3console").
func UAFamily(ua string) string {
	ua = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(ua), "[("))
	if ua == "" {
		return ""
	}
	end := len(ua)
	for i, c := range ua {
		if c == '/' || c == ' ' || c == ',' || c == ';' || c == ']' || c == ')' {
			end = i
			break
		}
	}
	f := strings.ToLower(ua[:end])
	if f == "aws" && strings.HasPrefix(strings.ToLower(ua), "aws internal") {
		return "aws internal"
	}
	return truncate(f, 64)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func hashKey(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

func service(e agentruntime.Event) string { return strings.TrimSuffix(e.EventSource, ".amazonaws.com") }

/* ------------------------------------------------------------------------- */
/*                              Action classes                                */
/* ------------------------------------------------------------------------- */

// Action classes (SPEC-authsec-iga-backend §6.3).
const (
	ClassRead        = "read"
	ClassWrite       = "write"
	ClassDelete      = "delete"
	ClassPermissions = "permissions"
	ClassCredentials = "credentials"
	ClassUnknown     = "unknown"
)

// ActionClassifier classes an API call. Track C3 builds the full classifier
// (internal/igagov access lists plus IAM, S3, Logs, EC2, STS, Cognito) and
// installs it with SetActionClassifier; until then MinimalClassifier is used.
type ActionClassifier interface {
	ClassOf(service, action string) string
}

var installedClassifier ActionClassifier

// SetActionClassifier installs the classifier (startup; tests).
func SetActionClassifier(c ActionClassifier) { installedClassifier = c }

func classifierOf(x EvalContext) ActionClassifier {
	switch {
	case x.Classifier != nil:
		return x.Classifier
	case installedClassifier != nil:
		return installedClassifier
	}
	return MinimalClassifier{}
}

// MinimalClassifier is the fallback (DECISION C4-5): IAM and policy writes
// are permissions; calls that issue keys, tokens or passwords, and secret
// reads, are credentials; Delete/Remove/Terminate/Destroy/Purge are delete;
// Get/List/Describe/Head are read; other mutating verbs are write; anything
// else is unknown (never read by default).
type MinimalClassifier struct{}

var (
	credentialActions = map[string]bool{
		"iam:CreateAccessKey": true, "iam:CreateLoginProfile": true, "iam:UpdateLoginProfile": true,
		"iam:CreateServiceSpecificCredential": true, "iam:UpdateAccessKey": true,
		"sts:GetSessionToken": true, "sts:GetFederationToken": true, "sts:AssumeRole": true,
		"sts:AssumeRoleWithWebIdentity": true, "sts:AssumeRoleWithSAML": true,
		"secretsmanager:GetSecretValue": true, "secretsmanager:BatchGetSecretValue": true,
		"cognito-identity:GetCredentialsForIdentity": true, "cognito-identity:GetOpenIdToken": true,
		"ssm:GetParameter": true, "ssm:GetParameters": true, "ssm:GetParametersByPath": true,
		"ecr:GetAuthorizationToken": true, "codeartifact:GetAuthorizationToken": true,
		"redshift:GetClusterCredentials": true, "rds:GenerateDBAuthToken": true,
	}
	permissionVerbs = regexp.MustCompile(`^(Attach|Detach|Put|Delete|Create|Update|Set|Add|Remove)[A-Za-z]*(Policy|Permission|Grant|PolicyVersion)`)
)

// ClassOf implements ActionClassifier.
func (MinimalClassifier) ClassOf(svc, action string) string {
	svc = strings.TrimSuffix(svc, ".amazonaws.com")
	if credentialActions[svc+":"+action] {
		return ClassCredentials
	}
	if svc == "iam" {
		switch {
		case strings.HasPrefix(action, "Get"), strings.HasPrefix(action, "List"), strings.HasPrefix(action, "Generate"),
			strings.HasPrefix(action, "Simulate"):
			return ClassRead
		}
		return ClassPermissions
	}
	if permissionVerbs.MatchString(action) || action == "PutBucketAcl" || action == "PutObjectAcl" ||
		action == "SetIdentityPoolRoles" || action == "UpdateAssumeRolePolicy" {
		return ClassPermissions
	}
	for _, p := range []string{"Delete", "Remove", "Terminate", "Destroy", "Purge", "Deregister"} {
		if strings.HasPrefix(action, p) {
			return ClassDelete
		}
	}
	for _, p := range []string{"Get", "List", "Describe", "Head", "Search", "Lookup", "Batch Get", "Select", "Query", "Scan"} {
		if strings.HasPrefix(action, p) {
			return ClassRead
		}
	}
	for _, p := range []string{"Create", "Put", "Update", "Modify", "Set", "Start", "Run", "Invoke", "Send", "Publish",
		"Associate", "Attach", "Enable", "Disable", "Stop", "Reboot", "Restore", "Copy", "Import", "Upload", "Register"} {
		if strings.HasPrefix(action, p) {
			return ClassWrite
		}
	}
	return ClassUnknown
}

/* ------------------------------------------------------------------------- */
/*                                Indicators                                  */
/* ------------------------------------------------------------------------- */

// Indicator is one R-INDICATOR entry: a user-agent substring or an IP or
// CIDR, with where it came from.
type Indicator struct {
	Kind   string // "user_agent" | "ip"
	Value  string
	Source string
	prefix netip.Prefix
}

// Indicators is the effective list (the global feed plus the workspace's).
type Indicators struct {
	list []Indicator
}

// NewIndicators builds the list; malformed IPs are skipped.
func NewIndicators(in []Indicator) *Indicators {
	out := &Indicators{}
	for _, i := range in {
		v := strings.TrimSpace(i.Value)
		if v == "" {
			continue
		}
		switch i.Kind {
		case "ip":
			p, err := netip.ParsePrefix(v)
			if err != nil {
				a, aerr := netip.ParseAddr(v)
				if aerr != nil {
					continue
				}
				p = netip.PrefixFrom(a, a.BitLen())
			}
			i.prefix, i.Value = p.Masked(), v
		case "user_agent":
			i.Value = strings.ToLower(v)
		default:
			continue
		}
		out.list = append(out.list, i)
	}
	return out
}

// Len is the number of usable indicators.
func (s *Indicators) Len() int {
	if s == nil {
		return 0
	}
	return len(s.list)
}

// Match returns the first indicator e matches, as a sentence ("" = none).
func (s *Indicators) Match(e agentruntime.Event) string {
	if s == nil {
		return ""
	}
	ua := strings.ToLower(e.UserAgent)
	ip, ipErr := netip.ParseAddr(strings.TrimSpace(e.SourceIP))
	for _, i := range s.list {
		switch i.Kind {
		case "user_agent":
			if ua != "" && strings.Contains(ua, i.Value) {
				return fmt.Sprintf("user agent matches indicator %q (%s)", i.Value, i.Source)
			}
		case "ip":
			if ipErr == nil && i.prefix.Contains(ip.Unmap()) {
				return fmt.Sprintf("source IP %s matches indicator %s (%s)", e.SourceIP, i.Value, i.Source)
			}
		}
	}
	return ""
}

/* ------------------------------------------------------------------------- */
/*                                 The chain                                  */
/* ------------------------------------------------------------------------- */

// Issued is one credential issuance the workspace saw: who obtained the key,
// when, from where, and the places its issuer had used before.
type Issued struct {
	EventID   string // the issuing call's event id (N1-3: cited)
	At        time.Time
	Issuer    string // the issuing principal's attribution ARN
	Via       string // "sts" | "cognito" | "iam"
	IssueIP   string
	IssueUA   string // family
	IssuerIPs map[string]bool
	IssuerUAs map[string]bool
	// Cognito issuance (GetCredentialsForIdentity): the identity id the
	// credentials are for and the user pools its logins named.
	CognitoIdentity string
	UserPools       []string
}

// CognitoIdentity is what the workspace saw of one Cognito identity id: when
// it was first seen (GetId or GetCredentialsForIdentity), its identity pool
// and the user pools its logins named.
type CognitoIdentity struct {
	FirstSeen    time.Time
	IdentityPool string
	UserPools    []string
}

// Chain is the workspace-wide state that links principals: credentials
// issued (key id -> issuance), Cognito identities (identity id -> first
// seen, pools) and Cognito sign-ups per USER POOL (L2; was per account).
type Chain struct {
	Issued     map[string]Issued
	CognitoIDs map[string]CognitoIdentity
	SignUps    map[string][]time.Time // user pool id -> sign-up times (successful SignUp)
}

// NewChain is an empty chain.
func NewChain() *Chain {
	return &Chain{Issued: map[string]Issued{}, CognitoIDs: map[string]CognitoIdentity{}, SignUps: map[string][]time.Time{}}
}

// CognitoLink is the sign-up R-COGNITO-CHAIN ties a call to: the user pool,
// the sign-up time and the identity's first sighting.
type CognitoLink struct {
	Pool             string
	SignUp, Identity time.Time
}

// cognitoLink ties a call at `at` made with credentials issued as iss to a
// sign-up: a successful SignUp in a user pool the identity's logins named,
// at most window before the identity was first seen (a NEW identity: an
// identity first seen before the sign-up is an existing user) and at most
// window before the call. ok false: no link can be made.
func (c *Chain) cognitoLink(iss Issued, at time.Time, window time.Duration) (CognitoLink, bool) {
	if c == nil || iss.Via != "cognito" || iss.CognitoIdentity == "" {
		return CognitoLink{}, false
	}
	id := c.CognitoIDs[iss.CognitoIdentity]
	first := id.FirstSeen
	if first.IsZero() || iss.At.Before(first) {
		first = iss.At
	}
	pools := map[string]bool{}
	for _, p := range append(append([]string(nil), iss.UserPools...), id.UserPools...) {
		if p != "" {
			pools[p] = true
		}
	}
	var best CognitoLink
	for p := range pools {
		for _, t := range c.SignUps[p] {
			if t.After(first.Add(time.Minute)) || first.Sub(t) > window || t.After(at) || at.Sub(t) > window {
				continue
			}
			if t.After(best.SignUp) {
				best = CognitoLink{Pool: p, SignUp: t, Identity: first}
			}
		}
	}
	return best, !best.SignUp.IsZero()
}

// IsIssuance reports whether e issues a credential whose key id the record
// states (FactIssuedKeyID), and by which path.
func IsIssuance(e agentruntime.Event) (via string, ok bool) {
	if e.ErrorCode != "" || e.RequestFacts[agentruntime.FactIssuedKeyID] == "" {
		return "", false
	}
	switch e.EventSource {
	case "sts.amazonaws.com":
		return "sts", true
	case "cognito-identity.amazonaws.com":
		return "cognito", true
	case "iam.amazonaws.com":
		return "iam", true
	}
	return "", false
}

// IsCognitoSignUp reports whether e is a successful user-pool SignUp.
// UNVERIFIED: how CloudTrail records SignUp (§5.2 confirm row).
func IsCognitoSignUp(e agentruntime.Event) bool {
	return e.EventSource == "cognito-idp.amazonaws.com" && e.EventName == "SignUp" && e.ErrorCode == ""
}

/* ------------------------------------------------------------------------- */
/*                                  The run                                   */
/* ------------------------------------------------------------------------- */

type ruleRun struct {
	// cites: the events each finding of this run cites (N1-3, windows.go).
	cites map[ID][]Cite

	cfg      Config
	b        *Baseline
	e        agentruntime.Event
	now, at  time.Time
	x        EvalContext
	learning bool
	success  bool
	self     bool
	add      func(id ID, sev, detail string)

	// learnPlaces' answers: whether this call's action, resource,
	// user-agent family and network were new for the identity.
	newAction, newResource, newUA, newNet bool
	// newService: the identity never called this action's service.
	newService bool

	// sweepQuiet: set to the secrets_sync declaration that makes this
	// event's R-SECRET-SWEEP finding quiet (EvaluateCtx's add reads it).
	sweepQuiet **Automation
}

// learnPlaces teaches the §6.4 baselines from a successful call the
// principal made itself.
func (r *ruleRun) learnPlaces() {
	e, b, at := r.e, r.b, r.at
	if !r.success || !r.self {
		return
	}
	r.newService = !b.SeenService(service(e))
	r.newAction = b.learn(KindAction, api(e), at)
	if res := resourceKey(e); res != "" {
		r.newResource = b.learn(KindResource, res, at)
	}
	if e.AccountID != "" {
		b.learn(KindDest, e.AccountID+"/"+e.Region, at)
	}
	if n := NetworkOf(e.SourceIP); n != "" {
		b.learn(KindIPAny, strings.TrimSpace(e.SourceIP), at)
		r.newNet = b.learn(KindNet, n, at)
	}
	if f := UAFamily(e.UserAgent); f != "" {
		r.newUA = b.learn(KindUA, f, at)
	}
}

// resourceKey is the call's resource for the resource baseline: the typed
// fact naming it (secret and parameter names hashed), else the first ARN.
func resourceKey(e agentruntime.Event) string {
	f := e.RequestFacts
	for _, k := range []string{agentruntime.FactBucket, agentruntime.FactFunction, agentruntime.FactRoleARN,
		agentruntime.FactKeyID, agentruntime.FactUserName, agentruntime.FactPolicyARN, agentruntime.FactModelID,
		agentruntime.FactLogGroup, agentruntime.FactUserPoolID, agentruntime.FactIdentityPoolID} {
		if v := f[k]; v != "" {
			return service(e) + ":" + k + ":" + truncate(v, 300)
		}
	}
	for _, k := range []string{agentruntime.FactSecretID, agentruntime.FactParameter} {
		if v := f[k]; v != "" {
			return service(e) + ":" + k + ":#" + hashKey(v)
		}
	}
	if len(e.Resources) > 0 {
		return truncate(e.Resources[0], 300)
	}
	return ""
}

// widenedD3 is D3's Lambda and PassRole-use part (§6.5.2). DECISION C4-6:
// these calls are routine for a deploying identity (a CI role updates its
// functions every day), so they raise D3 only when the identity makes the
// call, or passes the role, for the first time; the IAM user and group calls
// (ChangesIAM) always raise it. DECISION N1-4 (review §2: the learning period
// applies to D6-D8 only, §6.4): no learning period here, so a user an
// attacker just created that runs CreateFunction passing an admin role raises
// D3 on its first call. The history a first scan reads is old enough to teach
// the baseline without alerting (the alert sink's event age).
func (r *ruleRun) widenedD3() {
	e := r.e
	// AuthSec's own stack passing the role it created for exactly that
	// (the StackSet administration role, the region planner's role) teaches
	// nothing either: a later pass of the same role outside the stack is new.
	if r.x.ownProvisioning(e) {
		return
	}
	var what []string
	if e.EventSource == "lambda.amazonaws.com" {
		switch {
		case strings.HasPrefix(e.EventName, "CreateFunction"):
			what = append(what, "created a function")
		case strings.HasPrefix(e.EventName, "UpdateFunctionCode"):
			what = append(what, "changed a function's code")
		case strings.HasPrefix(e.EventName, "UpdateFunctionConfiguration"):
			ch := e.RequestFacts[agentruntime.FactLambdaChange]
			if strings.Contains(ch, "role") || strings.Contains(ch, "layers") {
				what = append(what, "changed a function's "+strings.ReplaceAll(ch, ",", ", "))
			}
		}
	}
	newRole := false
	for _, p := range r.passedRoles() {
		if r.b.learn(KindPassRole, p.key, r.at) {
			newRole = true
		}
		what = append(what, p.text)
	}
	if len(what) == 0 {
		return
	}
	if r.newAction || newRole {
		r.add(D3, SeverityHigh, api(e)+": "+strings.Join(what, "; ")+" for the first time")
	}
}

// passedRole is one role a call passed: what D3 learns, and how it says so.
type passedRole struct{ key, text string }

// passedRoles are the roles e hands to a service (SecOps N2): the role ARNs
// the request names (Lambda, ECS, CloudFormation), else the roles of the
// EC2 instance profile it attaches, resolved from the inventory. A profile
// the inventory does not resolve is learned as itself ("profile:<ref>"), so
// it is still first-seen once, and says it is unresolved.
func (r *ruleRun) passedRoles() []passedRole {
	e := r.e
	var out []passedRole
	for _, p := range strings.Split(e.RequestFacts[agentruntime.FactPassedRole], ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, passedRole{key: p, text: "passed role " + p + " (iam:PassRole use)"})
		}
	}
	profile := strings.TrimSpace(e.RequestFacts[agentruntime.FactInstanceProfile])
	if len(out) > 0 || profile == "" {
		return out
	}
	var roles []string
	if r.x.ProfileRoles != nil {
		roles = r.x.ProfileRoles(e.AccountID, profile)
	}
	if len(roles) == 0 {
		return []passedRole{{key: "profile:" + profile,
			text: "passed instance profile " + profile + " (iam:PassRole use; its role is not in the inventory)"}}
	}
	for _, role := range roles {
		out = append(out, passedRole{key: role, text: "passed role " + role + " through instance profile " + profile + " (iam:PassRole use)"})
	}
	return out
}

// run evaluates the R-* rules.
func (r *ruleRun) run() {
	e := r.e
	if !e.IsAPICall() {
		return
	}
	if m := r.x.Indicators.Match(e); m != "" {
		r.add(RIndicator, SeverityHigh, outcomeWord(e)+": "+api(e)+"; "+m)
	}
	r.refusedSweep()
	r.logSecretSearch()
	r.secretSweep()
	r.anonS3()
	r.writeDelete()
	r.rhythm()
	r.fastPivot()
	r.keyNewPlace()
	r.dormantKey()
	r.offAWSRoleCreds()
	r.xAccount()
	r.modelThenAct()
	r.cognitoChain()
}

// outcomeWord is the claim a call supports: "succeeded" or "attempted and
// refused" (an error that is not a refusal: "attempted").
func outcomeWord(e agentruntime.Event) string {
	switch {
	case e.AuthorizationDenied:
		return "attempted and refused"
	case e.ErrorCode != "":
		return "attempted"
	}
	return "succeeded"
}

// refusedSweep is R-REFUSED-SWEEP by event time (DECISION N1-1): the
// refusals of the key or session, wherever their events fall, and the first
// window of the rule's length around this refusal that now holds n distinct
// services. It cites every refusal in that window.
func (r *ruleRun) refusedSweep() {
	e := r.e
	if !e.AuthorizationDenied || !r.self {
		return
	}
	th := r.cfg.threshold(RRefusedSweep)
	w := r.b.window(SessionKey(e))
	en := entryOf(e, r.at, service(e))
	w.Refused = insertEntry(w.Refused, en)
	if in, ok := crossing(w.Refused, en, r.cfg.window(RRefusedSweep).Milliseconds(), th.N); ok {
		svcs := distinctKeys(in)
		r.cite(RRefusedSweep, in...)
		r.add(RRefusedSweep, SeverityHigh, fmt.Sprintf("attempted and refused on %d distinct services within %d minutes (%s; completed by %s)",
			len(svcs), th.Minutes, strings.Join(svcs, ", "), api(e)))
	}
	w.Refused = capEntries(w.Refused, MaxWindowEntries)
}

func (r *ruleRun) logSecretSearch() {
	e := r.e
	if !agentruntime.IsLogSearch(e) || !r.self {
		return
	}
	class := e.RequestFacts[agentruntime.FactQueryClass]
	if class == "" || class == agentruntime.QueryClassOther {
		return
	}
	detail := fmt.Sprintf("%s: searched logs for secrets (%s with a %s pattern", outcomeWord(e), api(e), class)
	if l := e.RequestFacts[agentruntime.FactLimit]; l != "" {
		detail += ", limit " + l
	}
	if g := e.RequestFacts[agentruntime.FactLogGroup]; g != "" {
		detail += fmt.Sprintf(", %d log group(s)", len(strings.Split(g, ",")))
	}
	r.add(RLogSecretSearch, SeverityHigh, detail+")")
}

// isSecretList / secretItems: R-SECRET-SWEEP's listing and reads.
func isSecretList(e agentruntime.Event) bool {
	return (e.EventSource == "secretsmanager.amazonaws.com" && e.EventName == "ListSecrets") ||
		(e.EventSource == "ssm.amazonaws.com" && e.EventName == "DescribeParameters")
}

func secretItems(e agentruntime.Event) []string {
	var v string
	switch {
	case e.EventSource == "secretsmanager.amazonaws.com" && (e.EventName == "GetSecretValue" || e.EventName == "BatchGetSecretValue"):
		v = e.RequestFacts[agentruntime.FactSecretID]
		if v == "" {
			v = "batch:" + e.EventID
		}
	case e.EventSource == "ssm.amazonaws.com" && (e.EventName == "GetParameter" || e.EventName == "GetParameters" || e.EventName == "GetParametersByPath"):
		v = e.RequestFacts[agentruntime.FactParameter]
		if v == "" {
			v = "path:" + e.EventID
		}
	default:
		return nil
	}
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, hashKey(s))
		}
	}
	return out
}

// secretSweep is R-SECRET-SWEEP by event time (DECISION N1-1): a listing,
// then reads of n distinct secrets or parameters within the window after it,
// whichever of them arrives last. It cites the listing and the reads.
func (r *ruleRun) secretSweep() {
	e := r.e
	if !r.success || !r.self {
		return
	}
	w := r.b.window(SessionKey(e))
	th := r.cfg.threshold(RSecretSweep)
	win := int64(th.Minutes) * 60_000
	t := r.at.UnixMilli()
	isList := isSecretList(e)
	if isList {
		w.Lists = insertEntry(w.Lists, entryOf(e, r.at, ""))
		if r.at.Unix() > w.ListAt {
			w.ListAt = r.at.Unix()
		}
	} else {
		items := secretItems(e)
		if len(items) == 0 {
			return
		}
		for _, h := range items {
			w.Secrets = insertEntry(w.Secrets, entryOf(e, r.at, h))
		}
		// L2: the latest read of a secret or parameter never read before.
		if r.newResource && r.at.Unix() > w.NewAt {
			w.NewAt = r.at.Unix()
		}
	}
	defer func() {
		w.Lists, w.Secrets = capEntries(w.Lists, MaxWindowEntries), capEntries(w.Secrets, MaxWindowEntries)
	}()
	// distinct is the distinct reads in the window after listing l, leaving
	// out this event's own reads when without is set.
	distinct := func(l Entry, without bool) (int, []Entry) {
		reads := span(w.Secrets, l.T, l.T+win)
		keys := map[string]bool{}
		for _, x := range reads {
			if !without || x.ID != e.EventID {
				keys[x.K] = true
			}
		}
		return len(keys), reads
	}
	var cited []Entry
	for _, l := range w.Lists {
		self := isList && l.ID == e.EventID
		holds := self || (!isList && l.T <= t && t <= l.T+win)
		if !holds {
			// Another listing near this one that already completed a sweep:
			// this listing adds nothing new.
			if isList && abs64(l.T-t) <= win {
				if n, _ := distinct(l, false); n >= th.N {
					return
				}
			}
			continue
		}
		before, _ := distinct(l, true)
		if self {
			before = 0
		}
		if before >= th.N {
			return
		}
		if after, reads := distinct(l, false); after >= th.N && cited == nil {
			cited = append([]Entry{l}, reads...)
		}
	}
	if cited == nil {
		return
	}
	n := len(distinctKeys(cited[1:]))
	// L2: a declared secrets-sync identity's sweep at its normal cadence
	// (no secret or parameter read since the cited listing that it never
	// read before) is quiet; one that reaches a new secret fires. By event
	// time (N1-1): NewAt is the latest new read, the listing is cited[0].
	if d := declared(r.x.Automations, DeclSecretsSync, e); d != nil && w.NewAt*1000 < cited[0].T && r.sweepQuiet != nil {
		*r.sweepQuiet = d
	}
	r.cite(RSecretSweep, cited...)
	r.add(RSecretSweep, SeverityHigh, fmt.Sprintf("succeeded: listed secrets or parameters, then read %d distinct ones within %d minutes (completed by %s)",
		n, th.Minutes, api(e)))
}

// IsAnonymous reports whether e was made by an unauthenticated caller
// (agentruntime.ActorKindOf: the one reading of it).
func IsAnonymous(e agentruntime.Event) bool { return e.ActorKind() == agentruntime.ActorAnonymous }

var anonS3Reads = map[string]bool{"GetObject": true, "HeadObject": true, "ListObjects": true, "ListObjectsV2": true,
	"ListBucket": true, "GetObjectAcl": true, "GetBucketAcl": true, "ListObjectVersions": true}

func (r *ruleRun) anonS3() {
	e := r.e
	if e.EventSource != "s3.amazonaws.com" || !anonS3Reads[e.EventName] || !IsAnonymous(e) {
		return
	}
	detail := outcomeWord(e) + ": anonymous " + api(e)
	if b := e.RequestFacts[agentruntime.FactBucket]; b != "" {
		detail += " on bucket " + b
	}
	if k := strings.ToLower(e.RequestFacts[agentruntime.FactObjectKey]); strings.Contains(k, "nonexistent") || strings.HasPrefix(k, "zzz") {
		detail += " (a probe-like object key)"
	}
	r.add(RAnonS3, SeverityMedium, detail)
}

// writeDelete is R-WRITE-DELETE by event time (DECISION N1-1): a PutObject
// and a DeleteObject of the same object by the identity within the window,
// whichever arrives first. A put and a delete pair once ("x:"); the alert
// cites both.
func (r *ruleRun) writeDelete() {
	e := r.e
	if !r.success || e.EventSource != "s3.amazonaws.com" || (e.EventName != "PutObject" && e.EventName != "DeleteObject") {
		return
	}
	b, k := e.RequestFacts[agentruntime.FactBucket], e.RequestFacts[agentruntime.FactObjectKey]
	if b == "" || k == "" {
		return
	}
	h := hashKey(b + "/" + k)
	w := r.b.window(IdentityWindow)
	win := int64(r.cfg.threshold(RWriteDelete).Minutes) * 60_000
	t := r.at.UnixMilli()
	defer func() { w.Objects = capEntries(w.Objects, MaxWindowEntries) }()
	put := e.EventName == "PutObject"
	mine, want := "d:"+h, "p:"+h
	if put {
		mine, want = "p:"+h, "d:"+h
	}
	w.Objects = insertEntry(w.Objects, entryOf(e, r.at, mine))
	// The partner: for a put, the first later delete in the window; for a
	// delete, the latest earlier put in the window.
	best := -1
	for i, x := range w.Objects {
		if x.K != want {
			continue
		}
		gap := x.T - t
		if !put {
			gap = t - x.T
		}
		if gap < 0 || gap > win {
			continue
		}
		if best < 0 || (put && x.T < w.Objects[best].T) || (!put && x.T > w.Objects[best].T) {
			best = i
		}
	}
	if best < 0 {
		return
	}
	partner := w.Objects[best]
	for i := range w.Objects {
		if (i == best) || (w.Objects[i].ID == e.EventID && w.Objects[i].K == mine) {
			w.Objects[i].K = "x:" + h
		}
	}
	gap := abs64(partner.T-t) / 1000
	r.cite(RWriteDelete, partner, entryOf(e, r.at, ""))
	r.add(RWriteDelete, SeverityMedium, fmt.Sprintf("succeeded: s3:PutObject then s3:DeleteObject of the same object in bucket %s, %d s apart", b, gap))
}

// rhythm is R-RHYTHM. DECISION N1-7 (replaces C4-7, whose bursts needed
// two calls, so a one-call cycle reset the count and ARTEX's 48 s polling
// never fired): every call of the key or session is kept by event time; a
// burst is calls at most 2 s apart, ONE call included; a cycle is a pause of
// 20-60 s between bursts; n consecutive cycles whose pauses lie within 10 s
// of each other fire (windows.go rhythmRun), at most once a day per key or
// session. Retry and backoff do not: exponential backoff's pauses grow, so
// they leave the 20-60 s band or the 10 s spread within a cycle or two. A
// late call completes the cycles it belongs to. It cites the cycles' calls.
// Cycles made only of the platform caller opening this connector's own roles
// are AuthSec's schedule and raise nothing; one other call among them does.
func (r *ruleRun) rhythm() {
	e := r.e
	if !r.self {
		return
	}
	w := r.b.window(SessionKey(e))
	if w.Rhythm == nil {
		w.Rhythm = &Rhythm{}
	}
	y := w.Rhythm
	item := ""
	if r.x.ownRoleOpened(e) {
		item = ownEntry
	}
	en := entryOf(e, r.at, item)
	w.Calls = insertEntry(w.Calls, en)
	defer func() { w.Calls = capEntries(w.Calls, maxRhythmCalls) }()
	run, pauses := rhythmRun(w.Calls, en.T, r.cfg.threshold(RRhythm).N)
	if run == nil || !slices.ContainsFunc(run, func(c Entry) bool { return c.K != ownEntry }) {
		return
	}
	if y.FiredAt != 0 && abs64(en.T-y.FiredAt) <= 24*3600*1000 {
		return
	}
	y.FiredAt, y.Cycles, y.Last = en.T, len(pauses), run[len(run)-1].T
	var ps []string
	for _, p := range pauses {
		ps = append(ps, fmt.Sprintf("%ds", (p+500)/1000))
	}
	r.cite(RRhythm, run...)
	r.add(RRhythm, SeverityMedium, fmt.Sprintf("%d cycles of call bursts separated by regular pauses (%s), %d calls, including %s",
		len(pauses), strings.Join(ps, ", "), len(run), api(e)))
}

func abs64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

// fastPivot is R-FAST-PIVOT: the first call of a temporary key issued in a
// call AuthSec saw (Chain), within the window of its issue, from an IP or a
// user-agent family its issuer never used. DECISION C4-8: without the
// issuing call, AuthSec does not know the issuer and the rule says nothing.
func (r *ruleRun) fastPivot() {
	e := r.e
	if !r.self || e.AccessKeyID == "" || r.x.Chain == nil {
		return
	}
	w := r.b.window(SessionKey(e))
	if w.First != 0 {
		return
	}
	w.First = r.at.Unix()
	iss, ok := r.x.Chain.Issued[e.AccessKeyID]
	if !ok {
		return
	}
	gap := r.at.Sub(iss.At)
	if gap < -time.Minute || gap > r.cfg.window(RFastPivot) {
		return
	}
	var why []string
	ip := strings.TrimSpace(e.SourceIP)
	if IsGitHubActionsOIDC(e) {
		// DECISION L2-5: a GitHub Actions OIDC session is issued to the
		// runner and used at once by a different client, by design: what the
		// issuer used says nothing. It fires only when the call deviates from
		// the ROLE's own baseline: a user-agent family the role never used,
		// or a network it never called from (ignored when a ci_oidc
		// declaration covers the session: hosted runners change networks
		// every run). The role's learning period learns silently.
		if r.learning {
			return
		}
		if f := UAFamily(e.UserAgent); f != "" && r.newUA {
			why = append(why, "client "+f+" new for the role")
		}
		if n := NetworkOf(ip); n != "" && r.newNet && declared(r.x.Automations, DeclCIOIDC, e) == nil {
			why = append(why, "IP "+ip+" (network "+n+" new for the role)")
		}
	} else {
		if NetworkOf(ip) != "" && ip != iss.IssueIP && !iss.IssuerIPs[ip] {
			why = append(why, "IP "+ip)
		}
		if f := UAFamily(e.UserAgent); f != "" && f != iss.IssueUA && !iss.IssuerUAs[f] {
			why = append(why, "client "+f)
		}
	}
	if len(why) == 0 {
		return
	}
	if gap < 0 {
		gap = 0
	}
	r.cite(RFastPivot, Entry{T: iss.At.UnixMilli(), ID: iss.EventID}, entryOf(e, r.at, ""))
	r.add(RFastPivot, SeverityHigh, fmt.Sprintf("%s: credential %s issued by %s (%s) was first used %ds later from %s its issuer never used (%s)",
		outcomeWord(e), e.AccessKeyID, iss.Issuer, iss.Via, int(gap.Seconds()), strings.Join(why, " and "), api(e)))
}

// keyNewPlace is R-KEY-NEW-PLACE: a long-term key (AKIA) used from a network
// or a user-agent family it never used, after the key's learning period,
// whether the call succeeded or was refused (§3: a leaked key whose calls
// are all refused is still a leaked key). The alert says "succeeded" or
// "attempted and refused" (outcomeWord; agent_alert.evidence_result).
//
// DECISION F2-4 (what a refused call teaches): only a successful call
// teaches the key's places (KindKeyNet / KindKeyUA); a refused or failed
// call never does, so the attacker's place is never learned from attempts
// and a later SUCCESS from that place still raises the rule ("succeeded").
// Attempts are remembered per key, per place, in the key's rule window
// (Window.Tried, pruned after 24 h with the window) so that a refused
// sweep from one new place raises the rule once, not once per call; the
// rate cap (C4-12) still bounds the alerts per identity and rule. The 24 h
// learning period is kept and starts at the key's first observed call,
// whatever its outcome (keyLearning): a key AuthSec first sees through an
// attacker's refused calls is silent for its first 24 h (R-REFUSED-SWEEP and
// R-INDICATOR still apply to those calls).
func (r *ruleRun) keyNewPlace() {
	e := r.e
	k := e.AccessKeyID
	if !r.self || !strings.HasPrefix(k, "AKIA") {
		return
	}
	learning := r.b.keyLearning(r.cfg, k, r.at, r.now)
	net, fam := NetworkOf(e.SourceIP), UAFamily(e.UserAgent)
	var why []string
	if r.success {
		if net != "" && r.b.learn(KindKeyNet, k+"|"+net, r.at) {
			why = append(why, "network "+net+" (IP "+strings.TrimSpace(e.SourceIP)+")")
		}
		if fam != "" && r.b.learn(KindKeyUA, k+"|"+fam, r.at) {
			why = append(why, "client "+fam)
		}
	} else {
		// Never learned; once per (key, place) per window.
		if learning {
			return
		}
		w := r.b.window(SessionKey(e))
		if w.Tried == nil {
			w.Tried = map[string]int64{}
		}
		tried := func(kind, place string) bool {
			key := kind + ":" + place
			_, done := w.Tried[key]
			w.Tried[key] = r.at.Unix()
			return done
		}
		if net != "" && !r.b.Seen(KindKeyNet, k+"|"+net) && !tried("n", net) {
			why = append(why, "network "+net+" (IP "+strings.TrimSpace(e.SourceIP)+")")
		}
		if fam != "" && !r.b.Seen(KindKeyUA, k+"|"+fam) && !tried("u", fam) {
			why = append(why, "client "+fam)
		}
	}
	if len(why) > 0 && !learning {
		r.add(RKeyNewPlace, SeverityMedium, fmt.Sprintf("%s: long-term key %s used from new %s (%s)", outcomeWord(e), k, strings.Join(why, " and "), api(e)))
	}
}

// DormantKeyAfter is how long a long-term key must have had no successful use
// for R-DORMANT-KEY to speak: past a monthly job's gap, with room for a late
// run. A constant, not a ParamSpecs threshold: those are minutes and counts
// where a shorter window matches less, and here a shorter period matches more.
const DormantKeyAfter = 45 * 24 * time.Hour

// dormantKey is R-DORMANT-KEY: a long-term key (AKIA) makes a call, succeeded
// or refused, DormantKeyAfter or more after its latest successful use that
// AuthSec saw. All times are the events' own. A key with no known use says
// nothing, an event older than the latest use says nothing, and a stretch
// AuthSec did not read (Unread) is not silence.
//
// Once per awakening: the success that follows moves the latest use, and a
// run of refused calls, which does not, is held by a mark stored with the
// baseline (not a window: those expire after a day, and a probe every other
// day would raise the rule every time). The rule speaks again only when the
// key has also not been tried for DormantKeyAfter.
func (r *ruleRun) dormantKey() {
	e, b := r.e, r.b
	k := e.AccessKeyID
	if !r.self || !strings.HasPrefix(k, "AKIA") {
		return
	}
	used, ok := r.dormant(k, r.x.Unread)
	if r.success {
		later(b.keyUsed, k, r.at)
	}
	if !ok {
		return
	}
	r.add(RDormantKey, SeverityMedium, fmt.Sprintf("%s: long-term key %s called %s after %d days with no successful use AuthSec saw (last one %s)",
		outcomeWord(e), k, api(e), int(r.at.Sub(used)/(24*time.Hour)), used.UTC().Format("2006-01-02")))
}

// dormant reports whether credential k is used or tried for the first time
// after DormantKeyAfter without a successful use, and when that last use was.
// It notes the awakening; the caller moves the latest use (b.keyUsed). unread
// says whether a part of the silence was not read (nil: nothing is known to be
// missing).
func (r *ruleRun) dormant(k string, unread func(from time.Time) bool) (used time.Time, ok bool) {
	b := r.b
	used, known := b.keyUsed[k]
	if !known || r.at.Sub(used) < DormantKeyAfter {
		return used, false
	}
	woke, tried := b.keyWoke[k]
	known = tried && r.at.Sub(woke) < DormantKeyAfter
	// unread can read the stored events, so it is not asked about each retry.
	if !known && unread != nil && unread(r.at.Add(-DormantKeyAfter)) {
		return used, false
	}
	later(b.keyWoke, k, r.at)
	b.note(KindKeyObserved, k+keyWokeSuffix, r.at)
	return used, !known
}

// sentByOthers reports a request its key's holder may have signed for somebody
// else to send, whose address and client are then the sender's: an S3 object
// call that is not known to be signed in its header (a presigned URL a browser
// opens), and sts:GetCallerIdentity (how EKS and Vault sign a workload in).
func sentByOthers(e agentruntime.Event) bool {
	switch e.EventSource {
	case "s3.amazonaws.com":
		return e.EventCategory == "Data" && e.RequestFacts[agentruntime.FactAuthMethod] != "AuthHeader"
	case "sts.amazonaws.com":
		return e.EventName == "GetCallerIdentity"
	}
	return false
}

// SessionPlacesWindow is how close two calls of one temporary key from two
// places must be for R-SESSION-TWO-PLACES: too short for one client to move.
const SessionPlacesWindow = 15 * time.Minute

// maxPlaceEntries bounds Window.Places: thinned, one place needs at most two
// entries per half hour, so this is hours of one client and leaves the window's
// budget to the other rules.
const maxPlaceEntries = 32

// sessionPlaces is R-SESSION-TWO-PLACES: one temporary key (ASIA) makes calls
// from two networks (NetworkOf) with two client families (UAFamily) within
// SessionPlacesWindow, by event time, in either order of arrival. Both must
// differ: a new network alone is a NAT pool or a VPN, a new client alone an
// SDK beside a CLI. An IPv4 and an IPv6 network are not compared: one host can
// have both. Once per key; both calls are cited. Medium: a proxy pool with
// several exits looks the same.
//
// Left out, and never remembered: calls an AWS service made (invokedBy, or a
// service name as address or client), calls through a VPC endpoint (private
// addresses), console sessions (the console calls from AWS's own addresses),
// GitHub Actions sessions (R-FAST-PIVOT's DECISION L2-5), AuthSec's roles and
// requests signed for somebody else to send (sentByOthers).
// A call R-FAST-PIVOT or R-OFF-AWS-ROLE-CREDS already raised (raised) is
// remembered and not reported again.
func (r *ruleRun) sessionPlaces(raised []Finding) {
	e := r.e
	if !e.IsAPICall() || !r.self || !strings.HasPrefix(e.AccessKeyID, "ASIA") || e.FromConsole || e.VPCEndpointID != "" ||
		r.x.AuthSecOwn || IsGitHubActionsOIDC(e) || sentByOthers(e) {
		return
	}
	// A service name in sourceIPAddress has no network.
	net, fam := NetworkOf(e.SourceIP), UAFamily(e.UserAgent)
	if net == "" || fam == "" || fam == "aws internal" || strings.HasSuffix(fam, ".amazonaws.com") {
		return
	}
	quiet := false
	for _, f := range raised {
		quiet = quiet || f.Detection == RFastPivot || f.Detection == ROffAWSRoleCreds
	}
	other := r.twoPlaces(SessionKey(e), net, fam, quiet)
	if other == nil {
		return
	}
	n, f, _ := strings.Cut(other.K, " ")
	r.cite(RSessionPlaces, *other, entryOf(e, r.at, ""))
	r.add(RSessionPlaces, SeverityMedium, fmt.Sprintf("%s: temporary credential %s used from network %s (IP %s) with client %s, and %ds apart from network %s with client %s (%s)",
		outcomeWord(e), e.AccessKeyID, net, strings.TrimSpace(e.SourceIP), fam, abs64(other.T-r.at.UnixMilli())/1000, n, f, api(e)))
}

// twoPlaces remembers that the credential of window key was used from net with
// client fam, and returns the nearest earlier or later use from another network
// and client within SessionPlacesWindow, once per window; nil when there is
// none. quiet: it is remembered but not returned.
func (r *ruleRun) twoPlaces(key, net, fam string, quiet bool) *Entry {
	w := r.b.window(key)
	if _, done := w.Fired[string(RSessionPlaces)]; done {
		return nil
	}
	t := r.at.UnixMilli()
	var other *Entry
	for _, x := range w.Places {
		n, f, _ := strings.Cut(x.K, " ")
		if n == net || f == fam || strings.Contains(n, ":") != strings.Contains(net, ":") || abs64(x.T-t) > SessionPlacesWindow.Milliseconds() {
			continue
		}
		if other == nil || abs64(x.T-t) < abs64(other.T-t) {
			other = &x
		}
	}
	w.Places = capEntries(insertPlace(w.Places, entryOf(r.e, r.at, net+" "+fam)), maxPlaceEntries)
	if other == nil || quiet {
		return nil
	}
	if w.Fired == nil {
		w.Fired = map[string]int64{}
	}
	w.Fired[string(RSessionPlaces)], w.Places = r.at.Unix(), nil
	return other
}

var (
	ec2SessionName = regexp.MustCompile(`^i-[0-9a-f]{8,17}$`)
	ecsSessionName = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// ComputeSession reports whether e was signed with an EC2 instance role's or
// an ECS task role's session credentials: ec2RoleDelivery is set, or the
// session name is an instance id, or a 32-hex task id with an ECS user agent.
// UNVERIFIED for ECS against a lab record.
func ComputeSession(e agentruntime.Event) (kind string, ok bool) {
	switch {
	case e.EC2RoleDelivery != "", ec2SessionName.MatchString(e.SessionName):
		return "EC2 instance", true
	case ecsSessionName.MatchString(e.SessionName) && strings.Contains(strings.ToLower(e.UserAgent), "aws_ecs"):
		return "ECS task", true
	}
	return "", false
}

func (r *ruleRun) offAWSRoleCreds() {
	e := r.e
	if r.x.Outside == nil || !r.self || e.VPCEndpointID != "" {
		return
	}
	kind, ok := ComputeSession(e)
	if !ok {
		return
	}
	outside, known := r.x.Outside(strings.TrimSpace(e.SourceIP))
	if !known || !outside {
		return
	}
	w := r.b.window(SessionKey(e))
	if w.Fired == nil {
		w.Fired = map[string]int64{}
	}
	if _, done := w.Fired[string(ROffAWSRoleCreds)]; done {
		return
	}
	w.Fired[string(ROffAWSRoleCreds)] = r.at.Unix()
	r.add(ROffAWSRoleCreds, SeverityHigh, fmt.Sprintf("%s: %s role session credentials used from %s, outside AWS (%s)",
		outcomeWord(e), kind, e.SourceIP, api(e)))
}

// callerAccount is the caller's account (userIdentity.accountId, else from
// its ARN).
func callerAccount(e agentruntime.Event) string {
	if a := e.PrincipalAccountID; a != "" && a != "anonymous" {
		return a
	}
	return agentruntime.AccountOfARN(e.PrincipalARN)
}

// xAccount is R-XACCOUNT (DECISION C4-9): an AssumeRole into a role of
// another account, a principal of another account acting in this one, or a
// call into another account than the connector's raise it the first time the
// identity reaches that account after its learning period (cross-account CI
// and organisation roles are routine once learned); an unresolved principal
// has no learning period. A call that shares a resource with another account
// raises it every time.
func (r *ruleRun) xAccount() {
	if r.x.ownRoleOpened(r.e) {
		return
	}
	e := r.e
	if !r.success || !r.self {
		return
	}
	caller := callerAccount(e)
	// DECISION N1-4: no learning period (D6-D8 only); the first reach of an
	// account fires once, then the account is known.
	quiet := false
	first := func(key string) bool { return r.b.learn(KindXAccount, key, r.at) && !quiet }
	// L2: the workspace's own connected accounts are not external.
	own := func(a string) bool { return a == r.x.ConnectorAccount || r.x.OwnAccounts[a] }
	if e.EventSource == "sts.amazonaws.com" && strings.HasPrefix(e.EventName, "AssumeRole") {
		if t := e.RequestFacts[agentruntime.FactTargetAccount]; t != "" && caller != "" && t != caller && !(own(t) && own(caller)) && first("assume:"+t) {
			r.add(RXAccount, SeverityHigh, fmt.Sprintf("succeeded: assumed %s in account %s from account %s",
				e.RequestFacts[agentruntime.FactRoleARN], t, caller))
		}
	}
	if caller != "" && e.AccountID != "" && caller != e.AccountID && !own(caller) && first("from:"+caller) {
		r.add(RXAccount, SeverityHigh, fmt.Sprintf("succeeded: a principal of account %s acted in account %s (%s)", caller, e.AccountID, api(e)))
	}
	if r.x.ConnectorAccount != "" && e.AccountID != "" && e.AccountID != r.x.ConnectorAccount && !own(e.AccountID) && first("into:"+e.AccountID) {
		r.add(RXAccount, SeverityHigh, fmt.Sprintf("succeeded: call into account %s, not the connected account %s (%s)",
			e.AccountID, r.x.ConnectorAccount, api(e)))
	}
	if agentruntime.IsSharingCall(e) {
		var ext []string
		for _, a := range strings.Split(e.RequestFacts[agentruntime.FactSharedAccounts], ",") {
			if a = strings.TrimSpace(a); a != "" && a != e.AccountID && a != caller && !own(a) {
				ext = append(ext, a)
			}
		}
		if len(ext) > 0 {
			r.add(RXAccount, SeverityHigh, fmt.Sprintf("succeeded: %s shared a resource with account(s) %s", api(e), strings.Join(ext, ", ")))
		}
	}
}

// modelThenAct is R-MODEL-THEN-ACT: a compute or AI identity calls a model,
// then within the window takes a permissions, credentials or delete action it
// never took before (after its learning period).
func (r *ruleRun) modelThenAct() {
	e := r.e
	if !r.success || !r.self {
		return
	}
	w := r.b.window(IdentityWindow)
	if e.IsModelCall() {
		// The latest model call by event time (a late, earlier call does not
		// move it back).
		if r.at.Unix() >= w.ModelAt {
			w.ModelAt, w.ModelEv = r.at.Unix(), e.EventID
		}
		return
	}
	// DECISION N1-4: no learning period (D6-D8 only).
	if !(r.x.Compute || r.x.AI) || w.ModelAt == 0 || !r.newAction {
		return
	}
	gap := r.at.Unix() - w.ModelAt
	if gap < 0 || gap > int64(r.cfg.threshold(RModelThenAct).Minutes)*60 {
		return
	}
	class := classifierOf(r.x).ClassOf(e.EventSource, e.EventName)
	switch class {
	case ClassPermissions, ClassCredentials, ClassDelete:
	default:
		return
	}
	r.cite(RModelThenAct, Entry{T: w.ModelAt * 1000, ID: w.ModelEv}, entryOf(e, r.at, ""))
	r.add(RModelThenAct, SeverityHigh, fmt.Sprintf("succeeded: model call, then %s (%s, never seen for this identity) %ds later",
		api(e), class, gap))
}

// UnusualActionLearning is how long AuthSec must have observed an agent before
// R-UNUSUAL-ACTION speaks: a working week and its weekend.
const UnusualActionLearning = 7 * 24 * time.Hour

// unusualAction is R-UNUSUAL-ACTION: an agent AuthSec has observed for a week
// succeeds in an action it never took before, when that action changes
// permissions, handles credentials or deletes, or writes in a service it never
// used. Everything an agent did is in its action baseline (learnPlaces),
// whenever it did it.
//
// What stays quiet, so that a new version of an agent does not flood:
//   - reads, and a new write in a service the agent already uses;
//   - model calls (D6) and calls a service made for the agent;
//   - a call another rule already reports as harm (raised): one alert, one call;
//   - identities a workspace declared as automation, and AuthSec's own setup.
//
// A plain parameter read is configuration, not a credential (SecretRead).
func (r *ruleRun) unusualAction(raised []Finding) {
	e := r.e
	if !r.x.AI || !r.success || !r.self || !r.newAction || e.IsModelCall() {
		return
	}
	if r.b.ObservedSince.IsZero() || r.now.Sub(r.b.ObservedSince) < UnusualActionLearning {
		return
	}
	if r.x.ownProvisioning(e) || r.x.ownRoleOpened(e) || DeclaredAny(r.x.Automations, e) {
		return
	}
	for _, f := range raised {
		if HarmfulOnSuccess(f.Detection) {
			return
		}
	}
	class := classifierOf(r.x).ClassOf(e.EventSource, e.EventName)
	what := ""
	switch class {
	case ClassPermissions, ClassDelete:
		what = class
	case ClassCredentials:
		if e.EventSource == "ssm.amazonaws.com" {
			return
		}
		what = class
	case ClassWrite:
		if !r.newService {
			return
		}
		what = "its first call to this service, a write"
	default:
		return
	}
	days := int(r.now.Sub(r.b.ObservedSince) / (24 * time.Hour))
	r.add(RUnusualAction, SeverityMedium, fmt.Sprintf("succeeded: %s (%s), never done by this agent in the %d days AuthSec has observed it",
		api(e), what, days))
}

// cognitoChain is R-COGNITO-CHAIN. DECISION L2-6 (replaces C4-10, which
// linked by account and time, so in a live app every session after any
// sign-up fired): the call is made with credentials GetCredentialsForIdentity
// issued for a Cognito identity id; that identity's logins name a user pool
// (FactCognitoLoginPools); a SignUp in THAT pool happened within the window
// before the identity was first seen (a new identity, not an existing user's)
// and before the call (Chain.cognitoLink). When the link cannot be made -- a
// web-identity session whose identity id the record does not carry, a
// sign-up whose pool the record does not name, logins the record leaves out
// -- the rule does not fire (no "unlinked" alert: that was the noise).
// UNVERIFIED (§5.2 confirm row): which of these fields CloudTrail keeps.
func (r *ruleRun) cognitoChain() {
	e := r.e
	if !r.success || r.x.Chain == nil || e.AccessKeyID == "" {
		return
	}
	iss, ok := r.x.Chain.Issued[e.AccessKeyID]
	if !ok {
		return
	}
	link, ok := r.x.Chain.cognitoLink(iss, r.at, r.cfg.window(RCognitoChain))
	if !ok {
		return
	}
	w := r.b.window(SessionKey(e))
	if w.Fired == nil {
		w.Fired = map[string]int64{}
	}
	if _, done := w.Fired[string(RCognitoChain)]; done {
		return
	}
	w.Fired[string(RCognitoChain)] = r.at.Unix()
	r.add(RCognitoChain, SeverityHigh, fmt.Sprintf("succeeded: sign-up in user pool %s at %s, then a new identity's identity-pool credentials used %ds later (%s)",
		link.Pool, link.SignUp.Format(time.RFC3339), int(r.at.Sub(link.SignUp).Seconds()), api(e)))
}
