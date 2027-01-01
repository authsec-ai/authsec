package services

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/models"
)

// Alert titles (SPEC-agent-runtime-visibility.md §5.7 "Titles"). One grammar,
// built from the event's facts and the inventory's, never guessed:
//
//	<Actor kind> <name> (<identity>) <outcome> <action> on <resource>
//
//	Person `authsec` (IAM user, signed in to the AWS console) was refused `ce:GetCostAndUsage` on Cost Explorer billing data
//	Role `aad-lab-scheduler-stop-role` (IAM role, deleted by 2026-12-03) turned off CloudTrail logging on trail `aad-test-trail` (`StopLogging`)
//
// The rule stays a separate field (agent_alert.detection, detect.Name): rule
// settings, suppressions and filters read it, never the title. A title is
// stored when the alert opens and rewritten only when a call that succeeded
// extends an alert first titled by a refused or failed one. Existing rows keep
// the title they were stored with (no backfill); a case's summary sentence is
// rebuilt from the evidence on every read (agent_case_summary.go).
//
// Everything taken from the CloudTrail record is redacted by the evidence
// record's redactor first (agentruntime.RedactEvent, DECISION L1-3).

// Actor kinds, decided from facts only (agentTitleActorOf).
const (
	agentActorAuthSec    = "AuthSec"
	agentActorPerson     = "Person"
	agentActorAgent      = "AI agent"
	agentActorAIWorkload = "AI workload"
	agentActorWorkload   = "Workload"
	agentActorMachine    = "Machine user"
	agentActorUnknown    = "Unknown principal"
	agentActorRole       = "Role"
	agentActorUser       = "User"
	agentActorRoot       = "Root user"
	agentActorAnonymous  = "Anonymous caller"
	agentActorFederated  = "Federated user"
	agentActorPrincipal  = "Principal"
)

// agentTitleFacts are what AuthSec's own records add to an event's facts.
type agentTitleFacts struct {
	// AuthSec: the principal is one of AuthSec's own roles
	// (agentDetectEnv.isOwn). Such a principal raises no alert
	// (DECISION C4-3), so only a case summary over older alerts sets it.
	AuthSec bool
	// The one workload that runs as the identity (cloud_workload), and how
	// many do.
	WorkloadKind, WorkloadName string
	Workloads                  int
	// MachineUser: an IAM user whose newest credential report says it has no
	// console password. ConsolePassword: the report says it has one.
	MachineUser, ConsolePassword bool
	// Gone: the graph retired the identity (deleted in AWS); GoneAt when the
	// scan that no longer found it ran. AWS's own deletion time isn't known.
	Gone   bool
	GoneAt *time.Time
	// Background: a refused read the AWS console makes by itself while a
	// person browses (agentConsoleBackgroundRead), every cited call of it.
	Background bool
}

// agentTitleInput is what a title is built from.
type agentTitleInput struct {
	Subject agentruntime.Subject
	Finding detect.Finding
	Event   agentruntime.Event
	Facts   agentTitleFacts
	// NameSecrets: name the Secrets Manager secrets and SSM parameters the
	// call read. Only the case summary, which the console alone reads, sets
	// it: an alert's title goes to Slack and the SIEM, which never get a
	// secret's name (AgentAlertEventRef), so there it says "a secret".
	NameSecrets bool
}

// agentAlertTitleMax is agent_alert.title's length.
const agentAlertTitleMax = 300

// agentAlertTitle is the alert's title (the grammar above).
func agentAlertTitle(in agentTitleInput) string {
	in.Event = agentruntime.RedactEvent(in.Event)
	if !in.NameSecrets {
		in.Event = agentTitleUnnamedSecrets(in.Event)
	}
	actor := agentTitleActorOf(in)
	if in.Finding.Detection == detect.RKeyNewPlace && (strings.HasPrefix(in.Event.AccessKeyID, "AKIA") ||
		in.Event.Provider == agentruntime.ProviderGCP && in.Event.RequestFacts[agentruntime.FactCredentialID] != "") {
		return truncateRunes(agentTitleKeyNewPlace(in, actor), agentAlertTitleMax)
	}
	return truncateRunes(actor.phrase()+" "+agentTitlePredicate(in), agentAlertTitleMax)
}

// Facts that stand for secrets and parameters left unnamed (counts only).
const (
	agentTitleSecretCount    = "\x00secrets"
	agentTitleParameterCount = "\x00parameters"
)

// agentTitleUnnamedSecrets is e with the secret and parameter names it
// carries (request facts and resource ARNs) replaced by their counts. The
// facts map and resources are copied, never changed in place.
func agentTitleUnnamedSecrets(e agentruntime.Event) agentruntime.Event {
	count := func(v string) int {
		n := 0
		for _, x := range strings.Split(v, ",") {
			if strings.TrimSpace(x) != "" {
				n++
			}
		}
		return n
	}
	secrets, params := count(e.RequestFacts[agentruntime.FactSecretID]), count(e.RequestFacts[agentruntime.FactParameter])
	var res []string
	for _, arn := range e.Resources {
		switch {
		case strings.Contains(arn, ":secretsmanager:"):
			secrets = max(secrets, 1)
		case strings.Contains(arn, ":ssm:") && strings.Contains(arn, ":parameter"):
			params = max(params, 1)
		default:
			res = append(res, arn)
		}
	}
	facts := make(map[string]string, len(e.RequestFacts)+2)
	for k, v := range e.RequestFacts {
		if k != agentruntime.FactSecretID && k != agentruntime.FactParameter {
			facts[k] = v
		}
	}
	if secrets > 0 {
		facts[agentTitleSecretCount] = fmt.Sprint(secrets)
	}
	if params > 0 {
		facts[agentTitleParameterCount] = fmt.Sprint(params)
	}
	e.RequestFacts, e.Resources = facts, res
	return e
}

// agentTitleCount says n things: "a secret", "3 secrets".
func agentTitleCount(n, one, many string) string {
	if n == "1" {
		return "a " + one
	}
	return n + " " + many
}

// agentAlertTitleFor is the title of hit h, with the inventory's facts read
// in tx (a savepoint: a failed read leaves the facts out, never the alert).
func agentAlertTitleFor(tx *gorm.DB, ws uuid.UUID, subj agentruntime.Subject, h agentAlertHit, background bool) string {
	facts := agentTitleFactsTx(tx, ws, subj, h.e)
	facts.Background = background
	return agentAlertTitle(agentTitleInput{Subject: subj, Finding: h.f, Event: h.e, Facts: facts})
}

// agentTitleFactsTx reads what the inventory knows of subj: its workload, a
// user's console password, and whether the graph retired it. Every read is
// in a savepoint of tx and best effort.
func agentTitleFactsTx(tx *gorm.DB, ws uuid.UUID, subj agentruntime.Subject, e agentruntime.Event) agentTitleFacts {
	var f agentTitleFacts
	f.Workloads = len(subj.WorkloadIDs)
	_ = tx.Transaction(func(sp *gorm.DB) error {
		if len(subj.WorkloadIDs) == 1 {
			var rows []struct{ RuntimeKind, Name string }
			if err := sp.Raw(`SELECT runtime_kind, name FROM cloud_workload WHERE workspace_id = ? AND id = ?`,
				ws, subj.WorkloadIDs[0]).Scan(&rows).Error; err != nil {
				return err
			}
			if len(rows) == 1 {
				f.WorkloadKind, f.WorkloadName = rows[0].RuntimeKind, rows[0].Name
			}
		}
		if e.PrincipalType == "IAMUser" && subj.Label != AgentAlertLabelUnresolved && subj.IdentityID != uuid.Nil {
			states, err := loadPasswordStates(sp, ws, subj.ConnectorID, []uuid.UUID{subj.IdentityID})
			if err != nil {
				return err
			}
			if st, ok := states[subj.IdentityID]; ok {
				f.MachineUser, f.ConsolePassword = !st.Enabled, st.Enabled
			}
		}
		arn := e.Attribution().ARN
		if arn == "" {
			return nil
		}
		ids := []AgentCaseIdentity{{IdentityID: subj.IdentityID, PrincipalARN: arn}}
		if err := agentCaseSubjectLifecycle(sp, ws, ids); err != nil {
			return err
		}
		if agentCaseNodeGone(ids[0].Lifecycle) && agentCaseDeletedReasons[ids[0].RetiredReason] {
			f.Gone, f.GoneAt = true, ids[0].RetiredAt
		}
		return nil
	})
	return f
}

/* --------------------------------- actor ---------------------------------- */

type agentTitleActor struct {
	kind, name string
	ident      []string
}

func (a agentTitleActor) phrase() string {
	s := a.kind
	if a.name != "" {
		s += " " + agentTitleQuote(a.name)
	}
	if len(a.ident) > 0 {
		s += " (" + strings.Join(a.ident, ", ") + ")"
	}
	return s
}

// agentTitleQuote marks a name in a title.
func agentTitleQuote(s string) string { return "`" + strings.TrimSpace(s) + "`" }

// agentTitleActorOf decides the actor from facts, in this order: AuthSec's own
// role; a person (a console sign-in's credentials, an IAM Identity Center or
// SAML session); an AI agent; an AI workload (compute runs as an identity
// that calls models); a workload (compute runs as the role); a machine user (an IAM user without a console password); a
// principal AuthSec's inventory does not hold; else the principal's type.
func agentTitleActorOf(in agentTitleInput) agentTitleActor {
	e, subj, f := in.Event, in.Subject, in.Facts
	role, user := agentTitleRoleName(e), agentTitleUserName(e)
	unresolved := subj.Label == AgentAlertLabelUnresolved
	var a agentTitleActor
	switch {
	case f.AuthSec:
		a = agentTitleActor{kind: agentActorAuthSec, name: firstNonEmpty(role, user, subj.Name), ident: []string{"AuthSec's own role"}}
	case agentTitlePerson(e):
		a = agentTitlePersonActor(e, role, user)
	case subj.Label == agentruntime.LabelAgent:
		a = agentTitleComputeActor(agentActorAgent, e, subj, f, role, user)
	// The label is the identity's: it made model calls. Only an identity that
	// compute runs as is called a workload.
	case f.Workloads > 0 && (subj.Label == agentruntime.LabelAIWorkload || subj.Label == agentruntime.LabelSuggestedAgent):
		a = agentTitleComputeActor(agentActorAIWorkload, e, subj, f, role, user)
	case f.Workloads > 0:
		a = agentTitleComputeActor(agentActorWorkload, e, subj, f, role, user)
	case e.PrincipalType == "IAMUser" && f.MachineUser:
		a = agentTitleActor{kind: agentActorMachine, name: user, ident: []string{"IAM user, no console password"}}
	case unresolved && !f.Gone:
		// Root, anonymous and web identity callers are never in an inventory:
		// their kind says more than "unknown".
		a = agentTitleTypeActor(e, subj, role, user)
		if a.kind != agentActorRoot && a.kind != agentActorAnonymous && e.PrincipalType != "WebIdentityUser" {
			a.kind = agentActorUnknown
			a.ident = append(a.ident, "not in AuthSec's inventory")
		}
	default:
		a = agentTitleTypeActor(e, subj, role, user)
		if e.PrincipalType == "IAMUser" && f.ConsolePassword {
			a.ident = append(a.ident, "has a console password")
		}
	}
	if acct := agentTitlePrincipalAccount(e); acct != "" && e.AccountID != "" && acct != e.AccountID && a.kind != agentActorRoot &&
		!slices.Contains(a.ident, "of account "+acct) {
		a.ident = append(a.ident, "in account "+acct)
	}
	if f.Gone {
		gone := "deleted"
		if f.GoneAt != nil {
			gone += " by " + f.GoneAt.UTC().Format("2006-01-02")
		}
		a.ident = append(a.ident, gone)
	}
	if a.name == "" && len(a.ident) == 0 {
		a.name = agentTitleShortName(subj.Name)
	}
	return a
}

// agentTitlePerson reports whether the call is a person's: it was signed with
// the credentials of an AWS console sign-in (userIdentity.
// sessionCredentialFromConsole), or made in an IAM Identity Center session
// (a role named AWSReservedSSO_*) or a SAML federation.
func agentTitlePerson(e agentruntime.Event) bool {
	return e.FromConsole || e.PrincipalType == "SAMLUser" || strings.HasPrefix(agentTitleRoleName(e), "AWSReservedSSO_")
}

func agentTitlePersonActor(e agentruntime.Event, role, user string) agentTitleActor {
	a := agentTitleActor{kind: agentActorPerson}
	switch {
	case e.PrincipalType == "Root":
		a.name, a.ident = "root", []string{"root user"}
	case user != "":
		a.name, a.ident = user, []string{"IAM user"}
	case strings.HasPrefix(role, "AWSReservedSSO_"):
		a.name = firstNonEmpty(e.SessionName, role)
		a.ident = []string{"IAM Identity Center, permission set " + agentTitleQuote(agentTitlePermissionSet(role))}
	case role != "":
		a.name, a.ident = firstNonEmpty(e.SessionName, role), []string{"session of role " + agentTitleQuote(role)}
	case e.PrincipalType == "SAMLUser":
		a.name, a.ident = agentruntime.RedactFree(federatedPerson(e)), []string{"SAML federated user"}
	}
	if e.FromConsole {
		a.ident = append(a.ident, "signed in to the AWS console")
	}
	return a
}

// agentTitlePermissionSet is the permission set of an IAM Identity Center
// role: AWSReservedSSO_<permission set>_<16 hex>.
func agentTitlePermissionSet(role string) string {
	s := strings.TrimPrefix(role, "AWSReservedSSO_")
	if i := strings.LastIndexByte(s, '_'); i > 0 {
		s = s[:i]
	}
	return s
}

// agentTitleComputeActor names an agent, AI workload or workload: the one
// workload that runs as the identity, else the identity itself.
func agentTitleComputeActor(kind string, e agentruntime.Event, subj agentruntime.Subject, f agentTitleFacts, role, user string) agentTitleActor {
	a := agentTitleActor{kind: kind}
	switch {
	case f.Workloads == 1 && f.WorkloadName != "":
		a.name = f.WorkloadName
		a.ident = []string{agentTitleWorkloadKind(f.WorkloadKind)}
		if role != "" {
			a.ident = append(a.ident, "runs as role "+agentTitleQuote(role))
		}
	case role != "":
		a.name, a.ident = role, []string{"IAM role"}
		if f.Workloads > 1 {
			a.ident[0] = fmt.Sprintf("IAM role shared by %d workloads", f.Workloads)
		}
	case user != "":
		a.name, a.ident = user, []string{"IAM user"}
	default:
		a.name = agentTitleShortName(subj.Name)
	}
	return a
}

// agentTitleWorkloadKind is a workload kind in words.
func agentTitleWorkloadKind(k string) string {
	switch k {
	case models.WorkloadLambdaFunction:
		return "Lambda function"
	case models.WorkloadECSTaskDefinition:
		return "ECS task"
	case models.WorkloadEC2Instance:
		return "EC2 instance"
	case models.WorkloadBedrockAgent:
		return "Bedrock agent"
	case models.WorkloadBedrockAgentCoreRT:
		return "AgentCore runtime"
	case models.WorkloadBedrockAgentCoreGW:
		return "AgentCore gateway"
	case "":
		return "workload"
	}
	return strings.ReplaceAll(k, "_", " ")
}

// agentTitleTypeActor names a principal by its CloudTrail type.
func agentTitleTypeActor(e agentruntime.Event, subj agentruntime.Subject, role, user string) agentTitleActor {
	switch {
	case e.Provider == agentruntime.ProviderAzure:
		return agentTitleAzureActor(e, subj)
	case e.Provider == agentruntime.ProviderGCP:
		return agentTitleGCPActor(e, subj)
	case detect.IsAnonymous(e):
		return agentTitleActor{kind: agentActorAnonymous, ident: []string{"not signed in"}}
	case e.PrincipalType == "Root":
		return agentTitleActor{kind: agentActorRoot, ident: []string{"account " + firstNonEmpty(agentTitlePrincipalAccount(e), e.AccountID)}}
	case role != "":
		return agentTitleActor{kind: agentActorRole, name: role, ident: []string{"IAM role"}}
	case user != "":
		a := agentTitleActor{kind: agentActorUser, name: user, ident: []string{"IAM user"}}
		if strings.HasPrefix(e.AccessKeyID, "AKIA") {
			a.ident = append(a.ident, "access key "+agentTitleMaskKey(e.AccessKeyID))
		}
		return a
	case e.PrincipalType == "FederatedUser":
		return agentTitleActor{kind: agentActorFederated, name: agentTitleShortName(e.PrincipalARN), ident: []string{"federation token"}}
	case e.PrincipalType == "WebIdentityUser" && e.UserName != "":
		return agentTitleActor{kind: agentActorFederated, name: agentruntime.RedactFree(e.UserName), ident: []string{"signed in with web identity"}}
	case e.PrincipalType == "AWSAccount" && e.PrincipalID != "":
		return agentTitleActor{kind: agentActorPrincipal, name: principalIDOf(e.PrincipalID),
			ident: []string{"of account " + firstNonEmpty(e.PrincipalAccountID, "unknown")}}
	case e.AccessKeyID != "":
		return agentTitleActor{kind: agentActorPrincipal, ident: []string{"access key " + agentTitleMaskKey(e.AccessKeyID)}}
	}
	return agentTitleActor{kind: agentActorPrincipal, name: agentTitleShortName(subj.Name)}
}

// agentTitleRoleName is the role an assumed-role call ran as ("" when none).
func agentTitleRoleName(e agentruntime.Event) string {
	if e.SessionIssuerARN != "" {
		return agentTitleShortName(e.SessionIssuerARN)
	}
	if e.PrincipalType == "AssumedRole" {
		// arn:aws:sts::<acct>:assumed-role/<role>/<session>
		if _, rest, ok := strings.Cut(e.PrincipalARN, ":assumed-role/"); ok {
			r, _, _ := strings.Cut(rest, "/")
			return r
		}
	}
	return ""
}

// agentTitleUserName is the IAM user that made the call ("" when none).
func agentTitleUserName(e agentruntime.Event) string {
	if e.PrincipalType != "IAMUser" {
		return ""
	}
	return firstNonEmpty(e.UserName, agentTitleShortName(e.PrincipalARN))
}

// agentTitlePrincipalAccount is the caller's account.
func agentTitlePrincipalAccount(e agentruntime.Event) string {
	if a := agentruntime.AccountOfARN(firstNonEmpty(e.SessionIssuerARN, e.PrincipalARN)); a != "" {
		return a
	}
	if len(e.PrincipalAccountID) == 12 {
		return e.PrincipalAccountID
	}
	return ""
}

// agentTitleShortName is an ARN's last name (a role or user without its
// path, a trail, a function); anything else as it is.
func agentTitleShortName(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "arn:") {
		return s
	}
	parts := strings.SplitN(s, ":", 6)
	if len(parts) < 6 {
		return s
	}
	res, cut := parts[5], "/:"
	if parts[2] == "bedrock" && strings.Contains(res, "/") {
		cut = "/" // a model id ends in its version: us.amazon.nova-lite-v1:0
	}
	if i := strings.LastIndexAny(res, cut); i >= 0 && i < len(res)-1 {
		res = res[i+1:]
	}
	return res
}

// agentTitleMaskKey shows an access key id by its prefix and last four.
func agentTitleMaskKey(k string) string {
	if len(k) <= 8 {
		return k
	}
	return k[:4] + "…" + k[len(k)-4:]
}

/* ------------------------------ what was done ----------------------------- */

// agentTitleAPI is the call as "<service>:<name>".
func agentTitleAPI(e agentruntime.Event) string {
	if e.Provider == agentruntime.ProviderAzure && e.EventType == "AzureActivity" {
		return e.EventName // it starts with the service
	}
	if e.Provider == agentruntime.ProviderGCP {
		if strings.Contains(e.EventName, ".") {
			return e.EventName // it names the service
		}
		return agentTitleGCPService(e) + ":" + e.EventName
	}
	svc := agentTitleService(e)
	if svc == "" {
		return e.EventName
	}
	return svc + ":" + e.EventName
}

func agentTitleService(e agentruntime.Event) string {
	return strings.TrimSuffix(e.EventSource, ".amazonaws.com")
}

// agentTitlePredicate is "<outcome> <action> on <resource>" for the finding,
// with what the rule adds (counts and window of a burst or sweep, a first
// time, a new place).
func agentTitlePredicate(in agentTitleInput) string {
	e, f := in.Event, in.Finding
	detail := f.Detail
	switch f.Detection {
	case detect.D5:
		var n, m int
		if _, err := fmt.Sscanf(detail, "%d authorization denials within %d minutes", &n, &m); err == nil && n > 0 {
			return fmt.Sprintf("was refused %d calls in %d minutes, most recently %s", n, m, agentTitleLastRefused(e, in.Facts.Background))
		}
	case detect.RRefusedSweep:
		var n, m int
		if _, err := fmt.Sscanf(detail, "attempted and refused on %d distinct services within %d minutes", &n, &m); err == nil && n > 0 {
			svcs := ""
			if _, rest, ok := strings.Cut(detail, "minutes ("); ok {
				svcs, _, _ = strings.Cut(rest, ";")
			}
			s := fmt.Sprintf("was refused across %d services in %d minutes", n, m)
			if svcs != "" {
				s += " (" + svcs + ")"
			}
			return s + ", most recently " + agentTitleLastRefused(e, in.Facts.Background)
		}
	case detect.RSecretSweep:
		var n, m int
		if _, rest, ok := strings.Cut(detail, "then read "); ok {
			if _, err := fmt.Sscanf(rest, "%d distinct ones within %d minutes", &n, &m); err == nil && n > 0 {
				s := fmt.Sprintf("listed secrets, then read %d of them in %d minutes", n, m)
				if obj := agentTitleObject(e); obj != "" && !strings.HasPrefix(obj, "a ") {
					s += ", including " + obj
				}
				return s
			}
		}
	case detect.RWriteDelete:
		var gap int
		if i := strings.LastIndex(detail, ", "); i >= 0 {
			_, _ = fmt.Sscanf(detail[i+2:], "%d s apart", &gap)
		}
		s := "wrote, then deleted " + firstNonEmpty(agentTitleObject(e), "an S3 object")
		if gap > 0 {
			s += fmt.Sprintf(" %d seconds later", gap)
		}
		return s
	case detect.RRhythm:
		var cycles, calls int
		_, _ = fmt.Sscanf(detail, "%d cycles of call bursts", &cycles)
		if _, rest, ok := strings.Cut(detail, "), "); ok {
			_, _ = fmt.Sscanf(rest, "%d calls", &calls)
		}
		if cycles > 0 && calls > 0 {
			return fmt.Sprintf("made %d calls at a machine's pace (%d bursts with regular pauses), most recently %s", calls, cycles,
				agentTitleLastRefused(e, false))
		}
	case detect.RGuardDuty:
		return agentTitleGuardDuty(e, detail)
	case detect.D6:
		if strings.Contains(detail, "model calls this hour") {
			return "made " + detail
		}
	}
	if f.Detection == detect.D4 && strings.HasSuffix(detail, detect.GCPAuditReducedDetail) {
		return agentTitleGCPAuditReduced(e)
	}
	base := agentTitleDid(e, in.Facts.Background)
	switch f.Detection {
	case detect.D6, detect.D7:
		switch {
		case strings.HasSuffix(detail, detect.AdminRoleDetail), strings.HasSuffix(detail, detect.FederatedAdminDetail):
			base += ", a role configured with administrative permissions"
		case e.ErrorCode == "":
			base += " for the first time"
		}
	case detect.D3:
		if strings.HasSuffix(detail, "for the first time") {
			base += " for the first time"
		}
	case detect.D8:
		if _, where, ok := strings.Cut(detail, "model call from new "); ok {
			base += " from a new " + where
		}
	case detect.ROffAWSRoleCreds:
		base += " with its " + firstNonEmpty(agentTitleRoleCredsKind(detail), "role") + " credentials from " +
			firstNonEmpty(strings.TrimSpace(e.SourceIP), "an address") + ", outside AWS"
	case detect.RFastPivot:
		base += " with a credential issued minutes earlier, from a place its issuer never used"
	case detect.RModelThenAct:
		base += " right after a model call, the first such action for this identity"
	case detect.RUnusualAction:
		base += ", which this agent had not done before"
	case detect.ROutsidePolicy:
		base += ", which its declared policy does not list"
	case detect.RDormantKey:
		base += " with " + agentTitleLastingCredential(e) + " unused for 45 days or more"
	case detect.RSessionPlaces:
		base += " with " + agentTitleShortCredential(e) + " also in use from another network and client"
	case detect.RSlowSpread:
		verb := detect.SlowSpreadVerb(e.EventSource)
		if n, _, ok := strings.Cut(detail, " services not "+verb+" in the 30 days before"); ok {
			base += ", the latest of " + n + " services it had not " + verb + " in the 30 days before, tried over several days"
		}
	case detect.RCognitoChain:
		base += " with identity-pool credentials of a new Cognito sign-up"
	case detect.RIndicator:
		if _, m, ok := strings.Cut(detail, "; "); ok {
			base += ", matching a known attacker indicator (" + m + ")"
		} else {
			base += ", matching a known attacker indicator"
		}
	case detect.RXAccount:
		if acct := e.RequestFacts[agentruntime.FactTargetAccount]; acct != "" && acct != e.AccountID && !strings.Contains(base, acct) {
			base += " in account " + acct
		}
	case detect.D2:
		if strings.HasSuffix(detail, "for an unauthenticated identity") {
			base += " for an unauthenticated identity"
		}
	}
	return base
}

// agentTitleRoleCredsKind is the credential kind R-OFF-AWS-ROLE-CREDS names
// ("EC2 instance", "ECS task", ...), from its detail.
func agentTitleRoleCredsKind(detail string) string {
	if _, rest, ok := strings.Cut(detail, ": "); ok {
		if k, _, ok := strings.Cut(rest, " role session credentials"); ok {
			return k + " role"
		}
	}
	return ""
}

// agentTitleKeyNewPlace is R-KEY-NEW-PLACE's title: the key is the actor.
func agentTitleKeyNewPlace(in agentTitleInput, owner agentTitleActor) string {
	e := in.Event
	where := ""
	if _, rest, ok := strings.Cut(in.Finding.Detail, "used from new "); ok {
		if i := strings.LastIndex(rest, " ("); i > 0 {
			where = rest[:i]
		}
	}
	if where == "" {
		where = strings.TrimSpace(e.SourceIP)
	}
	owner.kind = strings.ToLower(owner.kind[:1]) + owner.kind[1:]
	ident := owner.ident[:0:0]
	for _, x := range owner.ident {
		if !strings.HasPrefix(x, "access key ") {
			ident = append(ident, x)
		}
	}
	owner.ident = ident
	key := "Access key " + agentTitleQuote(agentTitleMaskKey(e.AccessKeyID))
	if e.Provider == agentruntime.ProviderGCP {
		key = "Service account key " + agentTitleQuote(agentTitleMaskKey(e.RequestFacts[agentruntime.FactCredentialID]))
	}
	s := key + " of " + owner.phrase() + " was used from a new " + where
	act, res := agentTitleActionOf(e)
	switch {
	case e.AuthorizationDenied:
		return s + " and was refused " + agentTitleRefusedObject(e, false)
	case e.ErrorCode != "":
		return s + " and " + agentTitleTried(e)
	case act.generic:
		return s + " to call " + agentTitleQuote(agentTitleAPI(e)) + agentTitleOn(res)
	}
	return strings.TrimSpace(s + " to " + act.inf + " " + res)
}

// agentTitleDid is "<outcome> <action> <resource>" for one call.
func agentTitleDid(e agentruntime.Event, background bool) string {
	if s := agentTitleAzureDid(e); s != "" {
		return s
	}
	switch {
	case e.AuthorizationDenied:
		return "was refused " + agentTitleRefusedObject(e, background)
	case e.ErrorCode != "":
		return agentTitleTried(e)
	}
	return agentTitleCalled(e)
}

// agentTitleCalled is what a call that succeeded did.
func agentTitleCalled(e agentruntime.Event) string {
	act, res := agentTitleActionOf(e)
	if act.generic {
		return "called " + agentTitleQuote(agentTitleAPI(e)) + agentTitleOn(res)
	}
	s := act.past
	if res != "" {
		s += " " + res
	}
	return s + " (" + agentTitleQuote(e.EventName) + ")"
}

// agentTitleRefusedObject is "`svc:Name` on <resource>" for a refused call,
// with the console's own background read said as such.
func agentTitleRefusedObject(e agentruntime.Event, background bool) string {
	_, res := agentTitleActionOf(e)
	return agentTitleRefusedOn(e, res, background)
}

// agentTitleLastRefused is the same for the last of several calls. "on the
// account's events tags for resource" only repeats the API's own name, so an
// object made from that name is left out; a real one stays.
func agentTitleLastRefused(e agentruntime.Event, background bool) string {
	_, res := agentTitleActionOf(e)
	if strings.HasPrefix(res, "the account's ") {
		res = ""
	}
	return agentTitleRefusedOn(e, res, background)
}

// agentTitleBackground is how a title says a refused read was the console's own.
const agentTitleBackground = ", a read the AWS console makes by itself while a person browses"

func agentTitleRefusedOn(e agentruntime.Event, res string, background bool) string {
	s := agentTitleQuote(agentTitleAPI(e)) + agentTitleOn(res)
	if background {
		s += agentTitleBackground
	}
	return s
}

func agentTitleTried(e agentruntime.Event) string {
	_, res := agentTitleActionOf(e)
	return "tried " + agentTitleQuote(agentTitleAPI(e)) + agentTitleOn(res) + " and it failed (" + e.ErrorCode + ")"
}

func agentTitleOn(res string) string {
	if res == "" {
		return ""
	}
	return " on " + res
}

// agentTitleGuardDuty is R-GUARDDUTY's predicate (guardDutyDetail's facts).
func agentTitleGuardDuty(e agentruntime.Event, detail string) string {
	s := "was reported by GuardDuty for " + agentTitleQuote(e.EventName)
	if _, rest, ok := strings.Cut(detail, "): "); ok {
		title, _, _ := strings.Cut(rest, "; API ")
		if title = strings.TrimSpace(title); title != "" {
			s += ": " + title
		}
	}
	return s
}

/* ------------------------------ action phrases ---------------------------- */

// agentTitleAction is how a call that succeeded is said: the past tense,
// and the infinitive (R-KEY-NEW-PLACE: "was used ... to <inf>"). generic:
// no phrase; the call is named.
type agentTitleAction struct {
	past, inf string
	generic   bool
}

// agentTitleActions are the phrases of the calls the rules care about
// (reads of secrets, credentials, IAM, logging, roles, models, logs, S3,
// DynamoDB, Lambda, Cognito), by "<service>:<name>" (Lambda's versioned
// names without their version).
var agentTitleActions = map[string][2]string{
	"secretsmanager:GetSecretValue":      {"read", "read"},
	"secretsmanager:BatchGetSecretValue": {"read", "read"},
	"secretsmanager:ListSecrets":         {"listed", "list"},
	"secretsmanager:PutSecretValue":      {"wrote a new value to", "write a new value to"},
	"secretsmanager:DeleteSecret":        {"deleted", "delete"},
	"secretsmanager:PutResourcePolicy":   {"shared", "share"},
	"ssm:GetParameter":                   {"read", "read"},
	"ssm:GetParameters":                  {"read", "read"},
	"ssm:GetParametersByPath":            {"read", "read"},
	"ssm:DescribeParameters":             {"listed", "list"},
	"iam:CreateAccessKey":                {"created an access key for", "create an access key for"},
	"iam:CreateLoginProfile":             {"gave a console password to", "give a console password to"},
	"iam:UpdateLoginProfile":             {"changed the console password of", "change the console password of"},
	"sts:GetFederationToken":             {"got a federation token", "get a federation token"},
	"iam:AttachRolePolicy":               {"attached", "attach"},
	"iam:AttachUserPolicy":               {"attached", "attach"},
	"iam:AttachGroupPolicy":              {"attached", "attach"},
	"iam:DetachRolePolicy":               {"detached", "detach"},
	"iam:DetachUserPolicy":               {"detached", "detach"},
	"iam:DetachGroupPolicy":              {"detached", "detach"},
	"iam:PutRolePolicy":                  {"wrote an inline policy on", "write an inline policy on"},
	"iam:PutUserPolicy":                  {"wrote an inline policy on", "write an inline policy on"},
	"iam:PutGroupPolicy":                 {"wrote an inline policy on", "write an inline policy on"},
	"iam:DeleteRolePolicy":               {"deleted an inline policy of", "delete an inline policy of"},
	"iam:DeleteUserPolicy":               {"deleted an inline policy of", "delete an inline policy of"},
	"iam:UpdateAssumeRolePolicy":         {"changed who may assume", "change who may assume"},
	"iam:CreatePolicyVersion":            {"changed", "change"},
	"iam:CreateRole":                     {"created", "create"},
	"iam:CreateUser":                     {"created", "create"},
	"iam:DeleteRole":                     {"deleted", "delete"},
	"iam:DeleteUser":                     {"deleted", "delete"},
	"cloudtrail:StopLogging":             {"turned off CloudTrail logging on", "turn off CloudTrail logging on"},
	"cloudtrail:DeleteTrail":             {"deleted", "delete"},
	"cloudtrail:PutEventSelectors":       {"changed what CloudTrail logs on", "change what CloudTrail logs on"},
	"cloudtrail:PutAdvancedEventSelectors": {"changed what CloudTrail logs on",
		"change what CloudTrail logs on"},
	"cloudtrail:UpdateTrail":                 {"changed the settings of", "change the settings of"},
	"cloudtrail:StopEventDataStoreIngestion": {"stopped CloudTrail Lake ingestion into", "stop CloudTrail Lake ingestion into"},
	"cloudtrail:DeleteEventDataStore":        {"deleted CloudTrail Lake event data store", "delete CloudTrail Lake event data store"},
	"bedrock:DeleteModelInvocationLoggingConfiguration": {"turned off Bedrock model invocation logging",
		"turn off Bedrock model invocation logging"},
	"logs:DeleteLogGroup":                        {"deleted", "delete"},
	"logs:StartQuery":                            {"searched", "search"},
	"logs:FilterLogEvents":                       {"searched", "search"},
	"logs:GetLogEvents":                          {"read", "read"},
	"logs:StartLiveTail":                         {"tailed", "tail"},
	"sts:AssumeRole":                             {"assumed", "assume"},
	"sts:AssumeRoleWithWebIdentity":              {"assumed", "assume"},
	"sts:AssumeRoleWithSAML":                     {"assumed", "assume"},
	"s3:GetObject":                               {"read", "read"},
	"s3:HeadObject":                              {"checked", "check"},
	"s3:PutObject":                               {"wrote", "write"},
	"s3:DeleteObject":                            {"deleted", "delete"},
	"s3:ListObjects":                             {"listed", "list"},
	"s3:ListObjectsV2":                           {"listed", "list"},
	"s3:ListBucket":                              {"listed", "list"},
	"s3:ListBuckets":                             {"listed", "list"},
	"s3:PutBucketPolicy":                         {"changed the policy of", "change the policy of"},
	"s3:PutBucketAcl":                            {"changed the access list of", "change the access list of"},
	"dynamodb:GetItem":                           {"read", "read"},
	"dynamodb:BatchGetItem":                      {"read", "read"},
	"dynamodb:Query":                             {"read", "read"},
	"dynamodb:Scan":                              {"read", "read"},
	"dynamodb:PutItem":                           {"wrote to", "write to"},
	"dynamodb:UpdateItem":                        {"wrote to", "write to"},
	"dynamodb:BatchWriteItem":                    {"wrote to", "write to"},
	"dynamodb:DeleteItem":                        {"deleted items in", "delete items in"},
	"dynamodb:DeleteTable":                       {"deleted", "delete"},
	"dynamodb:ExportTableToPointInTime":          {"exported", "export"},
	"lambda:CreateFunction":                      {"created", "create"},
	"lambda:UpdateFunctionCode":                  {"changed the code of", "change the code of"},
	"lambda:UpdateFunctionConfiguration":         {"changed the configuration of", "change the configuration of"},
	"lambda:Invoke":                              {"invoked", "invoke"},
	"lambda:AddPermission":                       {"shared", "share"},
	"cognito-idp:SignUp":                         {"signed up to", "sign up to"},
	"cognito-identity:GetCredentialsForIdentity": {"got AWS credentials from", "get AWS credentials from"},
	"cognito-identity:GetId":                     {"got an identity from", "get an identity from"},
	"ec2:RunInstances":                           {"launched instances with", "launch instances with"},
	"ec2:ModifySnapshotAttribute":                {"shared", "share"},
	"ec2:ModifyImageAttribute":                   {"shared", "share"},
	"kms:CreateGrant":                            {"granted use of", "grant use of"},
	"kms:PutKeyPolicy":                           {"changed the policy of", "change the policy of"},
}

// agentTitleActionOf is the phrase of e's call and the resource it acted on.
func agentTitleActionOf(e agentruntime.Event) (agentTitleAction, string) {
	if e.Provider == agentruntime.ProviderAzure {
		return agentTitleAzureAction(e)
	}
	if e.Provider == agentruntime.ProviderGCP {
		return agentTitleGCPAction(e)
	}
	res := agentTitleObject(e)
	name := e.EventName
	if agentTitleService(e) == "lambda" {
		name = strings.TrimRightFunc(name, func(r rune) bool { return unicode.IsDigit(r) || r == 'v' })
	}
	key := agentTitleService(e) + ":" + name
	switch {
	case e.IsModelCall():
		return agentTitleAction{past: "called", inf: "call"}, res
	case key == "kms:Decrypt" && e.RequestFacts[agentruntime.FactSecretContext] == "true":
		return agentTitleAction{past: "decrypted", inf: "decrypt"}, "a secret's value"
	case key == "kms:Decrypt":
		return agentTitleAction{past: "decrypted data with", inf: "decrypt data with"}, res
	case key == "sts:GetCallerIdentity":
		return agentTitleAction{past: "checked which identity it is", inf: "check which identity it is"}, ""
	}
	if p, ok := agentTitleActions[key]; ok {
		if agentruntime.IsLogSearch(e) {
			res = agentTitleLogSearch(e, res)
		}
		return agentTitleAction{past: p[0], inf: p[1]}, res
	}
	return agentTitleAction{generic: true}, res
}

// agentTitleLogSearch adds what a log search looked for.
func agentTitleLogSearch(e agentruntime.Event, res string) string {
	what := agentTitleSearchedFor(e)
	if res == "" {
		res = "CloudWatch logs"
	}
	if what == "" {
		return res
	}
	return res + " for " + what
}

// agentTitleSearchedFor is what a log search looked for, from its pattern's
// class (the pattern is never kept); "" for one that says nothing.
func agentTitleSearchedFor(e agentruntime.Event) string {
	return map[string]string{agentruntime.QueryClassCredential: "credential-like text",
		agentruntime.QueryClassPassword: "password-like text", agentruntime.QueryClassFinancial: "financial data"}[e.RequestFacts[agentruntime.FactQueryClass]]
}

/* -------------------------------- resources ------------------------------- */

// agentTitleObject is the resource a call acted on, from its parsed facts,
// else its resources[] ARNs, else the account-level data its service names
// ("" when none is known).
func agentTitleObject(e agentruntime.Event) string {
	f := e.RequestFacts
	svc := agentTitleService(e)
	name := e.EventName
	target := agentTitleIAMTarget(e)
	switch {
	case svc == "iam" && f[agentruntime.FactPolicyARN] != "" && strings.HasPrefix(name, "Attach") && target != "":
		return "policy " + agentTitleQuote(agentTitleShortName(f[agentruntime.FactPolicyARN])) + " to " + target
	case svc == "iam" && f[agentruntime.FactPolicyARN] != "" && strings.HasPrefix(name, "Detach") && target != "":
		return "policy " + agentTitleQuote(agentTitleShortName(f[agentruntime.FactPolicyARN])) + " from " + target
	case f[agentTitleSecretCount] != "":
		return agentTitleCount(f[agentTitleSecretCount], "secret", "secrets")
	case f[agentTitleParameterCount] != "":
		return agentTitleCount(f[agentTitleParameterCount], "parameter", "parameters")
	case f[agentruntime.FactSecretID] != "":
		return agentTitleList("secret", "secrets", f[agentruntime.FactSecretID], agentTitleSecretName)
	case f[agentruntime.FactParameter] != "":
		return agentTitleList("parameter", "parameters", f[agentruntime.FactParameter], nil)
	case f[agentruntime.FactTrailName] != "":
		return "trail " + agentTitleQuote(agentTitleShortName(f[agentruntime.FactTrailName]))
	case f[agentruntime.FactRoleARN] != "":
		s := "role " + agentTitleQuote(agentTitleShortName(f[agentruntime.FactRoleARN]))
		if acct := agentruntime.AccountOfARN(f[agentruntime.FactRoleARN]); acct != "" && e.AccountID != "" && acct != e.AccountID {
			s += " in account " + acct
		}
		return s
	case target != "":
		return target
	case f[agentruntime.FactPolicyARN] != "":
		return "policy " + agentTitleQuote(agentTitleShortName(f[agentruntime.FactPolicyARN]))
	case f[agentruntime.FactFunction] != "":
		return "function " + agentTitleQuote(agentTitleShortName(f[agentruntime.FactFunction]))
	case f[agentruntime.FactBucket] != "" && f[agentruntime.FactObjectKey] != "":
		return "object " + agentTitleQuote(f[agentruntime.FactObjectKey]) + " in bucket " + agentTitleQuote(f[agentruntime.FactBucket])
	case f[agentruntime.FactBucket] != "":
		return "bucket " + agentTitleQuote(f[agentruntime.FactBucket])
	case f[agentruntime.FactLogGroup] != "":
		return agentTitleList("log group", "log groups", f[agentruntime.FactLogGroup], nil)
	case f[agentruntime.FactModelID] != "":
		return "model " + agentTitleQuote(agentTitleShortName(f[agentruntime.FactModelID]))
	case f[agentruntime.FactUserPoolID] != "":
		return "user pool " + agentTitleQuote(f[agentruntime.FactUserPoolID])
	case f[agentruntime.FactIdentityPoolID] != "":
		return "identity pool " + agentTitleQuote(f[agentruntime.FactIdentityPoolID])
	case f[agentruntime.FactInstanceProfile] != "":
		return "instance profile " + agentTitleQuote(agentTitleShortName(f[agentruntime.FactInstanceProfile]))
	case f[agentruntime.FactKeyID] != "":
		return "KMS key " + agentTitleQuote(agentTitleShortName(f[agentruntime.FactKeyID]))
	}
	for _, arn := range e.Resources {
		if r := agentTitleResourceARN(arn); r != "" {
			return r
		}
	}
	switch {
	case svc == "secretsmanager" && strings.HasSuffix(name, "SecretValue"):
		return "a secret"
	case svc == "ssm" && strings.HasPrefix(name, "GetParameter"):
		return "a parameter"
	}
	return agentTitleAccountData(e)
}

// agentTitleIAMTarget is the IAM role or user an IAM call names.
func agentTitleIAMTarget(e agentruntime.Event) string {
	if agentTitleService(e) != "iam" {
		return ""
	}
	switch f := e.RequestFacts; {
	case f[agentruntime.FactRoleName] != "":
		return "role " + agentTitleQuote(f[agentruntime.FactRoleName])
	case f[agentruntime.FactUserName] != "":
		return "user " + agentTitleQuote(f[agentruntime.FactUserName])
	}
	return ""
}

// agentTitleList names one item, or a count and the first item.
func agentTitleList(one, many, v string, short func(string) string) string {
	var items []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			if short != nil {
				s = short(s)
			}
			items = append(items, s)
		}
	}
	switch len(items) {
	case 0:
		return ""
	case 1:
		return one + " " + agentTitleQuote(items[0])
	}
	return fmt.Sprintf("%d %s, including %s", len(items), many, agentTitleQuote(items[0]))
}

// agentTitleSecretName is a secret's name: the ARN's name without the six
// characters Secrets Manager appends.
func agentTitleSecretName(s string) string {
	if !strings.HasPrefix(s, "arn:") {
		return s
	}
	_, name, ok := strings.Cut(s, ":secret:")
	if !ok {
		return agentTitleShortName(s)
	}
	if i := strings.LastIndexByte(name, '-'); i > 0 && len(name)-i == 7 {
		name = name[:i]
	}
	return name
}

// agentTitleResourceARN names the resource of a resources[] ARN by its type.
func agentTitleResourceARN(arn string) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 || parts[0] != "arn" {
		return ""
	}
	svc, res := parts[2], parts[5]
	kind, name, ok := strings.Cut(res, "/")
	if !ok {
		kind, name, ok = strings.Cut(res, ":")
	}
	switch {
	case svc == "s3" && ok:
		return "object " + agentTitleQuote(name) + " in bucket " + agentTitleQuote(kind)
	case svc == "s3":
		return "bucket " + agentTitleQuote(res)
	case svc == "secretsmanager":
		return "secret " + agentTitleQuote(agentTitleSecretName(arn))
	case !ok || name == "":
		return ""
	case svc == "dynamodb" && kind == "table":
		n, _, _ := strings.Cut(name, "/")
		return "table " + agentTitleQuote(n)
	}
	words := map[string]string{"function": "function", "role": "role", "user": "user", "policy": "policy", "trail": "trail",
		"key": "KMS key", "instance": "instance", "log-group": "log group", "foundation-model": "model", "parameter": "parameter",
		"cluster": "cluster", "service": "service", "task-definition": "task definition", "snapshot": "snapshot", "userpool": "user pool"}
	w, known := words[kind]
	if !known {
		w = strings.ReplaceAll(kind, "-", " ")
	}
	return w + " " + agentTitleQuote(agentTitleShortName(arn))
}

// agentTitleServiceData is the data a service's account-level reads return.
var agentTitleServiceData = map[string]string{
	"ce":                    "Cost Explorer billing data",
	"cost-optimization-hub": "Cost Optimization Hub recommendations",
	"budgets":               "the account's budgets",
	"freetier":              "free-tier usage",
	"billing":               "billing data",
	"billingconsole":        "billing data",
	"health":                "AWS Health events",
	"notifications":         "the console's notifications",
	"trustedadvisor":        "Trusted Advisor checks",
	"support":               "AWS Support cases and Trusted Advisor checks",
	"account":               "the account's settings",
	"resource-explorer-2":   "Resource Explorer search",
	"uxc":                   "the console's account settings",
	"organizations":         "the organization",
}

// agentTitleServiceNames are services' names in words.
var agentTitleServiceNames = map[string]string{"iam": "IAM", "s3": "S3", "ec2": "EC2", "lambda": "Lambda", "rds": "RDS",
	"dynamodb": "DynamoDB", "ecs": "ECS", "eks": "EKS", "kms": "KMS", "sns": "SNS", "sqs": "SQS", "ssm": "SSM",
	"secretsmanager": "Secrets Manager", "cloudtrail": "CloudTrail", "logs": "CloudWatch Logs", "bedrock": "Bedrock",
	"cloudformation": "CloudFormation", "sts": "STS", "cognito-idp": "Cognito", "guardduty": "GuardDuty"}

// agentTitleAccountData is what an account-level call reads: the service's
// data, or "the account's <service> <things>" for a List or Describe
// without a resource ("" otherwise).
func agentTitleAccountData(e agentruntime.Event) string {
	svc := agentTitleService(e)
	if d, ok := agentTitleServiceData[svc]; ok {
		return d
	}
	rest := ""
	for _, verb := range []string{"List", "Describe"} {
		if r, ok := strings.CutPrefix(e.EventName, verb); ok && r != "" {
			rest = r
			break
		}
	}
	if rest == "" {
		return ""
	}
	sname := agentTitleServiceNames[svc]
	if sname == "" {
		sname = svc
	}
	return "the account's " + sname + " " + agentTitleWords(rest)
}

// agentTitleWords splits a CamelCase name into lower-case words
// ("AttachedRolePolicies" -> "attached role policies").
func agentTitleWords(s string) string {
	var b strings.Builder
	rs := []rune(s)
	for i, r := range rs {
		if i > 0 && unicode.IsUpper(r) && (unicode.IsLower(rs[i-1]) || (i+1 < len(rs) && unicode.IsLower(rs[i+1]))) {
			b.WriteByte(' ')
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

/* -------------------------- console background reads ---------------------- */

// agentConsoleBackgroundServices are the services whose reads the AWS console
// makes by itself while a person browses: the console home's cost, budget,
// free-tier and Health widgets, the notifications bell, Trusted Advisor, the
// account menu and region list, unified search, and the account colour. A
// refused read of one of them by a person signed in to the console is low
// severity, and its title says why (SPEC-agent-runtime-visibility.md §5.7).
var agentConsoleBackgroundServices = map[string]bool{
	"ce": true, "cost-optimization-hub": true, "budgets": true, "freetier": true, "billing": true, "billingconsole": true,
	"health": true, "notifications": true, "trustedadvisor": true, "account": true, "resource-explorer-2": true, "uxc": true,
}

// agentConsoleReadVerbs are the read verbs those background calls start with.
var agentConsoleReadVerbs = []string{"Get", "List", "Describe", "View", "Search", "BatchGet"}

// agentConsoleBackgroundCall reports whether a call of source and name is one
// the console makes by itself (agentConsoleBackgroundServices, a read verb).
func agentConsoleBackgroundCall(source, name string) bool {
	if !agentConsoleBackgroundServices[strings.TrimSuffix(source, ".amazonaws.com")] {
		return false
	}
	for _, v := range agentConsoleReadVerbs {
		if strings.HasPrefix(name, v) {
			return true
		}
	}
	return false
}

// agentConsoleBackgroundRead reports whether e is a refused background read
// by a person signed in to the console.
func agentConsoleBackgroundRead(e agentruntime.Event) bool {
	return e.FromConsole && e.AuthorizationDenied && agentConsoleBackgroundCall(e.EventSource, e.EventName)
}

// agentAlertConsoleBackground lowers hit h's finding to low when its call and
// every call it cites are refused background reads of the same console
// session (the same temporary key), and reports whether it did. A cited call
// the evidence store does not hold keeps the finding's severity.
func agentAlertConsoleBackground(tx *gorm.DB, ws uuid.UUID, h agentAlertHit) (detect.Finding, bool, error) {
	f := h.f
	if !agentConsoleBackgroundRead(h.e) || h.e.AccessKeyID == "" {
		return f, false, nil
	}
	var ids []string
	for _, c := range f.Cites {
		if c.EventID != "" && c.EventID != h.e.EventID {
			ids = append(ids, truncate(c.EventID, 256))
		}
	}
	if len(ids) > 0 {
		var rows []struct {
			EventID, EventSource, EventName, Outcome, AccessKeyID string
		}
		if err := tx.Raw(`SELECT DISTINCT ON (event_id) event_id, event_source, event_name, outcome, access_key_id
		                    FROM agent_evidence_event
		                   WHERE workspace_id = ? AND provider = 'aws' AND event_id = ANY(?)
		                   ORDER BY event_id, received_at`, ws, pq.StringArray(ids)).Scan(&rows).Error; err != nil {
			return f, false, err
		}
		if len(rows) != len(ids) {
			return f, false, nil
		}
		for _, r := range rows {
			if r.Outcome != "denied" || r.AccessKeyID != h.e.AccessKeyID || !agentConsoleBackgroundCall(r.EventSource, r.EventName) {
				return f, false, nil
			}
		}
	}
	f.Severity = detect.SeverityLow
	return f, true, nil
}

/* ------------------------------ from evidence ----------------------------- */

// agentEventFromRecord rebuilds the event a stored evidence record describes
// (agent_evidence_event.body), for titles over stored alerts. The record is
// already redacted; ok false when the body is not a record.
func agentEventFromRecord(body json.RawMessage) (agentruntime.Event, bool) {
	var r agentruntime.EvidenceRecord
	if len(body) == 0 || json.Unmarshal(body, &r) != nil || r.EventName == "" {
		return agentruntime.Event{}, false
	}
	e := agentruntime.Event{EventID: r.EventID, EventSource: r.EventSource, EventName: r.EventName, EventType: r.EventType,
		EventCategory: r.EventCategory, ReadOnly: r.ReadOnly, AccountID: r.AccountID, Region: r.Region, SourceIP: r.SourceIP,
		UserAgent: r.UserAgent, PrincipalType: r.PrincipalType, PrincipalARN: r.PrincipalARN, PrincipalAccountID: r.PrincipalAccountID,
		PrincipalID: r.PrincipalID, SessionIssuerARN: r.SessionIssuer, SessionName: r.SessionName, InvokedBy: r.InvokedBy, AccessKeyID: r.AccessKeyID,
		ErrorCode: r.ErrorCode, AuthorizationDenied: r.Outcome == "denied", FromConsole: r.FromConsole, RequestFacts: r.Facts,
		Resources: r.Resources, Provider: r.Provider}
	if t, err := time.Parse(time.RFC3339Nano, r.EventTime); err == nil {
		e.EventTime = t
	}
	if e.ErrorCode == "" && r.Outcome == "error" {
		e.ErrorCode = "error"
	}
	if e.PrincipalType == "IAMUser" {
		e.UserName = agentTitleShortName(e.PrincipalARN)
	}
	return e, true
}
