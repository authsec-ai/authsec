package services

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentcontain"
	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/tenancy"
)

// The case summary (SPEC-agent-runtime-visibility.md §5.7 "Case summary"):
// what the case says in one sentence, why it is likely harmless (each
// reason from a fact), and what can be done about it now, each response
// with whether it is available and, when not, how to make it so. Read on
// GET /cases/:id only, never stored and never exported; it reuses the
// readiness the case page reads (stop scopes, remediation readiness, the
// containment preview) instead of checking anything again.

// AgentCaseSummary is GET /cases/:id summary.
type AgentCaseSummary struct {
	// Sentence is the case in the alert title grammar (agent_alert_title.go),
	// rebuilt from the evidence of its strongest alert, with how many more
	// alerts it holds.
	Sentence       string                    `json:"sentence"`
	LikelyHarmless []AgentCaseHarmlessReason `json:"likely_harmless"`
	NextSteps      []AgentCaseNextStep       `json:"next_steps"`
}

// AgentCaseHarmlessReason is one reason the case is likely harmless; it
// holds for every alert of the case.
type AgentCaseHarmlessReason struct {
	Code string `json:"code"`
	Text string `json:"text"`
}

// Likely-harmless reasons.
const (
	CaseHarmlessAuthSecOwn         = "authsec_own"
	CaseHarmlessAuthSecStack       = "authsec_stack"
	CaseHarmlessPersonInConsole    = "person_in_console"
	CaseHarmlessIdentityDeleted    = "identity_deleted"
	CaseHarmlessBeforeMonitoring   = "before_monitoring"
	CaseHarmlessDeclaredAutomation = "declared_automation"
)

// AgentCaseNextStep is one response to the case.
type AgentCaseNextStep struct {
	Action    string `json:"action"`
	Label     string `json:"label"`
	Available bool   `json:"available"`
	// Detail says what the step does here.
	Detail string `json:"detail"`
	// HowToEnable, when the step is not available: what to add and where,
	// or why it cannot be.
	HowToEnable string `json:"how_to_enable"`
	// ConnectorID is the integration the step depends on, when one.
	ConnectorID *uuid.UUID `json:"connector_id,omitempty"`
}

// Next-step actions, in the order they are offered.
const (
	CaseStepCloseBenign  = "close_benign"
	CaseStepStopAccess   = "stop_access"
	CaseStepContain      = "contain_workload"
	CaseStepPlanFix      = "plan_fix"
	CaseStepLeakedKey    = "leaked_key_response"
	CaseStepAskSomeone   = "ask"
	caseSummaryMaxEvents = 500
)

// summaryBestEffort is the case's summary, nil when it could not be read
// (the case itself is still served).
func (s *AgentCaseService) summaryBestEffort(ctx context.Context, ws uuid.UUID, v *AgentCaseView) *AgentCaseSummary {
	// TENANT-EXEMPT: not a statement here: the summary reads in its own workspace transactions.
	sum, err := agentCaseSummaryOf(ctx, s.db, ws, v, s.now().UTC())
	if err != nil {
		log.Printf("[agent-cases] workspace %s case %s: summary: %v", ws, v.ID, err)
		return nil
	}
	return sum
}

// caseSummaryFacts is what the summary reads besides the case view.
type caseSummaryFacts struct {
	accounts    map[uuid.UUID]string // connector -> AWS account
	records     map[string]agentruntime.Event
	automations map[uuid.UUID]string // declaration -> kind
	lead        *AgentCaseAlert
	leadTitle   string
	// connector is the account the case is about: its first alert's, else its
	// first pinned call's.
	connector *uuid.UUID
}

func agentCaseSummaryOf(ctx context.Context, db *gorm.DB, ws uuid.UUID, v *AgentCaseView, now time.Time) (*AgentCaseSummary, error) {
	out := &AgentCaseSummary{Sentence: v.Title, LikelyHarmless: []AgentCaseHarmlessReason{}, NextSteps: []AgentCaseNextStep{}}
	var env *agentDetectEnv
	if len(v.Alerts) > 0 {
		// AuthSec's own roles, as the alert sink recognises them.
		// TENANT-EXEMPT: not a statement here: loadAgentDetectEnv reads in its own workspace transaction.
		e, err := loadAgentDetectEnv(ctx, db, ws, v.Alerts[0].ConnectorID, now)
		if err != nil {
			return nil, err
		}
		env = e
	}
	facts, err := readCaseSummaryFacts(ctx, db, ws, v, env)
	if err != nil {
		return nil, err
	}
	out.Sentence = agentCaseSentence(v, facts)
	out.LikelyHarmless = agentCaseHarmless(v, facts, env)
	out.NextSteps = agentCaseNextSteps(ctx, db, ws, v, facts, len(out.LikelyHarmless) > 0)
	return out, nil
}

// readCaseSummaryFacts reads the alerts' accounts, cited evidence records and
// automation declarations, and builds the lead alert's title, in one
// read-only transaction under row-level security for ws.
func readCaseSummaryFacts(ctx context.Context, db *gorm.DB, ws uuid.UUID, v *AgentCaseView, env *agentDetectEnv) (*caseSummaryFacts, error) {
	f := &caseSummaryFacts{accounts: map[uuid.UUID]string{}, records: map[string]agentruntime.Event{}, automations: map[uuid.UUID]string{}}
	f.lead = agentCaseLeadAlert(v.Alerts)
	var conns, autos []uuid.UUID
	var ids []string
	for _, a := range v.Alerts {
		conns = append(conns, a.ConnectorID)
		if a.AutomationID != nil {
			autos = append(autos, *a.AutomationID)
		}
		for _, r := range agentAlertRefs(a.Evidence) {
			if r.EventID != "" && len(ids) < caseSummaryMaxEvents {
				ids = append(ids, r.EventID)
			}
		}
	}
	if len(conns) > 0 {
		f.connector = &conns[0]
	}
	err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		if f.connector == nil {
			calls, err := readAgentCasePinnedCalls(tx, ws, v.ID)
			if err != nil {
				return err
			}
			for _, c := range calls {
				if c.ConnectorID != nil {
					f.connector = c.ConnectorID
					conns = append(conns, *c.ConnectorID)
					break
				}
			}
		}
		if len(conns) > 0 {
			var rows []struct {
				ID      uuid.UUID
				ScopeID string
			}
			if err := tx.Raw(`SELECT id, scope_id FROM cloud_connector WHERE workspace_id = ? AND id IN ?`, ws, conns).Scan(&rows).Error; err != nil {
				return err
			}
			for _, r := range rows {
				f.accounts[r.ID] = r.ScopeID
			}
		}
		if len(ids) > 0 {
			var rows []struct {
				EventID string
				Body    json.RawMessage
			}
			if err := tx.Raw(`SELECT DISTINCT ON (event_id) event_id, body FROM agent_evidence_event
			                   WHERE workspace_id = ? AND provider = 'aws' AND event_id = ANY(?)
			                   ORDER BY event_id, received_at`, ws, pq.StringArray(ids)).Scan(&rows).Error; err != nil {
				return err
			}
			for _, r := range rows {
				if e, ok := agentEventFromRecord(r.Body); ok {
					f.records[r.EventID] = e
				}
			}
		}
		if len(autos) > 0 {
			var rows []struct {
				ID   uuid.UUID
				Kind string
			}
			if err := tx.Raw(`SELECT id, kind FROM agent_automation_identity WHERE workspace_id = ? AND id IN ?`, ws, autos).
				Scan(&rows).Error; err != nil {
				return err
			}
			for _, r := range rows {
				f.automations[r.ID] = r.Kind
			}
		}
		if f.lead != nil {
			f.leadTitle = agentCaseAlertTitle(tx, ws, f.lead, f, env)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return f, nil
}

// agentAlertRefs are an alert's evidence references (none when unreadable).
func agentAlertRefs(raw json.RawMessage) []AgentAlertEventRef {
	var refs []AgentAlertEventRef
	if len(raw) == 0 || json.Unmarshal(raw, &refs) != nil {
		return nil
	}
	return refs
}

// agentCaseLeadAlert is the case's strongest alert: the highest severity,
// then the earliest.
func agentCaseLeadAlert(alerts []AgentCaseAlert) *AgentCaseAlert {
	var lead *AgentCaseAlert
	for i := range alerts {
		a := &alerts[i]
		if lead == nil || detect.SeverityRank(a.Severity) > detect.SeverityRank(lead.Severity) ||
			(detect.SeverityRank(a.Severity) == detect.SeverityRank(lead.Severity) && a.FirstSeen.Before(lead.FirstSeen)) {
			lead = a
		}
	}
	return lead
}

// agentCaseAlertTitle is alert a's title in today's grammar, rebuilt from the
// evidence record of the call that opened it (the reference that carries the
// finding's detail); its stored title when that record is gone.
func agentCaseAlertTitle(tx *gorm.DB, ws uuid.UUID, a *AgentCaseAlert, f *caseSummaryFacts, env *agentDetectEnv) string {
	refs := agentAlertRefs(a.Evidence)
	var own *AgentAlertEventRef
	for i := range refs {
		if refs[i].Detail != "" {
			own = &refs[i]
			break
		}
	}
	if own == nil && len(refs) > 0 {
		own = &refs[len(refs)-1]
	}
	if own == nil {
		return a.Title
	}
	e, ok := f.records[own.EventID]
	if !ok {
		return a.Title
	}
	subj := agentruntime.Subject{IdentityID: a.IdentityID, ConnectorID: a.ConnectorID, Name: a.SubjectName, Label: a.SubjectLabel}
	if subj.Label == AgentAlertLabelIdentity {
		subj.Label = ""
	}
	var wl []uuid.UUID
	if json.Unmarshal(a.WorkloadIDs, &wl) == nil {
		subj.WorkloadIDs = wl
	}
	facts := agentTitleFactsTx(tx, ws, subj, e)
	facts.AuthSec = env.isOwn(agentruntime.Event{PrincipalARN: a.PrincipalARN})
	facts.Background = agentCaseConsoleOnly(*a, f.records)
	in := agentTitleInput{Subject: subj, Event: e, Facts: facts, NameSecrets: true,
		Finding: detect.Finding{Detection: detect.ID(a.Detection), Severity: a.Severity, Detail: own.Detail}}
	groups, one := displayLogGroups(a.Detection, a.EventCount, refs, f.records)
	switch outcome := agentruntime.EventOutcome(one); {
	case groups != "" && outcome == "success":
		return agentTitleActorOf(in).phrase() + " searched " + groups
	case groups != "" && outcome == "denied":
		return agentTitleActorOf(in).phrase() + " was refused " + agentTitleRefusedOn(one, groups, false)
	}
	return agentAlertTitle(in)
}

// agentCaseSentence is the case in one sentence: its strongest alert's title
// and how many more alerts it holds, until when.
func agentCaseSentence(v *AgentCaseView, f *caseSummaryFacts) string {
	if f.lead == nil {
		return strings.TrimSuffix(v.Title, ".") + "."
	}
	s := strings.TrimSuffix(firstNonEmpty(f.leadTitle, f.lead.Title), ".")
	if n := len(v.Alerts) - 1; n > 0 {
		last := f.lead.LastSeen
		for _, a := range v.Alerts {
			if a.LastSeen.After(last) {
				last = a.LastSeen
			}
		}
		more := "1 more alert"
		if n > 1 {
			more = fmt.Sprintf("%d more alerts", n)
		}
		s += fmt.Sprintf(", and %s until %s", more, last.UTC().Format("2006-01-02 15:04 UTC"))
	}
	return s + "."
}

/* ----------------------------- likely harmless ---------------------------- */

// agentCaseHarmless lists the reasons that hold for every alert of the case.
func agentCaseHarmless(v *AgentCaseView, f *caseSummaryFacts, env *agentDetectEnv) []AgentCaseHarmlessReason {
	out := []AgentCaseHarmlessReason{}
	if len(v.Alerts) == 0 {
		return out
	}
	// Each of these speaks of every call in the case; nothing says so of the
	// calls a person opened it on.
	all := len(v.calls) == 0
	own, opening, stack, console, historical, declared := all, all, all, all, all, all
	var ownNames, stackNames []string
	kinds := map[string]bool{}
	for _, a := range v.Alerts {
		if env.isOwn(agentruntime.Event{PrincipalARN: a.PrincipalARN}) {
			ownNames = append(ownNames, agentTitleQuote(agentTitleShortName(a.PrincipalARN)))
		} else {
			own = false
		}
		opening = opening && agentCaseOwnAssumesOnly(a, f.records, env)
		if role := agentCaseOwnStackRole(a, f.records, env); role != "" {
			stackNames = append(stackNames, agentTitleQuote(role))
		} else {
			stack = false
		}
		console = console && agentCaseConsoleOnly(a, f.records)
		historical = historical && a.Historical
		if a.AutomationID == nil || f.automations[*a.AutomationID] == "" {
			declared = false
		} else {
			kinds[f.automations[*a.AutomationID]] = true
		}
	}
	if own, stack = own && v.ownRoleSettled(), stack && v.ownRoleSettled(); own {
		out = append(out, AgentCaseHarmlessReason{Code: CaseHarmlessAuthSecOwn, Text: joinUnique(ownNames) +
			" is AuthSec's own role (discovery, enforcement or remediation): it acts on this workspace's instructions, and AuthSec records what it does in its own audit log."})
	}
	if opening {
		out = append(out, AgentCaseHarmlessReason{Code: CaseHarmlessAuthSecOwn, Text: "Every call is AuthSec's own AWS principal, matched by its AWS id, " +
			"opening a role this integration records as AuthSec's."})
	}
	if stack {
		out = append(out, AgentCaseHarmlessReason{Code: CaseHarmlessAuthSecStack, Text: "CloudFormation made every call with " + joinUnique(stackNames) +
			", a role AuthSec's own stack created in this account. A call AWS refused is a permission that role lacks: check the stack's last operation in CloudFormation before containing it."})
	}
	if console {
		out = append(out, AgentCaseHarmlessReason{Code: CaseHarmlessPersonInConsole, Text: "Every call in this incident was a read the AWS console makes by itself " +
			"(cost, billing, Health, notifications) while a person signed in to the console browsed, and AWS refused it: that person may not see those widgets."})
	}
	if t := agentCaseDeletedText(v.Attribution.Identities); t != "" {
		out = append(out, AgentCaseHarmlessReason{Code: CaseHarmlessIdentityDeleted, Text: t})
	}
	if historical {
		out = append(out, AgentCaseHarmlessReason{Code: CaseHarmlessBeforeMonitoring,
			Text: "Everything in this incident happened before AuthSec started watching the account: it was read from CloudTrail history."})
	}
	if declared {
		var words []string
		for k := range kinds {
			words = append(words, map[string]string{"iac": "infrastructure-as-code", "secrets_sync": "secrets-sync",
				"ci_oidc": "CI (GitHub OIDC)"}[k])
		}
		sort.Strings(words)
		out = append(out, AgentCaseHarmlessReason{Code: CaseHarmlessDeclaredAutomation, Text: "The identity is declared as this workspace's " +
			strings.Join(words, " and ") + " automation (Settings → Automation), so what it changes is expected."})
	}
	return out
}

// agentCaseOwnAssumesOnly reports whether every call the alert cites is
// AuthSec's own principal opening one of the connector's recorded AuthSec
// roles. A cited call whose record is gone proves nothing.
func agentCaseOwnAssumesOnly(a AgentCaseAlert, records map[string]agentruntime.Event, env *agentDetectEnv) bool {
	refs := agentAlertRefs(a.Evidence)
	for _, r := range refs {
		e, ok := records[r.EventID]
		if !ok || !(env.discoveryAssume(e) || env.connectorRoleAssume(e)) {
			return false
		}
	}
	return len(refs) > 0
}

// agentCaseOwnStackRole is the role AuthSec's own stack created and
// CloudFormation made every call the alert cites with, "" when any call was
// made another way. The role is matched by the exact ARN recorded from the
// stack itself (aws_managed_resource), never by its name or a tag.
func agentCaseOwnStackRole(a AgentCaseAlert, records map[string]agentruntime.Event, env *agentDetectEnv) string {
	if env == nil {
		return ""
	}
	role := ""
	for _, r := range agentAlertRefs(a.Evidence) {
		e, ok := records[r.EventID]
		if !ok || !byCloudFormation(e) || e.AccountID != env.connectorAccount {
			return ""
		}
		arn := e.Attribution().ARN
		if !slices.ContainsFunc(env.managed, func(m awsManagedResource) bool {
			return awsdiscovery.IsManagedRoleKind(m.Kind) && arn != "" && m.PhysicalARN == arn
		}) {
			return ""
		}
		role = agentTitleShortName(arn)
	}
	return role
}

// agentCaseConsoleOnly reports whether every call alert a cites is a refused
// read the console makes by itself, signed with a console sign-in's
// credentials (from the evidence records; a record not held is not proof).
func agentCaseConsoleOnly(a AgentCaseAlert, records map[string]agentruntime.Event) bool {
	refs := agentAlertRefs(a.Evidence)
	if len(refs) == 0 {
		return false
	}
	for _, r := range refs {
		e, ok := records[r.EventID]
		if !ok || !agentConsoleBackgroundRead(e) {
			return false
		}
	}
	return true
}

// agentCaseDeletedText says every identity of the case was deleted, with
// when ("" unless all were). A removed integration retires an identity
// without deleting it, so only the retirements a scan makes count (AS-472).
func agentCaseDeletedText(ids []AgentCaseIdentity) string {
	if len(ids) == 0 {
		return ""
	}
	var said []string
	for _, id := range ids {
		if !agentCaseNodeGone(id.Lifecycle) || !agentCaseDeletedReasons[id.RetiredReason] {
			return ""
		}
		s := agentTitleQuote(firstNonEmpty(agentTitleShortName(id.PrincipalARN), id.SubjectName)) + " was deleted"
		if id.RetiredAt != nil {
			s += " on " + id.RetiredAt.UTC().Format("2006-01-02")
		}
		said = append(said, s)
	}
	return "The identity in this incident no longer exists: " + strings.Join(said, "; ") + " (AuthSec's scan saw it gone)."
}

func joinUnique(items []string) string {
	seen := map[string]bool{}
	var out []string
	for _, s := range items {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return strings.Join(out, ", ")
}

/* -------------------------------- next steps ------------------------------ */

// agentCaseNextSteps lists every response with whether it is available now.
func agentCaseNextSteps(ctx context.Context, db *gorm.DB, ws uuid.UUID, v *AgentCaseView, f *caseSummaryFacts, harmless bool) []AgentCaseNextStep {
	open := v.State == "open"
	conn, acct := f.connector, ""
	if conn != nil {
		acct = f.accounts[*conn]
	}
	where := "AWS " + firstNonEmpty(acct, "account")
	reopen := func(step AgentCaseNextStep, what string) AgentCaseNextStep {
		if !open {
			step.Available, step.HowToEnable = false, "The incident is closed; reopen it to "+what+"."
		}
		return step
	}
	steps := []AgentCaseNextStep{}
	closeStep := AgentCaseNextStep{Action: CaseStepCloseBenign, Label: "Confirm expected activity", Available: open,
		Detail: "Once the owner confirms the activity, select Close and choose ‘Real, but expected’."}
	if harmless {
		closeStep.Detail = "Verify the evidence above before closing this incident as expected."
	}
	steps = append(steps, reopen(closeStep, "record another outcome"))

	contain := NewAgentContain(db)
	scopes, scopeErr := contain.StopScopesFor(ctx, ws, "case", v.ID)
	steps = append(steps, reopen(agentCaseStopStep(scopes, scopeErr, where, conn), "stop access from it"))
	steps = append(steps, reopen(agentCaseContainStep(ctx, contain, ws, v, scopeErr, where, conn), "contain a workload from it"))
	steps = append(steps, reopen(agentCaseFixStep(ctx, db, ws, acct, where, conn), "plan a fix from it"))
	steps = append(steps, reopen(agentCaseLeakedKeyStep(scopes, v), "start the leaked-key response from it"))
	steps = append(steps, reopen(AgentCaseNextStep{Action: CaseStepAskSomeone, Label: "Ask a teammate", Available: true,
		Detail: "Ask who approved the activity. The reply stays with this incident."}, "ask a question"))
	return steps
}

// agentCaseStopStep is "stop the identity or its key", from the case's stop
// scopes (GET /cases/:id/stop-scopes).
func agentCaseStopStep(scopes *StopScopes, err error, where string, conn *uuid.UUID) AgentCaseNextStep {
	step := AgentCaseNextStep{Action: CaseStepStopAccess, Label: "Contain the identity or its key", ConnectorID: conn}
	if err != nil {
		step.HowToEnable = govMessage(err)
		return step
	}
	var offered, refusals []string
	var codes []string
	for _, o := range scopes.Options {
		if o.Offered {
			offered = append(offered, agentCaseScopeWords(o))
			continue
		}
		for _, r := range o.Refusals {
			codes, refusals = append(codes, r.Code), append(refusals, r.Message)
		}
	}
	if len(offered) > 0 {
		step.Available = true
		step.Detail = "AuthSec can " + strings.Join(offered, "; or ") + "."
		return step
	}
	if len(scopes.Options) == 0 && len(scopes.Unknown) > 0 {
		name := agentTitleShortName(scopes.Unknown[0].PrincipalARN)
		if name == "" {
			step.HowToEnable = "AuthSec could not match this caller to a managed identity. Check the source account before taking action."
			return step
		}
		step.HowToEnable = "AuthSec has no identity to stop: " + agentTitleQuote(name) +
			" is not in AuthSec's inventory. If it belongs to " + where + ", scan it (Integrations → " + where +
			" → Scans); a principal of another account cannot be stopped from AuthSec."
		return step
	}
	step.HowToEnable = agentCaseEnableFromRefusals(codes, refusals, where)
	return step
}

// agentCaseScopeWords says what one offered stop scope does.
func agentCaseScopeWords(o StopScopeOption) string {
	name := agentTitleQuote(agentTitleShortName(o.IdentityARN))
	switch o.Scope {
	case StopScopeKey:
		keys := make([]string, 0, len(o.AccessKeyIDs))
		for _, k := range o.AccessKeyIDs {
			keys = append(keys, agentTitleMaskKey(k))
		}
		return "deactivate access key " + strings.Join(keys, ", ") + " of " + name
	case StopScopeSessionsBefore:
		return "refuse every session of " + name + " issued before the stop"
	case StopScopeIdentity:
		return "deny everything " + name + " does (needs the emergency permission)"
	}
	return o.Scope + " on " + name
}

// agentCaseEnableFromRefusals turns a preview's refusals into what to add:
// the enforcement stack, or its EnableWorkloadContainment parameter; a
// refusal nothing can lift is said as such.
func agentCaseEnableFromRefusals(codes, messages []string, where string) string {
	for _, c := range codes {
		switch c {
		case agentcontain.RefuseBindingUnavailable:
			return "Add the enforcement stack to " + where + " (Integrations → " + where + " → Enforcement) so AuthSec can change IAM there."
		case agentcontain.RefuseUserNeedsParameter, agentcontain.RefuseWorkloadUnavailable:
			return "Update the enforcement stack on " + where + " with EnableWorkloadContainment=true (Integrations → " + where + " → Enforcement)."
		}
	}
	for i, c := range codes {
		if c != agentcontain.RefuseNoAccessKey && c != agentcontain.RefuseNoWorkloads {
			return "This cannot be enabled: " + messages[i]
		}
	}
	if len(messages) > 0 {
		return "This cannot be enabled: " + messages[0]
	}
	return "No eligible identity or key was found. Review the affected resource in AWS."
}

// agentCaseContainStep is "contain the workload": the containment preview's
// workload level for the first identity of the case that compute runs as.
func agentCaseContainStep(ctx context.Context, contain *AgentContain, ws uuid.UUID, v *AgentCaseView, scopeErr error, where string,
	conn *uuid.UUID) AgentCaseNextStep {
	step := AgentCaseNextStep{Action: CaseStepContain, Label: "Contain the workload", ConnectorID: conn}
	if scopeErr != nil {
		step.HowToEnable = govMessage(scopeErr)
		return step
	}
	var identity uuid.UUID
	for _, a := range v.Alerts {
		var wl []uuid.UUID
		if a.SubjectLabel != AgentAlertLabelUnresolved && json.Unmarshal(a.WorkloadIDs, &wl) == nil && len(wl) > 0 {
			identity = a.IdentityID
			break
		}
	}
	const none = "No known workload uses this identity. Check which service made the request."
	if len(v.Alerts) == 0 {
		// No alert recorded the workloads: the preview below reads them.
		for _, i := range v.Attribution.Identities {
			if i.SubjectLabel != AgentAlertLabelUnresolved {
				identity = i.IdentityID
				break
			}
		}
	}
	if identity == uuid.Nil {
		step.HowToEnable = none
		return step
	}
	p, _, err := contain.preview(ctx, ws, identity.String(), nil, "", uuid.Nil)
	if err != nil {
		step.HowToEnable = govMessage(err)
		return step
	}
	lvl := p.Level(agentcontain.LevelWorkload)
	if lvl == nil {
		step.HowToEnable = "AuthSec offers no workload containment for " + agentTitleQuote(p.Subject.Name) + "."
		return step
	}
	var codes, messages []string
	for _, r := range lvl.Refusals {
		if r.Code != agentcontain.RefuseNoWorkloads {
			codes, messages = append(codes, r.Code), append(messages, r.Message)
		} else if len(v.Alerts) == 0 {
			step.HowToEnable = none
			return step
		}
	}
	if len(codes) > 0 {
		step.HowToEnable = agentCaseEnableFromRefusals(codes, messages, where)
		return step
	}
	step.Available = true
	step.Detail = "AuthSec can stop the workloads that run as " + agentTitleQuote(p.Subject.Name) +
		" (Lambda concurrency or ECS desired count to zero); choose which on the stop's preview."
	return step
}

// agentCaseFixStep is "plan a fix", from GET /remediations/readiness.
func agentCaseFixStep(ctx context.Context, db *gorm.DB, ws uuid.UUID, acct, where string, conn *uuid.UUID) AgentCaseNextStep {
	step := AgentCaseNextStep{Action: CaseStepPlanFix, Label: "Plan a fix", ConnectorID: conn}
	rd, err := GetRemediationReadiness(ctx, db, ws)
	if err != nil {
		step.HowToEnable = govMessage(err)
		return step
	}
	if !rd.Available {
		step.HowToEnable = "Fixes are not available on this server: " + rd.Reason
		return step
	}
	step.Available = true
	step.Detail = "Review the proposed access change and apply it manually in " + where + "."
	for _, a := range rd.Accounts {
		if a.AccountID == acct && a.Ready {
			step.Detail = "Review the proposed change before AuthSec applies it in " + where + "."
		}
	}
	return step
}

// agentCaseLeakedKeyStep is "start the leaked-key response": for a long-term
// key the case cites on an identity AuthSec inventories (the stop scopes'
// keys, as the case page offers it).
func agentCaseLeakedKeyStep(scopes *StopScopes, v *AgentCaseView) AgentCaseNextStep {
	step := AgentCaseNextStep{Action: CaseStepLeakedKey, Label: "Start the leaked-key response"}
	keys := map[string]bool{}
	if scopes != nil {
		for _, o := range scopes.Options {
			if o.Scope != StopScopeKey {
				continue
			}
			for _, k := range o.AccessKeyIDs {
				if strings.HasPrefix(k, "AKIA") {
					keys[k] = true
				}
			}
		}
	}
	if len(keys) == 0 {
		step.HowToEnable = "This action requires a long-term access key linked to a known IAM user."
		if len(v.Attribution.AccessKeys) > 0 && scopes == nil {
			step.HowToEnable = "AuthSec could not read which keys the incident cites. Open its containment options to try again."
		}
		return step
	}
	var list []string
	for k := range keys {
		list = append(list, agentTitleMaskKey(k))
	}
	sort.Strings(list)
	step.Available = true
	step.Detail = "Deactivate, replace and retire access key " + strings.Join(list, ", ") + ", step by step."
	return step
}
