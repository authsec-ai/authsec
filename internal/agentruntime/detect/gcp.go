package detect

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// Google Cloud: D2, D3 and D4 on the audit logs, and the rules on behaviour
// that those logs can support. As for Azure, an operation raises a finding only
// when its record says it succeeded, and a log the customer doesn't send leaves
// its rule silent.
//
// The logs name no token, so R-SESSION-TWO-PLACES has nothing to compare. A
// service account key is named, so R-KEY-NEW-PLACE covers a stolen one.

// gcpRules are operations by service and method, lower case, the method without
// its package and version: names differ between API versions.
var gcpRules = map[string]struct {
	id       ID
	severity string
}{
	"iam.googleapis.com:createserviceaccountkey":            {D2, SeverityHigh},
	"iam.googleapis.com:uploadserviceaccountkey":            {D2, SeverityHigh},
	"iam.googleapis.com:createworkloadidentitypoolprovider": {D2, SeverityHigh},
	"iam.googleapis.com:updateworkloadidentitypoolprovider": {D2, SeverityHigh},
	"iam.googleapis.com:createrole":                         {D3, SeverityMedium}, // grants nobody anything by itself
	"iam.googleapis.com:updaterole":                         {D3, SeverityHigh},   // changes what its holders may do
	"iam.googleapis.com:createworkforcepoolprovider":        {D2, SeverityHigh},
	"iam.googleapis.com:updateworkforcepoolprovider":        {D2, SeverityHigh},
	"logging.googleapis.com:createsink":                     {D4, SeverityMedium}, // can send the logs to somebody else
	"logging.googleapis.com:deletesink":                     {D4, SeverityHigh},
	"logging.googleapis.com:deletebucket":                   {D4, SeverityHigh},
	"logging.googleapis.com:deletelog":                      {D4, SeverityHigh},
	"logging.googleapis.com:createexclusion":                {D4, SeverityHigh},
	// The record isn't read for whether the change keeps more or less.
	"logging.googleapis.com:updatesink":      {D4, SeverityMedium},
	"logging.googleapis.com:updatebucket":    {D4, SeverityMedium},
	"logging.googleapis.com:updateexclusion": {D4, SeverityMedium},
}

// GCPMethod is a method's own name, lower case: "google.iam.admin.v1.CreateRole"
// and "CreateRole" are both "createrole".
func GCPMethod(name string) string {
	return strings.ToLower(name[strings.LastIndex(name, ".")+1:])
}

// GCPSetsAccess reports a method that replaces who may use a resource.
func GCPSetsAccess(e agentruntime.Event) bool {
	m := GCPMethod(e.EventName)
	return m == "setiampolicy" || m == "setiampermissions" && e.EventSource == "gcp:storage.googleapis.com"
}

// gcpChange is the D2, D3 or D4 finding of one Google Cloud event.
func gcpChange(e agentruntime.Event) (id ID, severity, detail string, ok bool) {
	if e.Provider != agentruntime.ProviderGCP || !e.Succeeded || e.EventCategory != agentruntime.GCPLogActivity {
		return "", "", "", false
	}
	detail = strings.TrimSpace(e.EventName)
	if GCPSetsAccess(e) {
		switch e.RequestFacts[agentruntime.FactAccessChange] {
		case agentruntime.AccessRemoved:
			return "", "", "", false
		case agentruntime.AccessPublic:
			return D3, SeverityHigh, detail + " for everyone", true
		case agentruntime.AccessAdmin:
			return D3, SeverityHigh, detail + " with an administrative role", true
		}
		return D3, SeverityMedium, detail, true
	}
	r, ok := gcpRules[strings.TrimPrefix(e.EventSource, "gcp:")+":"+GCPMethod(e.EventName)]
	return r.id, r.severity, detail, ok
}

// GCPAuditReducedDetail ends the detail of gcpAuditReduced's finding.
const GCPAuditReducedDetail = " with audit logging reduced"

// gcpAuditReduced is D4 on an access policy, which also holds the project's
// Data Access log settings: one was taken away, or somebody was exempted.
func gcpAuditReduced(e agentruntime.Event) bool {
	return e.Provider == agentruntime.ProviderGCP && e.Succeeded && e.EventCategory == agentruntime.GCPLogActivity && GCPSetsAccess(e) &&
		e.RequestFacts[agentruntime.FactLoggingEffect] == agentruntime.LoggingEffectWeakens
}

// gcpBehaviour runs R-UNUSUAL-ACTION, R-KEY-NEW-PLACE and R-DORMANT-KEY on one
// event. R-SLOW-SPREAD reads stored events (services/agent_slow_spread_gcp.go).
func (r *ruleRun) gcpBehaviour(raised []Finding) {
	if r.e.Provider != agentruntime.ProviderGCP {
		return
	}
	r.gcpUnusualAction(raised)
	r.gcpKey()
}

// gcpActionClass is the class of an activity-log method, which changes things.
func gcpActionClass(e agentruntime.Event) string {
	m := GCPMethod(e.EventName)
	switch {
	case GCPSetsAccess(e):
		return ClassPermissions
	case strings.HasPrefix(m, "delete"), strings.HasPrefix(m, "destroy"), strings.HasPrefix(m, "batchdelete"):
		return ClassDelete
	}
	return ClassWrite
}

// gcpUnusualAction is R-UNUSUAL-ACTION on the activity log, learning for a week
// per project. Reads are in the Data Access logs, which are off by default and
// turned on service by service: the first one seen is not the first one made.
func (r *ruleRun) gcpUnusualAction(raised []Finding) {
	e := r.e
	if e.EventCategory != agentruntime.GCPLogActivity || !e.Succeeded {
		return
	}
	newService := !r.b.SeenService(e.EventSource)
	since := r.b.firstObserved("gcp-activity:"+e.AccountID, r.at, r.now)
	if !r.b.learn(KindAction, truncate(e.EventSource+":"+GCPMethod(e.EventName), 512), r.at) {
		return
	}
	observed := r.now.Sub(since)
	if !r.x.AI || observed < UnusualActionLearning {
		return
	}
	for _, f := range raised {
		if HarmfulOnSuccess(f.Detection) {
			return
		}
	}
	what := gcpActionClass(e)
	if what == ClassWrite {
		if !newService {
			return
		}
		what = "its first change in this service"
	}
	r.add(RUnusualAction, SeverityMedium, fmt.Sprintf("succeeded: %s (%s), never done by this agent in the %d days AuthSec has observed it",
		strings.TrimSpace(e.EventName), what, int(observed/(24*time.Hour))))
}

// gcpKey is R-KEY-NEW-PLACE and R-DORMANT-KEY on a service account's own key
// (a file somebody holds).
//
// The silence before an awakening counts only when the project's Data Access
// logs arrived throughout: without them a key that only reads looks unused.
func (r *ruleRun) gcpKey() {
	e := r.e
	id := e.RequestFacts[agentruntime.FactCredentialID]
	if id == "" || e.PrincipalType != "ServiceAccount" {
		return
	}
	k := "gcp:" + truncate(id, 200)
	failed := e.ErrorCode != ""
	used, woke := r.dormant(k, func(from time.Time) bool { return r.x.GCPKeyUseRead == nil || !r.x.GCPKeyUseRead(e.AccountID, from) })

	learning := r.b.keyLearning(r.cfg, k, r.at, r.now)
	net, fam := "", UAFamily(e.UserAgent)
	// "private" and "gce-internal-ip" stand for addresses inside Google.
	if a, err := netip.ParseAddr(strings.TrimSpace(e.SourceIP)); err == nil && !a.IsPrivate() {
		net = NetworkOf(e.SourceIP)
	}
	var why []string
	if !failed {
		later(r.b.keyUsed, k, r.at)
		if net != "" && r.b.learn(KindKeyNet, k+"|"+net, r.at) {
			why = append(why, "network "+net+" (IP "+strings.TrimSpace(e.SourceIP)+")")
		}
		if r.b.learn(KindKeyUA, k+"|"+fam, r.at) && fam != "" {
			why = append(why, "client "+fam)
		}
	}
	if woke {
		r.add(RDormantKey, SeverityMedium, fmt.Sprintf("%s: service account key %s called %s after %d days with no successful use AuthSec saw (last one %s)",
			outcomeWord(e), id, strings.TrimSpace(e.EventName), int(r.at.Sub(used)/(24*time.Hour)), used.UTC().Format("2006-01-02")))
	}
	if len(why) > 0 && !learning {
		r.add(RKeyNewPlace, SeverityMedium, fmt.Sprintf("%s: service account key %s used from new %s (%s)",
			outcomeWord(e), id, strings.Join(why, " and "), strings.TrimSpace(e.EventName)))
	}
}
