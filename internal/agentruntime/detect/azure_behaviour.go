package detect

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// R-UNUSUAL-ACTION, R-DORMANT-KEY and R-SESSION-TWO-PLACES for Azure. Each
// reads the one Azure log that holds what it needs:
//
//   - the activity log (what was created, changed or deleted in Azure);
//   - the service principal sign-in log (which secret or certificate signed in);
//   - the Microsoft Graph activity log (token id, network and client of a call).
//
// A log the customer doesn't send leaves its rule silent. R-SLOW-SPREAD reads
// stored events (services/agent_slow_spread_azure.go).
func (r *ruleRun) azureBehaviour(raised []Finding) {
	e := r.e
	if e.Provider != agentruntime.ProviderAzure || r.x.AzureOwnApp != nil && r.x.AzureOwnApp(e) {
		return
	}
	switch e.EventType {
	case "AzureActivity":
		r.azureUnusualAction(raised)
	case "AzureSignIn":
		r.azureDormantCredential()
	case "AzureGraph":
		r.azureTokenPlaces()
	}
}

// azureHandsOutCredential matches the operations that return or renew a key, a
// secret or a connection string. Azure has no common name for them.
var azureHandsOutCredential = regexp.MustCompile(
	`/(list|regenerate)[a-z]*(key|keys|secret|secrets|credential|credentials|connectionstrings|sas|token|tokens)/action$` +
		`|/publishxml/action$|/sites/(slots/)?config/list/action$`)

// azureActionClass is the class of an activity-log operation (AzureOperation's
// form), ClassUnknown for an action that is none of these.
func azureActionClass(op string) string {
	switch {
	case azureHandsOutCredential.MatchString(op):
		return ClassCredentials
	case strings.HasSuffix(op, "/delete"):
		return ClassDelete
	case strings.HasPrefix(op, "microsoft.authorization/") && strings.HasSuffix(op, "/write"):
		return ClassPermissions
	case strings.HasSuffix(op, "/write"):
		return ClassWrite
	case strings.HasSuffix(op, "/read"):
		return ClassRead
	}
	return ClassUnknown
}

// azureUnusualAction is R-UNUSUAL-ACTION on the activity log. The week of
// learning is counted per subscription, from its first event of this agent:
// one connected later would otherwise make everything in it look new.
func (r *ruleRun) azureUnusualAction(raised []Finding) {
	e := r.e
	if !e.Succeeded || e.ErrorCode != "" || e.ReadOnly != nil && *e.ReadOnly {
		return
	}
	op := AzureOperation(e.EventName)
	newService := !r.b.SeenService(e.EventSource)
	if !r.b.learn(KindAction, truncate(e.EventSource+":"+op, 512), r.at) {
		r.azureSubscriptionSince()
		return
	}
	observed := r.now.Sub(r.azureSubscriptionSince())
	if !r.x.AI || observed < UnusualActionLearning {
		return
	}
	for _, f := range raised {
		if HarmfulOnSuccess(f.Detection) {
			return
		}
	}
	what := azureActionClass(op)
	switch what {
	case ClassPermissions, ClassDelete, ClassCredentials:
	case ClassWrite:
		if !newService {
			return
		}
		what = "its first call to this service, a write"
	default:
		return
	}
	r.add(RUnusualAction, SeverityMedium, fmt.Sprintf("succeeded: %s (%s), never done by this agent in the %d days AuthSec has observed it",
		strings.TrimSpace(e.EventName), what, int(observed/(24*time.Hour))))
}

// azureSubscriptionSince is when AuthSec first saw this identity act in the
// event's subscription.
func (r *ruleRun) azureSubscriptionSince() time.Time {
	sub := ""
	if len(r.e.Resources) > 0 {
		sub = agentruntime.AzureSubscription(r.e.Resources[0])
	}
	return r.b.firstObserved("azure-activity:"+sub, r.at, r.now)
}

// azureDormantCredential is R-DORMANT-KEY on service principal sign-ins: a
// client secret or certificate signs in, or tries to, after DormantKeyAfter
// without a successful sign-in, while the sign-in logs kept arriving.
func (r *ruleRun) azureDormantCredential() {
	e := r.e
	id := e.RequestFacts[agentruntime.FactCredentialID]
	if id == "" || r.x.VendorApp {
		return
	}
	k := "entra:" + truncate(id, 200)
	used, ok := r.dormant(k, func(from time.Time) bool { return r.x.AzureSignInsRead == nil || !r.x.AzureSignInsRead(from) })
	if r.success = e.ErrorCode == ""; r.success {
		later(r.b.keyUsed, k, r.at)
		r.b.learn(KindKeyUA, k+"|sign-in", r.at) // the row whose last_seen is the latest use
	}
	if !ok {
		return
	}
	r.add(RDormantKey, SeverityMedium, fmt.Sprintf("%s: Entra credential %s used to sign in after %d days with no successful sign-in AuthSec saw (last one %s)",
		outcomeWord(e), id, int(r.at.Sub(used)/(24*time.Hour)), used.UTC().Format("2006-01-02")))
}

// TokenWindow starts the window key of an app token. An app can take a new
// token for every run, so these windows are kept only briefly.
const TokenWindow = "token:"

// azureTokenPlaces is R-SESSION-TWO-PLACES on Microsoft Graph calls: one app
// token used from two networks with two clients. Only Graph's log has both, and
// its calls are compared only with each other: the way to another service can
// leave a network by another address. Left out: people, whose laptops move,
// Microsoft's own apps, and a token Graph refused.
func (r *ruleRun) azureTokenPlaces() {
	e := r.e
	token := e.RequestFacts[agentruntime.FactTokenID]
	if token == "" || e.PrincipalType != "ServicePrincipal" || r.x.VendorApp || e.ErrorCode == "401" {
		return
	}
	net, fam := NetworkOf(e.SourceIP), UAFamily(e.UserAgent)
	if a, err := netip.ParseAddr(strings.TrimSpace(e.SourceIP)); err != nil || a.IsPrivate() || net == "" || fam == "" {
		return
	}
	other := r.twoPlaces(TokenWindow+truncate(token, 200), net, fam, false)
	if other == nil {
		return
	}
	n, f, _ := strings.Cut(other.K, " ")
	r.cite(RSessionPlaces, *other, entryOf(e, r.at, ""))
	r.add(RSessionPlaces, SeverityMedium, fmt.Sprintf("%s: Entra token %s used from network %s (IP %s) with client %s, and %ds apart from network %s with client %s (Microsoft Graph)",
		outcomeWord(e), token, net, strings.TrimSpace(e.SourceIP), fam, abs64(other.T-r.at.UnixMilli())/1000, n, f))
}
