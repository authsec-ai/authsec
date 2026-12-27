package services

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"slices"
	"strings"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/awsranges"
)

// One alert for a caller that only moved within AWS (AS-438).
//
// D8 finds a model call from an address the identity never used. A Lambda
// function or an ECS task gets a public address from AWS's pool, another one on
// most runs, so each run was a new alert and a new case.
//
// Such a call extends the caller's open D8 alert when nothing but the address is
// new: the same role, the session its runtime names, the same call to the same
// model in the same region, the same client, from AWS's own ranges in the same
// region as before. Nothing is hidden: the first one still alerts, each address
// and call is kept on the alert, and a resolved alert is never extended. An
// address outside AWS or in another AWS region, a new region called, another
// client (a copied credential used from a shell or a script names its own),
// session or model opens its own alert.
//
// The role may be shared: this says the calls are alike, and never which
// workload made them.

var (
	// uaVersion is a client's kernel version, which differs between AWS's hosts.
	uaVersion = regexp.MustCompile(`\bos/([A-Za-z]+)#\S+`)
	// uaFeatures is the AWS SDKs' list of features in use. botocore writes it
	// from a set, so one function's runs order it differently.
	uaFeatures = regexp.MustCompile(`(^|\s)m/([A-Za-z0-9+,-]+)`)
)

// agentAlertClient is the user agent without what changes between runs of one
// program: the order of its feature list. "" when none was sent. Another
// version, runtime or feature is another client.
func agentAlertClient(userAgent string) string {
	return uaFeatures.ReplaceAllStringFunc(strings.TrimSpace(agentruntime.RedactFree(userAgent)), func(m string) string {
		at := strings.Index(m, "m/") + len("m/")
		features := strings.Split(m[at:], ",")
		slices.Sort(features)
		return m[:at] + strings.Join(features, ",")
	})
}

// agentAlertMovedKey is the fingerprint of a D8 finding whose only news is
// another AWS address; "" for any other, which stands alone.
func agentAlertMovedKey(h agentAlertHit) string {
	caller := agentAlertCaller(h.e)
	if caller == "" || h.f.Detail != "model call from new source IP "+strings.TrimSpace(h.e.SourceIP) {
		return ""
	}
	return agentAlertKeyOf("moved/1", h.e.EventSource, h.e.EventName, h.e.RequestFacts[agentruntime.FactModelID], caller)
}

// agentAlertSharedRunKey is the fingerprint of one call on one target by a
// function or task that shares its role with others (AS-445); "" for any other.
//
// Each run of a scheduled function is a new credential, so on a shared role
// each run's secret read was a new High alert and case, six a day (the cap) for
// as long as it ran. Such a run extends the alert of the runs exactly like it:
// the same role and session name (one of the role's own workloads), the same
// call on the same target, the same client, from AWS's own ranges in the same
// region. A copied credential used from outside AWS, from another AWS region or
// by another client opens its own alert, and so does another target or another
// function. The run's key is not added to the alert (C5-1): its evidence names it.
func agentAlertSharedRunKey(h agentAlertHit) string {
	caller, target := agentAlertCaller(h.e), agentAlertTargetFacts(h.e)
	if !h.sharedRun || !agentAlertRecurring[h.f.Detection] || caller == "" || target == "" {
		return ""
	}
	return agentAlertKeyOf("shared_run/1", string(h.f.Detection), h.e.EventSource, h.e.EventName, target, caller)
}

// agentAlertCaller is who made a call from inside AWS, as far as the record
// says: the region called and the address's own, the role, the session its
// runtime names and the client. "" when any of them is unknown.
func agentAlertCaller(e agentruntime.Event) string {
	client := agentAlertClient(e.UserAgent)
	from := awsranges.Current().RegionOf(strings.TrimSpace(e.SourceIP))
	if client == "" || from == "" || e.PrincipalType != "AssumedRole" || e.SessionIssuerARN == "" || e.SessionName == "" ||
		e.Attribution().How != agentruntime.AttributionSessionIssuer {
		return ""
	}
	session := e.SessionName
	if ecsTaskIDPattern.MatchString(session) {
		session = "ecs-task" // ECS names each task's session after the task
	}
	return strings.Join([]string{e.Region, from, e.SessionIssuerARN, session, uaVersion.ReplaceAllString(client, "os/$1")}, "\n")
}

func agentAlertKeyOf(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:])
}
