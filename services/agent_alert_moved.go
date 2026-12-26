package services

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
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

// uaVersion is a client's kernel version, which differs between AWS's hosts.
var uaVersion = regexp.MustCompile(`\bos/([A-Za-z]+)#\S+`)

// agentAlertMovedKey is the fingerprint of a D8 finding whose only news is
// another AWS address; "" for any other, which stands alone.
func agentAlertMovedKey(h agentAlertHit) string {
	e := h.e
	ip, client := strings.TrimSpace(e.SourceIP), strings.TrimSpace(agentruntime.RedactFree(e.UserAgent))
	if h.f.Detail != "model call from new source IP "+ip || client == "" || e.PrincipalType != "AssumedRole" ||
		e.SessionIssuerARN == "" || e.SessionName == "" || e.Attribution().How != agentruntime.AttributionSessionIssuer {
		return ""
	}
	from := awsranges.Current().RegionOf(ip)
	if from == "" {
		return ""
	}
	session := e.SessionName
	if ecsTaskIDPattern.MatchString(session) {
		session = "ecs-task" // ECS names each task's session after the task
	}
	sum := sha256.Sum256([]byte(strings.Join([]string{"moved/1", e.EventSource, e.EventName, e.RequestFacts[agentruntime.FactModelID],
		e.Region, from, e.SessionIssuerARN, session, uaVersion.ReplaceAllString(client, "os/$1")}, "\n")))
	return hex.EncodeToString(sum[:])
}
