package services

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// AS-458: an administrator role opened by signing in through an identity
// provider (SAML, web identity) raises D7 the first time that caller opens it.
//
// Such a caller has no AWS identity to learn, and the name AWS records for it
// may be new on every sign-in: a transient SAML name id, a Git branch or
// commit in a CI token, one id per app user of a Cognito identity pool. So who
// has opened a role is kept on the role (agent_alert_baseline kind
// 'opened_by'), under the part of the name that stays: the person, the
// repository, the service account, the identity pool.
//
// Only administrator roles are looked at (adminRoles, the last scan's
// inventory). There is no learning period: AuthSec can't tell a caller's first
// day from its first sign-in. What happened before AuthSec watched the account
// is learned and raises nothing.

const (
	baselineOpenedBy = "opened_by"
	// federatedNewCallersPerDay is how many new callers of one provider may
	// raise the alert for one role within a day (people have no limit). It
	// bounds a provider whose tokens name every run differently in a way
	// AuthSec doesn't know. A caller over it isn't learned either, so it alerts
	// when it next opens the role on a quieter day.
	federatedNewCallersPerDay = agentAlertDailyCap
)

// federatedOpenersGate: without 558 these sign-ins raise nothing, and every
// other alert works as before.
var federatedOpenersGate = &agentSchemaGate{head: "558", relations: []string{"agent_alert_baseline"},
	checks: [][3]string{{"agent_alert_baseline", "agent_alert_baseline_kind_chk", baselineOpenedBy}}}

// federatedCaller is who signed in through an identity provider, by the part
// of the name that is the same next time.
type federatedCaller struct {
	Provider string // the provider and the audience, as AWS writes them before the name
	Name     string // "" when the provider is all that stays the same
	Person   bool
}

// key is what the role's history keeps. An opaque name id can read like a
// secret, and redacted ones all look alike: such a name is kept as its hash,
// which tells people apart without storing it.
func (c federatedCaller) key() string {
	if agentruntime.RedactFree(c.Name) != c.Name || len(c.Provider)+len(c.Name) > 512 {
		return fmt.Sprintf("%ssha256:%x", c.Provider, sha256.Sum256([]byte(c.Name)))
	}
	return c.Provider + c.Name
}

// federatedCallerOf is the caller of a successful AssumeRoleWithSAML or
// AssumeRoleWithWebIdentity; ok false for any other call.
func federatedCallerOf(e agentruntime.Event) (c federatedCaller, ok bool) {
	if e.EventSource != "sts.amazonaws.com" || e.ErrorCode != "" {
		return c, false
	}
	// principalId is "<provider>:<audience, web identity only>:<userName>".
	provider, _ := strings.CutSuffix(e.PrincipalID, e.UserName)
	c.Provider = truncate(provider, 400)
	switch e.EventName {
	case "AssumeRoleWithSAML":
		c.Person, c.Name = true, federatedPerson(e)
	case "AssumeRoleWithWebIdentity":
		// Every app user of a Cognito identity pool is one more name.
		if !strings.HasPrefix(c.Provider, "cognito-identity.amazonaws.com:") {
			c.Name = federatedSubject(e.UserName)
		}
	default:
		return c, false
	}
	return c, c.Provider+c.Name != ""
}

// federatedPerson is the name of the person behind a SAML sign-in: the name
// id, or the session name their identity provider set when the name id is
// made up for one sign-in.
func federatedPerson(e agentruntime.Event) string {
	session := e.RequestFacts[agentruntime.FactRoleSessionName]
	if e.RequestFacts[agentruntime.FactSAMLSubjectType] == "transient" && session != "" && !strings.Contains(session, agentruntime.Redacted) {
		return session
	}
	return e.UserName
}

// federatedSubject is a token's subject without what a CI provider changes
// from run to run (branch, tag, environment, commit, step).
func federatedSubject(sub string) string {
	if rest, ok := strings.CutPrefix(sub, "repo:"); ok { // GitHub Actions: repo:<owner>/<repository>:...
		repository, _, _ := strings.Cut(rest, ":")
		return "repo:" + repository
	}
	for _, sep := range []string{":ref_type:", ":ref:"} { // GitLab, Buildkite
		sub, _, _ = strings.Cut(sub, sep)
	}
	return sub
}

// federatedAdminOpenings is EvalContext.FederatedAdmin for events, in the
// identity's transaction: nil (and no statement) when none signs in through an
// identity provider. It records who opened which administrator role.
func federatedAdminOpenings(tx *gorm.DB, ws uuid.UUID, env *agentDetectEnv, events []agentruntime.Event) (func(agentruntime.Event) bool, error) {
	seen := map[string]bool{}
	var arns []string
	for _, e := range events {
		if role := federatedRole(e); role != "" && !seen[role] {
			seen[role] = true
			arns = append(arns, role)
		}
	}
	if len(arns) == 0 {
		return nil, nil
	}
	admins, err := adminRoles(tx, ws, arns)
	if err != nil || len(admins) == 0 {
		return nil, err
	}
	first := map[string]bool{}
	for _, e := range events {
		role, ok := admins[federatedRole(e)]
		if !ok {
			continue
		}
		c, _ := federatedCallerOf(e)
		isNew, err := recordFederatedOpening(tx, ws, role, c, e.EventTime.UTC())
		if err != nil {
			return nil, err
		}
		first[e.EventID] = isNew && !env.historical(e)
	}
	return func(e agentruntime.Event) bool { return first[e.EventID] }, nil
}

// federatedRole is the role a sign-in through an identity provider opened ("" for
// any other call).
func federatedRole(e agentruntime.Event) string {
	if _, ok := federatedCallerOf(e); !ok {
		return ""
	}
	return strings.TrimSpace(e.RequestFacts[agentruntime.FactRoleARN])
}

// recordFederatedOpening reports whether c had not opened role before, and
// records it. Two deliveries at once: one of them is the first.
func recordFederatedOpening(tx *gorm.DB, ws, role uuid.UUID, c federatedCaller, at time.Time) (bool, error) {
	res := tx.Exec(`INSERT INTO agent_alert_baseline (workspace_id, identity_id, kind, key, first_seen, last_seen, count)
	                SELECT ?::uuid, ?::uuid, ?, ?, ?::timestamptz, ?::timestamptz, 1
	                 WHERE ? OR (SELECT count(*) FROM agent_alert_baseline
	                              WHERE workspace_id = ? AND identity_id = ? AND kind = ? AND starts_with(key, ?)
	                                AND first_seen > ? AND first_seen < ?) < ?
	                ON CONFLICT (workspace_id, identity_id, kind, key) DO NOTHING`,
		ws, role, baselineOpenedBy, c.key(), at, at,
		c.Person, ws, role, baselineOpenedBy, c.Provider, at.Add(-24*time.Hour), at.Add(24*time.Hour), federatedNewCallersPerDay)
	return res.RowsAffected == 1, res.Error
}
