package services

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/awsranges"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/tenancy"
)

// What the alert sink knows around one batch (SecOps C4,
// SPEC-authsec-iga-backend §6.4, §6.5): who the principals are when the
// inventory does not hold them, AuthSec's own roles, the connected account,
// the indicator list, AWS's ranges and the workspace chain (credentials
// issued, Cognito sign-ups), and each identity's rule windows.
//
// Every statement runs in a transaction under row-level security for the
// batch's workspace (tenancy.InWorkspace / InWorkspaceRead), except the read
// of the platform-wide indicator feed, which holds no workspace data.

// Subject labels stored on alerts besides the AI labels (271).
const (
	// AgentAlertLabelIdentity: an inventory identity with no AI label.
	AgentAlertLabelIdentity = "identity"
	// AgentAlertLabelUnresolved: a principal the inventory does not hold.
	AgentAlertLabelUnresolved = "unresolved"
)

// agentUnresolvedNS is the namespace of the stable ids of unresolved
// principals (uuid v5 over workspace and principal key).
var agentUnresolvedNS = uuid.MustParse("6f0c4c2a-7d1e-5b9a-9c4e-c4de7ec70001")

// detectStateTTL is how long rule windows and chain rows are kept.
const detectStateTTL = 25 * time.Hour

// unresolvedPrincipalKey is the key an unresolved principal is alerted under
// (§6.5.1: by access key or session) and its display name; ok false for an
// event with no principal at all (an AWS service's own event).
//
// DECISION C4-11: the attribution ARN (the session issuer or the IAM user)
// when the record names one -- the same role from another account, or a
// role not scanned yet, is one subject across its sessions; else the root
// user, the anonymous caller of the account, the access key, the caller's
// ARN, or the caller's account and principal id.
func unresolvedPrincipalKey(e agentruntime.Event) (key, name string, ok bool) {
	a := e.Attribution()
	switch {
	case e.PrincipalType == "AWSService":
		return "", "", false
	case a.ARN != "":
		return "arn:" + a.ARN, a.ARN, true
	case detect.IsAnonymous(e):
		return "anonymous:" + e.AccountID, "anonymous caller (account " + e.AccountID + ")", true
	case e.PrincipalType == "Root":
		acct := e.PrincipalAccountID
		if acct == "" {
			acct = agentruntime.AccountOfARN(e.PrincipalARN)
		}
		return "root:" + acct, "root user of account " + acct, true
	case e.AccessKeyID != "":
		return "key:" + e.AccessKeyID, "access key " + e.AccessKeyID, true
	case e.PrincipalARN != "":
		return "arn:" + e.PrincipalARN, e.PrincipalARN, true
	case e.PrincipalAccountID != "" || e.PrincipalID != "":
		return "account:" + e.PrincipalAccountID + ":" + e.PrincipalID, "principal " + e.PrincipalID + " of account " + e.PrincipalAccountID, true
	}
	return "", "", false
}

// unresolvedSubject is the subject of an unresolved principal: a stable id
// derived from the workspace and the principal key, label "unresolved".
func unresolvedSubject(ws, connector uuid.UUID, key, name string) agentruntime.Subject {
	return agentruntime.Subject{IdentityID: uuid.NewSHA1(agentUnresolvedNS, []byte(ws.String()+"|"+key)),
		ConnectorID: connector, Label: AgentAlertLabelUnresolved, Name: name}
}

// storedSubjectLabel is the subject_label an alert stores: the AI labels as
// they are, "unresolved", and "identity" for any other inventory identity
// (including a possible AI workload, which the title says).
func storedSubjectLabel(label string) string {
	switch label {
	case agentruntime.LabelAIWorkload, agentruntime.LabelSuggestedAgent, agentruntime.LabelAgent, AgentAlertLabelUnresolved:
		return label
	}
	return AgentAlertLabelIdentity
}

// agentDetectEnv is what one batch's evaluation shares.
type agentDetectEnv struct {
	connectorAccount string
	ownRoles         map[string]bool
	indicators       *detect.Indicators
	chain            *detect.Chain
	coverage         map[detect.ID]RuleCoverage
	// L2: the workspace's connected AWS accounts, its automation
	// declarations and its suppressions in force.
	ownAccounts  map[string]bool
	automations  []detect.Automation
	suppressions agentSuppressionSet
}

// isOwn reports whether e was made by one of AuthSec's own roles.
func (env *agentDetectEnv) isOwn(e agentruntime.Event) bool {
	if env == nil || len(env.ownRoles) == 0 {
		return false
	}
	for _, arn := range []string{e.SessionIssuerARN, e.PrincipalARN} {
		if arn != "" && env.ownRoles[strings.ToLower(arn)] {
			return true
		}
	}
	return false
}

// evalContext is the detect context for one subject.
func (env *agentDetectEnv) evalContext(subj agentruntime.Subject, own bool) detect.EvalContext {
	x := detect.EvalContext{AI: AgentAlertLabels[subj.Label], Compute: len(subj.WorkloadIDs) > 0, AuthSecOwn: own,
		Unresolved: subj.Label == AgentAlertLabelUnresolved}
	if env == nil {
		return x
	}
	x.ConnectorAccount, x.Indicators, x.Chain = env.connectorAccount, env.indicators, env.chain
	x.OwnAccounts, x.Automations = env.ownAccounts, env.automations
	if set := awsranges.Current(); set != nil {
		x.Outside = func(ip string) (bool, bool) {
			inside, ok := awsranges.InsideAWSOrPrivate(set, ip)
			return !inside, ok
		}
	}
	return x
}

// loadAgentDetectEnv reads the connected account, AuthSec's own roles and
// the indicator list for ws.
func loadAgentDetectEnv(ctx context.Context, db *gorm.DB, ws, connectorID uuid.UUID, now time.Time) (*agentDetectEnv, error) {
	env := &agentDetectEnv{ownRoles: map[string]bool{}, ownAccounts: map[string]bool{}}
	var feed []agentIndicatorRow
	err := tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		if connectorID != uuid.Nil {
			var accts []string
			if err := tx.Raw(`SELECT scope_id FROM cloud_connector WHERE workspace_id = ? AND id = ? AND provider = 'aws'`,
				ws, connectorID).Scan(&accts).Error; err != nil {
				return err
			}
			if len(accts) == 1 {
				env.connectorAccount = accts[0]
			}
		}
		// AuthSec's own roles: the discovery role of every AWS connector, the
		// enforcement and self-test roles, the remediation role.
		var arns []string
		if err := tx.Raw(`SELECT attrs->>'role_arn' FROM cloud_connector WHERE workspace_id = ? AND provider = 'aws'
		                    AND COALESCE(attrs->>'role_arn', '') <> ''
		                  UNION SELECT role_arn FROM cloud_enforcement_binding WHERE workspace_id = ? AND role_arn <> ''
		                  UNION SELECT selftest_role_arn FROM cloud_enforcement_binding WHERE workspace_id = ? AND selftest_role_arn <> ''
		                  UNION SELECT role_arn FROM cloud_remediation_binding WHERE workspace_id = ? AND role_arn <> ''`,
			ws, ws, ws, ws).Scan(&arns).Error; err != nil {
			return err
		}
		for _, a := range arns {
			env.ownRoles[strings.ToLower(strings.TrimSpace(a))] = true
		}
		// L2: every connected AWS account of the workspace is its own for
		// R-XACCOUNT.
		var accts []string
		if err := tx.Raw(`SELECT scope_id FROM cloud_connector WHERE workspace_id = ? AND provider = 'aws' AND scope_id <> ''`,
			ws).Scan(&accts).Error; err != nil {
			return err
		}
		for _, a := range accts {
			env.ownAccounts[strings.TrimSpace(a)] = true
		}
		var err error
		if env.automations, err = loadAgentAutomations(tx, ws); err != nil {
			return err
		}
		env.suppressions, err = loadAgentSuppressions(tx, ws, now)
		return err
	})
	if err != nil {
		return nil, err
	}
	feed, _, err = readIndicatorFeed(ctx, db, now)
	if err != nil {
		return nil, err
	}
	list := make([]detect.Indicator, 0, len(feed))
	for _, f := range feed {
		list = append(list, detect.Indicator{Kind: f.Kind, Value: f.Value, Source: f.Source})
	}
	env.indicators = detect.NewIndicators(list)
	return env, nil
}

/* ------------------------------------------------------------------------- */
/*                               Indicator feed                               */
/* ------------------------------------------------------------------------- */

type agentIndicatorRow struct {
	ID          uuid.UUID `json:"id" gorm:"column:id"`
	Kind        string    `json:"kind" gorm:"column:kind"`
	Value       string    `json:"value" gorm:"column:value"`
	Source      string    `json:"source" gorm:"column:source"`
	PublishedAt time.Time `json:"published_at" gorm:"column:published_at"`
	MaxAgeDays  int       `json:"max_age_days" gorm:"column:max_age_days"`
	Stale       bool      `json:"stale" gorm:"-"`
}

// AgentIndicator is one effective R-INDICATOR entry as the API lists it.
type AgentIndicator = agentIndicatorRow

// readIndicatorFeed is the live (not retired) indicator feed and whether
// every entry is past its stated age (the rule is then degraded).
func readIndicatorFeed(ctx context.Context, db *gorm.DB, now time.Time) ([]agentIndicatorRow, bool, error) {
	var rows []agentIndicatorRow
	// TENANT-EXEMPT: agent_indicator_feed is platform-wide threat data (published attacker user agents and IPs), not a workspace's rows; it has no workspace_id.
	if err := db.WithContext(ctx).Raw(`SELECT id, kind, value, source, published_at, max_age_days FROM agent_indicator_feed
	                                    WHERE retired_at IS NULL ORDER BY kind, value`).Scan(&rows).Error; err != nil {
		return nil, false, err
	}
	allStale := len(rows) > 0
	for i := range rows {
		rows[i].Stale = now.Sub(rows[i].PublishedAt) > time.Duration(rows[i].MaxAgeDays)*24*time.Hour
		if !rows[i].Stale {
			allStale = false
		}
	}
	if rows == nil {
		rows = []agentIndicatorRow{}
	}
	return rows, allStale, nil
}

// ListAgentIndicators is GET /agent-runtime/indicators: the live feed with
// each entry's staleness.
func ListAgentIndicators(ctx context.Context, db *gorm.DB) ([]AgentIndicator, error) {
	rows, _, err := readIndicatorFeed(ctx, db, time.Now().UTC())
	return rows, err
}

/* ------------------------------------------------------------------------- */
/*                                  The chain                                 */
/* ------------------------------------------------------------------------- */

type chainIssued struct {
	At        time.Time `json:"at"`
	Issuer    string    `json:"issuer"`
	Via       string    `json:"via"`
	IssueIP   string    `json:"ip,omitempty"`
	IssueUA   string    `json:"ua,omitempty"`
	IssuerIPs []string  `json:"issuer_ips,omitempty"`
	IssuerUAs []string  `json:"issuer_uas,omitempty"`
	// Cognito issuance: the identity id and the user pools its logins named.
	CognitoIdentity string   `json:"cognito_identity,omitempty"`
	UserPools       []string `json:"user_pools,omitempty"`
}

// chainSignUp is one successful SignUp (L2-6: keyed by its user pool).
type chainSignUp struct {
	At      time.Time `json:"at"`
	Account string    `json:"account"`
	Pool    string    `json:"pool,omitempty"`
}

// chainCognitoID is the first sighting of a Cognito identity id (kind
// 'cognito_id', kept cognitoIDTTL so an existing user is not taken for a
// new one).
type chainCognitoID struct {
	FirstSeen    time.Time `json:"first_seen"`
	IdentityPool string    `json:"identity_pool,omitempty"`
	UserPools    []string  `json:"user_pools,omitempty"`
}

// cognitoIDTTL is how long a Cognito identity's first sighting is kept.
const cognitoIDTTL = 30 * 24 * time.Hour

func splitPools(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

type detectStateRow struct {
	ScopeID uuid.UUID
	Kind    string
	Key     string
	State   json.RawMessage
}

// recordAgentChain writes the batch's credential issuances (with their
// issuer's known places) and Cognito sign-ups into the workspace chain, then
// loads the chain entries this batch's calls may need: the issuances of the
// keys it uses and the sign-ups of its accounts. Rows are inserted ON
// CONFLICT DO NOTHING (the first delivery of an issuance wins), so poll and
// stream deliveries of the same events change nothing.
//
// L2-6: Cognito sign-ups are keyed by their user pool (a sign-up whose
// record names no pool cannot be linked and is not recorded), and every
// cognito-identity call that names an identity id records the identity's
// first sighting with its pools (kind 'cognito_id'). Calls with no principal
// (Cognito's unauthenticated APIs) arrive as targets without a subject: they
// feed the chain only.
func recordAgentChain(ctx context.Context, db *gorm.DB, ws uuid.UUID, targets []agentAlertTarget, now time.Time) (*detect.Chain, error) {
	chain := detect.NewChain()
	keys := map[string]bool{}
	err := tenancy.InWorkspace(ctx, db, ws, func(tx *gorm.DB) error {
		for _, t := range targets {
			var places struct {
				ips, uas map[string]bool
				loaded   bool
			}
			for _, e := range t.events {
				if e.AccessKeyID != "" {
					keys[e.AccessKeyID] = true
				}
				if detect.IsCognitoSignUp(e) {
					if pool := e.RequestFacts[agentruntime.FactUserPoolID]; pool != "" {
						st, _ := json.Marshal(chainSignUp{At: e.EventTime.UTC(), Account: e.AccountID, Pool: pool})
						if err := upsertDetectState(tx, ws, uuid.Nil, "signup", pool+"|"+e.EventID, st, now, true); err != nil {
							return err
						}
					}
					continue
				}
				if e.EventSource == "cognito-identity.amazonaws.com" && e.ErrorCode == "" {
					if id := e.RequestFacts[agentruntime.FactCognitoIdentityID]; id != "" {
						st, _ := json.Marshal(chainCognitoID{FirstSeen: e.EventTime.UTC(), IdentityPool: e.RequestFacts[agentruntime.FactIdentityPoolID],
							UserPools: splitPools(e.RequestFacts[agentruntime.FactCognitoLoginPools])})
						if err := upsertDetectStateTTL(tx, ws, uuid.Nil, "cognito_id", id, st, now, true, cognitoIDTTL); err != nil {
							return err
						}
					}
				}
				via, ok := detect.IsIssuance(e)
				if !ok || e.InvokedBy != "" || t.own {
					continue
				}
				if !places.loaded {
					places.ips, places.uas, places.loaded = map[string]bool{}, map[string]bool{}, true
					var rows []struct{ Kind, Key string }
					if err := tx.Raw(`SELECT kind, key FROM agent_alert_baseline WHERE workspace_id = ? AND identity_id = ?
					                    AND kind IN ('ip_any', 'ua') ORDER BY last_seen DESC LIMIT 200`, ws, t.subj.IdentityID).
						Scan(&rows).Error; err != nil {
						return err
					}
					for _, r := range rows {
						if r.Kind == detect.KindIPAny {
							places.ips[r.Key] = true
						} else {
							places.uas[r.Key] = true
						}
					}
				}
				c := chainIssued{At: e.EventTime.UTC(), Issuer: issuerName(e), Via: via, IssueIP: strings.TrimSpace(e.SourceIP),
					IssueUA: detect.UAFamily(e.UserAgent)}
				if via == "cognito" {
					c.CognitoIdentity = e.RequestFacts[agentruntime.FactCognitoIdentityID]
					c.UserPools = splitPools(e.RequestFacts[agentruntime.FactCognitoLoginPools])
				}
				for ip := range places.ips {
					c.IssuerIPs = append(c.IssuerIPs, ip)
				}
				for ua := range places.uas {
					c.IssuerUAs = append(c.IssuerUAs, ua)
				}
				st, _ := json.Marshal(c)
				if err := upsertDetectState(tx, ws, uuid.Nil, "issued", e.RequestFacts[agentruntime.FactIssuedKeyID], st, now, true); err != nil {
					return err
				}
			}
		}
		if len(keys) == 0 {
			return nil
		}
		var rows []detectStateRow
		var keyList []string
		for k := range keys {
			keyList = append(keyList, k)
		}
		if err := tx.Raw(`SELECT scope_id, kind, key, state FROM agent_detect_state
		                   WHERE workspace_id = ? AND scope_id = ? AND expires_at > ? AND kind = 'issued' AND key = ANY(?)`,
			ws, uuid.Nil, now, pq.StringArray(keyList)).Scan(&rows).Error; err != nil {
			return err
		}
		// The Cognito identities those keys were issued for, then the
		// sign-ups of their user pools.
		ids, pools := map[string]bool{}, map[string]bool{}
		for _, r := range rows {
			var c chainIssued
			if json.Unmarshal(r.State, &c) == nil && c.Via == "cognito" && c.CognitoIdentity != "" {
				ids[c.CognitoIdentity] = true
				for _, p := range c.UserPools {
					pools[p] = true
				}
			}
		}
		if len(ids) > 0 {
			var idList []string
			for id := range ids {
				idList = append(idList, id)
			}
			var idRows []detectStateRow
			if err := tx.Raw(`SELECT scope_id, kind, key, state FROM agent_detect_state
			                   WHERE workspace_id = ? AND scope_id = ? AND expires_at > ? AND kind = 'cognito_id' AND key = ANY(?)`,
				ws, uuid.Nil, now, pq.StringArray(idList)).Scan(&idRows).Error; err != nil {
				return err
			}
			for _, r := range idRows {
				var c chainCognitoID
				if json.Unmarshal(r.State, &c) == nil {
					for _, p := range c.UserPools {
						pools[p] = true
					}
				}
			}
			rows = append(rows, idRows...)
		}
		if len(pools) > 0 {
			var poolList []string
			for p := range pools {
				poolList = append(poolList, strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(p)+"|%")
			}
			var suRows []detectStateRow
			if err := tx.Raw(`SELECT scope_id, kind, key, state FROM agent_detect_state
			                   WHERE workspace_id = ? AND scope_id = ? AND expires_at > ? AND kind = 'signup' AND key LIKE ANY(?)`,
				ws, uuid.Nil, now, pq.StringArray(poolList)).Scan(&suRows).Error; err != nil {
				return err
			}
			rows = append(rows, suRows...)
		}
		for _, r := range rows {
			switch r.Kind {
			case "issued":
				var c chainIssued
				if json.Unmarshal(r.State, &c) != nil {
					continue
				}
				is := detect.Issued{At: c.At, Issuer: c.Issuer, Via: c.Via, IssueIP: c.IssueIP, IssueUA: c.IssueUA,
					IssuerIPs: map[string]bool{}, IssuerUAs: map[string]bool{}, CognitoIdentity: c.CognitoIdentity, UserPools: c.UserPools}
				for _, ip := range c.IssuerIPs {
					is.IssuerIPs[ip] = true
				}
				for _, ua := range c.IssuerUAs {
					is.IssuerUAs[ua] = true
				}
				chain.Issued[r.Key] = is
			case "signup":
				// Rows written before L2 are keyed by account and name no
				// pool: they link nothing (and expire within 25 hours).
				var c chainSignUp
				if json.Unmarshal(r.State, &c) == nil && c.Pool != "" {
					chain.SignUps[c.Pool] = append(chain.SignUps[c.Pool], c.At)
				}
			case "cognito_id":
				var c chainCognitoID
				if json.Unmarshal(r.State, &c) == nil {
					chain.CognitoIDs[r.Key] = detect.CognitoIdentity{FirstSeen: c.FirstSeen, IdentityPool: c.IdentityPool, UserPools: c.UserPools}
				}
			}
		}
		return nil
	})
	return chain, err
}

// issuerName is the issuing principal as an alert names it.
func issuerName(e agentruntime.Event) string {
	if a := e.Attribution(); a.ARN != "" {
		return a.ARN
	}
	if e.PrincipalARN != "" {
		return e.PrincipalARN
	}
	return "access key " + e.AccessKeyID
}

// upsertDetectState writes one agent_detect_state row; keepFirst leaves an
// existing row unchanged (chain rows), else the state is replaced.
func upsertDetectState(tx *gorm.DB, ws, scope uuid.UUID, kind, key string, state json.RawMessage, now time.Time, keepFirst bool) error {
	return upsertDetectStateTTL(tx, ws, scope, kind, key, state, now, keepFirst, detectStateTTL)
}

// upsertDetectStateTTL is upsertDetectState with the row's own lifetime.
func upsertDetectStateTTL(tx *gorm.DB, ws, scope uuid.UUID, kind, key string, state json.RawMessage, now time.Time, keepFirst bool,
	ttl time.Duration) error {
	if key == "" {
		return nil
	}
	conflict := `DO UPDATE SET state = EXCLUDED.state, updated_at = EXCLUDED.updated_at, expires_at = EXCLUDED.expires_at`
	if keepFirst {
		conflict = `DO NOTHING`
	}
	return tx.Exec(`INSERT INTO agent_detect_state (workspace_id, scope_id, kind, key, state, updated_at, expires_at)
	                VALUES (?, ?, ?, ?, ?::jsonb, ?, ?)
	                ON CONFLICT (workspace_id, scope_id, kind, key) `+conflict,
		ws, scope, kind, truncate(key, 2600), string(state), now, now.Add(ttl)).Error
}

// loadAgentDetectWindows installs the identity's live rule windows into b.
func loadAgentDetectWindows(tx *gorm.DB, ws, identity uuid.UUID, b *detect.Baseline, now time.Time) error {
	var rows []detectStateRow
	if err := tx.Raw(`SELECT scope_id, kind, key, state FROM agent_detect_state
	                   WHERE workspace_id = ? AND scope_id = ? AND kind = 'window' AND expires_at > ?`,
		ws, identity, now).Scan(&rows).Error; err != nil {
		return err
	}
	for _, r := range rows {
		var w detect.Window
		if json.Unmarshal(r.State, &w) == nil {
			b.LoadWindow(r.Key, &w)
		}
	}
	return nil
}

// saveAgentDetectWindows persists the windows the evaluation changed.
func saveAgentDetectWindows(tx *gorm.DB, ws, identity uuid.UUID, b *detect.Baseline, now time.Time) error {
	for key, w := range b.DirtyWindows() {
		w.Prune(now, 24*time.Hour)
		st, err := json.Marshal(w)
		if err != nil {
			return err
		}
		if len(st) > 15000 {
			// A window that grew past the row's bound keeps its scalar state
			// and restarts its sets (never fails the batch).
			*w = detect.Window{ListAt: w.ListAt, ModelAt: w.ModelAt, First: w.First, Rhythm: w.Rhythm, Fired: w.Fired}
			if st, err = json.Marshal(w); err != nil {
				return err
			}
		}
		if err := upsertDetectState(tx, ws, identity, "window", key, st, now, false); err != nil {
			return err
		}
	}
	return nil
}
