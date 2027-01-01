package agentruntime

import (
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

// The evidence record (SPEC-authsec-iga-backend §5.1): ONE allowlisted
// shape that every producer -- the event stream, the CloudTrail poll, the
// trail-bucket backfill, the Azure and Kubernetes collectors -- stores in
// agent_evidence_event.body, and that exports return. It is built from the
// normalised Event, redacted, then hashed: raw_hash is sha256 over the
// record's canonical JSON (Canonical, canonical.go), never over the raw
// CloudTrail record. The stored body is that canonical JSON; jsonb reorders
// its keys, and CanonicalJSON of the body read back (or exported) restores
// the hashed bytes.
// No requestParameters or responseElements blob, no error message (it can
// echo input), no free text beyond the redacted fields below.

// EvidenceRecordVersion is the record's version (body.v and
// agent_evidence_event.record_version). 3: the allowlisted record, hashed
// over its canonical JSON (SecOps N2). 2: the same record, hashed over Go's
// encoding of the struct (written before N2; still verifiable,
// VerifyRecordHashVersion). 1: written before the contract (migration 270),
// the older shape and a hash over the raw record.
const EvidenceRecordVersion = 3

// Provenance is where a record came from.
type Provenance struct {
	Producer    string `json:"producer"` // Delivery kind: aws_stream, cloudtrail_poll, trail_backfill, ...
	ConnectorID string `json:"connector_id,omitempty"`
	ReceivedAt  string `json:"received_at"` // RFC3339Nano, UTC
	SkewMS      int64  `json:"skew_ms"`     // received_at - event_time
}

// EvidenceRecord is the stored and exported evidence record.
type EvidenceRecord struct {
	V                  int    `json:"v"`
	Provider           string `json:"provider"`
	EventID            string `json:"event_id"`
	EventTime          string `json:"event_time"`
	EventSource        string `json:"event_source"`
	EventName          string `json:"event_name"`
	EventType          string `json:"event_type,omitempty"`
	EventCategory      string `json:"event_category,omitempty"` // Management | Data (coverage C2 reads it)
	ReadOnly           *bool  `json:"read_only,omitempty"`
	Outcome            string `json:"outcome"`
	ErrorCode          string `json:"error_code,omitempty"`
	PrincipalType      string `json:"principal_type,omitempty"`
	PrincipalARN       string `json:"principal_arn,omitempty"`
	PrincipalAccountID string `json:"principal_account_id,omitempty"`
	// PrincipalID is the unique id (AIDA... or AROA..., without the session)
	// of a caller in another account, whom AWS names by nothing else but the
	// account. Absent for every other caller, and on records written before
	// it was kept (AS-422).
	PrincipalID      string            `json:"principal_id,omitempty"`
	AccessKeyID      string            `json:"access_key_id,omitempty"`
	SessionIssuer    string            `json:"session_issuer,omitempty"`
	SessionName      string            `json:"session_name,omitempty"`
	SessionCreatedAt string            `json:"session_created_at,omitempty"`
	InvokedBy        string            `json:"invoked_by,omitempty"`
	SourceIP         string            `json:"source_ip,omitempty"`
	UserAgent        string            `json:"user_agent,omitempty"`
	AccountID        string            `json:"account_id,omitempty"`
	Region           string            `json:"region,omitempty"`
	Facts            map[string]string `json:"facts,omitempty"`
	Resources        []string          `json:"resources,omitempty"`
	// Target, TargetBasis, TargetReason: the operation's one target and its
	// provenance (target.go, tracking/1). Absent on records written before
	// they were kept, and for operations whose target is not recovered.
	Target       string     `json:"target,omitempty"`
	TargetBasis  string     `json:"target_basis,omitempty"`
	TargetReason string     `json:"target_reason,omitempty"`
	Provenance   Provenance `json:"provenance"`

	// FromConsole: the call was signed with an AWS console sign-in's
	// credentials (userIdentity.sessionCredentialFromConsole): a person.
	// Absent (false) on records written before it was kept.
	FromConsole bool `json:"from_console,omitempty"`

	// SourceIdentity is the session's sourceIdentity (set by whoever opened
	// the role session, kept through role chaining, never changed by the
	// holder): tracking reads it to tie an event to the AuthSec broker session
	// that set it (services/agent_tracking_link.go). Absent on records written
	// before it was kept.
	SourceIdentity string `json:"source_identity,omitempty"`
}

// recordFacts is the allowlist of fact keys a record keeps.
var recordFacts = map[string]bool{
	FactModelID: true, FactSecretID: true, FactParameter: true, FactRoleARN: true, FactRoleName: true,
	FactUserName: true, FactPolicyARN: true, FactPolicyName: true, FactTrailName: true, FactKeyID: true, FactFunction: true,
	FactBucket: true, FactWithDecryption: true, FactSecretContext: true,
	FactQueryClass: true, FactLimit: true, FactLogGroup: true, FactObjectKey: true, FactUserPoolID: true,
	FactClientID: true, FactIdentityPoolID: true, FactCognitoIdentityID: true, FactCognitoLogins: true,
	FactCognitoLoginPools: true,
	FactTargetAccount:     true, FactRoleSessionName: true, FactPassedRole: true, FactInstanceProfile: true,
	FactLambdaChange: true, FactIssuedKeyID: true, FactSharedAccounts: true, FactLoggingEffect: true,
	// Collectors' facts (Azure, Kubernetes).
	FactNamespace: true, FactImpersonatedUser: true, FactCorrelationID: true, FactAppID: true,
	FactCredentialID: true, FactTokenID: true, FactAccessChange: true,
}

// freeTextFacts are facts the caller chose: redacted as free text.
var freeTextFacts = map[string]bool{FactObjectKey: true, FactLogGroup: true, FactRoleSessionName: true,
	FactImpersonatedUser: true, FactParameter: true, FactSecretID: true, FactPolicyName: true}

const (
	recordString = 512
	recordItems  = 20
)

func clipRecord(s string) string { return truncate(s, recordString) }

// EventOutcome is "denied" (an authorization refusal), "error" (another
// error) or "success".
func EventOutcome(e Event) string {
	switch {
	case e.AuthorizationDenied:
		return "denied"
	case e.ErrorCode != "":
		return "error"
	}
	return "success"
}

// NewEvidenceRecord builds the redacted record of e as delivered by producer
// for connector at receivedAt.
func NewEvidenceRecord(e Event, producer string, connector uuid.UUID, receivedAt time.Time) EvidenceRecord {
	at := e.EventTime.UTC()
	if at.IsZero() {
		at = receivedAt.UTC()
	}
	r := EvidenceRecord{
		V: EvidenceRecordVersion, Provider: e.ProviderOf(), EventID: clipRecord(e.EventID),
		EventTime: at.Format(time.RFC3339Nano), EventSource: clipRecord(RedactMarkers(e.EventSource)),
		EventName: clipRecord(RedactMarkers(e.EventName)), EventType: clipRecord(e.EventType), EventCategory: clipRecord(e.EventCategory), ReadOnly: e.ReadOnly,
		Outcome: EventOutcome(e), ErrorCode: clipRecord(RedactMarkers(e.ErrorCode)),
		PrincipalType: clipRecord(e.PrincipalType), PrincipalARN: clipRecord(RedactPrincipalARN(e.PrincipalARN)),
		PrincipalAccountID: clipRecord(e.PrincipalAccountID), AccessKeyID: clipRecord(RedactMarkers(e.AccessKeyID)),
		SessionIssuer: clipRecord(RedactMarkers(e.SessionIssuerARN)), SessionName: clipRecord(RedactFree(e.SessionName)),
		InvokedBy: clipRecord(RedactMarkers(e.InvokedBy)), FromConsole: e.FromConsole, SourceIP: clipRecord(RedactFree(e.SourceIP)),
		UserAgent: clipRecord(RedactFree(e.UserAgent)), AccountID: clipRecord(e.AccountID), Region: clipRecord(e.Region),
		Provenance: Provenance{Producer: producer, ReceivedAt: receivedAt.UTC().Format(time.RFC3339Nano),
			SkewMS: receivedAt.Sub(at).Milliseconds()},
	}
	if connector != uuid.Nil {
		r.Provenance.ConnectorID = connector.String()
	}
	r.SourceIdentity = clipRecord(RedactMarkers(e.SourceIdentity))
	if e.PrincipalType == "AWSAccount" {
		id, _, _ := strings.Cut(e.PrincipalID, ":")
		r.PrincipalID = clipRecord(RedactMarkers(id))
	}
	if e.SessionCreatedAt != nil {
		r.SessionCreatedAt = e.SessionCreatedAt.UTC().Format(time.RFC3339)
	}
	for k, v := range e.RequestFacts {
		if !recordFacts[k] || v == "" {
			continue
		}
		if r.Facts == nil {
			r.Facts = map[string]string{}
		}
		r.Facts[k] = clipRecord(RedactFact(k, v))
	}
	for _, res := range e.Resources {
		if len(r.Resources) == recordItems {
			break
		}
		r.Resources = append(r.Resources, clipRecord(RedactResource(res)))
	}
	if e.TargetBasis != "" {
		r.Target = clipRecord(RedactResource(e.Target))
		r.TargetBasis, r.TargetReason = clipRecord(e.TargetBasis), clipRecord(e.TargetReason)
	}
	return r
}

// The record's redactor, shared (SecOps L1, PR #114 review item 4): every
// sink that keeps event fields -- the evidence record, agent_activity, the
// alerts -- redacts them by these rules, so no store keeps what the evidence
// record would not. The CloudTrail parser applies RedactFact and
// RedactResource to every fact and resource it extracts, so no sink ever
// sees the raw value.
//
// DECISION L1-3: SSM parameter names (FactParameter) and Secrets Manager
// secret ids and names (FactSecretID) are caller-chosen free text: RedactFree
// (credential markers, "key=value" pairs and 40-character secret-key shapes
// become "[redacted]"); the rest of the name -- its path, prefix and
// separators -- is kept, so "/app/token=ghp_..." is stored as
// "/app/token=[redacted]". No hash is kept of a redacted part: a hash of a
// credential is a verifier for it. Joins and counts on these names (the
// resource baseline, R-SECRET-SWEEP's distinct secrets) therefore see the
// redacted name everywhere; two names that differ only inside a redacted
// part count as one. In a resource ARN, the name of a Secrets Manager secret
// or SSM parameter is redacted the same way, the rest of the ARN (partition,
// service, region, account, resource type) by RedactMarkers only, so an
// ordinary ARN is unchanged and still joins to the inventory.

// RedactFact is the record's redaction of the request fact k's value.
func RedactFact(k, v string) string {
	if freeTextFacts[k] {
		return RedactFree(v)
	}
	return RedactMarkers(v)
}

// RedactResource is the record's redaction of a resource ARN (DECISION
// L1-3): RedactPrincipalARN, and RedactFree on the name of a Secrets Manager
// secret or SSM parameter.
func RedactResource(arn string) string {
	arn = RedactPrincipalARN(arn)
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 || parts[0] != "arn" {
		return arn
	}
	switch {
	case parts[2] == "secretsmanager" && strings.HasPrefix(parts[5], "secret:"):
		return strings.Join(parts[:5], ":") + ":secret:" + RedactFree(strings.TrimPrefix(parts[5], "secret:"))
	case parts[2] == "ssm" && strings.HasPrefix(parts[5], "parameter"):
		return strings.Join(parts[:5], ":") + ":parameter" + RedactFree(strings.TrimPrefix(parts[5], "parameter"))
	}
	return arn
}

// RedactEvent is e with every field a sink may keep redacted by the record's
// rules (the same calls NewEvidenceRecord makes). Facts and resources are
// copied, never changed in place: other sinks share e's map and slice.
func RedactEvent(e Event) Event {
	e.EventSource, e.EventName = RedactMarkers(e.EventSource), RedactMarkers(e.EventName)
	e.ErrorCode, e.InvokedBy = RedactMarkers(e.ErrorCode), RedactMarkers(e.InvokedBy)
	e.PrincipalARN, e.AccessKeyID = RedactPrincipalARN(e.PrincipalARN), RedactMarkers(e.AccessKeyID)
	e.SessionIssuerARN, e.SessionName = RedactMarkers(e.SessionIssuerARN), RedactFree(e.SessionName)
	e.SourceIP, e.UserAgent = RedactFree(e.SourceIP), RedactFree(e.UserAgent)
	if len(e.RequestFacts) > 0 {
		facts := make(map[string]string, len(e.RequestFacts))
		for k, v := range e.RequestFacts {
			facts[k] = RedactFact(k, v)
		}
		e.RequestFacts = facts
	}
	if len(e.Resources) > 0 {
		res := make([]string, len(e.Resources))
		for i, r := range e.Resources {
			res[i] = RedactResource(r)
		}
		e.Resources = res
	}
	return e
}

// Canonical is the record's canonical JSON (CanonicalJSON): what is hashed,
// stored and exported. Nil when the record does not encode (never for a
// record of valid strings, bools and ints).
func (r EvidenceRecord) Canonical() []byte {
	b, err := json.Marshal(r)
	if err != nil {
		return nil
	}
	c, err := CanonicalJSON(b)
	if err != nil {
		return nil
	}
	return c
}

// Hash is sha256 of the canonical record, lower-case hex.
func (r EvidenceRecord) Hash() string { return RawHash(r.Canonical()) }

// VerifyRecordHash reports whether body (a stored or exported record, in any
// key order, e.g. read back from jsonb) hashes to hash under the algorithm of
// the record version it states (body.v).
func VerifyRecordHash(body []byte, hash string) bool {
	var v struct {
		V int `json:"v"`
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return false
	}
	return VerifyRecordHashVersion(v.V, body, hash)
}

// FactKeys lists the fact keys a record may keep, sorted (docs and tests).
func FactKeys() []string {
	out := make([]string, 0, len(recordFacts))
	for k := range recordFacts {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
