package agentruntime

import (
	"encoding/json"
	"sort"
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
	V                  int               `json:"v"`
	Provider           string            `json:"provider"`
	EventID            string            `json:"event_id"`
	EventTime          string            `json:"event_time"`
	EventSource        string            `json:"event_source"`
	EventName          string            `json:"event_name"`
	EventType          string            `json:"event_type,omitempty"`
	EventCategory      string            `json:"event_category,omitempty"` // Management | Data (coverage C2 reads it)
	ReadOnly           *bool             `json:"read_only,omitempty"`
	Outcome            string            `json:"outcome"`
	ErrorCode          string            `json:"error_code,omitempty"`
	PrincipalType      string            `json:"principal_type,omitempty"`
	PrincipalARN       string            `json:"principal_arn,omitempty"`
	PrincipalAccountID string            `json:"principal_account_id,omitempty"`
	AccessKeyID        string            `json:"access_key_id,omitempty"`
	SessionIssuer      string            `json:"session_issuer,omitempty"`
	SessionName        string            `json:"session_name,omitempty"`
	SessionCreatedAt   string            `json:"session_created_at,omitempty"`
	InvokedBy          string            `json:"invoked_by,omitempty"`
	SourceIP           string            `json:"source_ip,omitempty"`
	UserAgent          string            `json:"user_agent,omitempty"`
	AccountID          string            `json:"account_id,omitempty"`
	Region             string            `json:"region,omitempty"`
	Facts              map[string]string `json:"facts,omitempty"`
	Resources          []string          `json:"resources,omitempty"`
	Provenance         Provenance        `json:"provenance"`
}

// recordFacts is the allowlist of fact keys a record keeps.
var recordFacts = map[string]bool{
	FactModelID: true, FactSecretID: true, FactParameter: true, FactRoleARN: true, FactRoleName: true,
	FactUserName: true, FactPolicyARN: true, FactTrailName: true, FactKeyID: true, FactFunction: true,
	FactBucket: true, FactWithDecryption: true, FactSecretContext: true,
	FactQueryClass: true, FactLimit: true, FactLogGroup: true, FactObjectKey: true, FactUserPoolID: true,
	FactClientID: true, FactIdentityPoolID: true, FactCognitoIdentityID: true, FactCognitoLogins: true,
	FactTargetAccount: true, FactRoleSessionName: true, FactPassedRole: true, FactInstanceProfile: true,
	FactLambdaChange: true, FactIssuedKeyID: true, FactSharedAccounts: true,
	// Collectors' facts (Azure, Kubernetes).
	FactNamespace: true, FactImpersonatedUser: true, FactCorrelationID: true, FactAppID: true,
}

// freeTextFacts are facts the caller chose: redacted as free text.
var freeTextFacts = map[string]bool{FactObjectKey: true, FactLogGroup: true, FactRoleSessionName: true,
	FactImpersonatedUser: true, FactParameter: true, FactSecretID: true}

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
		InvokedBy: clipRecord(RedactMarkers(e.InvokedBy)), SourceIP: clipRecord(RedactFree(e.SourceIP)),
		UserAgent: clipRecord(RedactFree(e.UserAgent)), AccountID: clipRecord(e.AccountID), Region: clipRecord(e.Region),
		Provenance: Provenance{Producer: producer, ReceivedAt: receivedAt.UTC().Format(time.RFC3339Nano),
			SkewMS: receivedAt.Sub(at).Milliseconds()},
	}
	if connector != uuid.Nil {
		r.Provenance.ConnectorID = connector.String()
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
		if freeTextFacts[k] {
			v = RedactFree(v)
		} else {
			v = RedactMarkers(v)
		}
		r.Facts[k] = clipRecord(v)
	}
	for _, res := range e.Resources {
		if len(r.Resources) == recordItems {
			break
		}
		r.Resources = append(r.Resources, clipRecord(RedactPrincipalARN(res)))
	}
	return r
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
