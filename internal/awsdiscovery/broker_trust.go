package awsdiscovery

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"sort"
	"strings"
)

// Broker role trust (decision Q8, 2026-12-21): whether a role's trust policy
// lets ONLY the expected principal assume it, with the ExternalId condition,
// and lets that principal set a SourceIdentity and session tags. Pure: the
// caller reads the document (iam:GetRole through the discovery role) and
// supplies the principal and ExternalId it expects. Nothing here keeps the
// document: the verdict carries a hash, counts and reason codes only, never a
// principal ARN, a condition value or the ExternalId.

// BrokerTrustClassifier names the rules below; bump it when a rule changes.
const BrokerTrustClassifier = "broker-trust/1"

// Broker trust states.
const (
	// BrokerTrustExclusive: every statement that allows assuming the role
	// names only the expected principal, each with the expected ExternalId,
	// and the principal may set a SourceIdentity and tag the session.
	BrokerTrustExclusive = "exclusive"
	// BrokerTrustNonExclusive: another principal, a wildcard, an account root,
	// a service or a federation may assume the role, a NotPrincipal or
	// NotAction allow opens it wider, or the expected principal may assume
	// it without the ExternalId (another assumption path).
	BrokerTrustNonExclusive = "non_exclusive"
	// BrokerTrustRequirementsUnmet: no other path, but the expected principal
	// is not trusted, or may not set a SourceIdentity or tag the session.
	BrokerTrustRequirementsUnmet = "requirements_unmet"
	// BrokerTrustUnverified: the document could not be read or understood.
	BrokerTrustUnverified = "unverified"
)

// BrokerTrustVerdict is the classification of one trust document.
type BrokerTrustVerdict struct {
	State string `json:"state"`
	// Reasons are codes, sorted: why the state is not exclusive.
	Reasons []string `json:"reasons"`
	// Hash is "sha256:<hex>" of the compacted document: drift detection
	// without keeping the document. "" when nothing was read.
	Hash string `json:"hash,omitempty"`
	// Statements counts the document's statements (read and skipped).
	Statements int `json:"statements"`
	// AssumePaths counts Allow statements that let someone assume the role:
	// by the expected principal, and by anyone else.
	AssumePaths struct {
		AuthSec int `json:"authsec"`
		Other   int `json:"other"`
	} `json:"assume_paths"`
	// OtherPrincipalKinds are the kinds of the other principals (wildcard,
	// account_root, aws_principal, service, federated, not_principal).
	OtherPrincipalKinds []string `json:"other_principal_kinds"`
	// ExternalID is matched, missing, mismatch or not_applicable.
	ExternalID        string `json:"external_id"`
	SetSourceIdentity bool   `json:"set_source_identity"`
	TagSession        bool   `json:"tag_session"`
	Classifier        string `json:"classifier"`
}

// The three STS actions that assume a role.
var brokerAssumeActions = []string{actionAssumeRole, actionAssumeRoleWebIdentity, actionAssumeRoleSAML}

// ClassifyBrokerTrust classifies a role's trust document (as GetRole returns
// it, URL-encoded or not) against the principal AuthSec assumes it with and
// the connector's ExternalId. An empty expected principal or ExternalId is
// unverified: nothing can be exclusive to an unknown principal.
func ClassifyBrokerTrust(document, expectedPrincipal, externalID string) BrokerTrustVerdict {
	v := BrokerTrustVerdict{State: BrokerTrustUnverified, Reasons: []string{}, OtherPrincipalKinds: []string{},
		ExternalID: "not_applicable", Classifier: BrokerTrustClassifier}
	expectedPrincipal, externalID = strings.TrimSpace(expectedPrincipal), strings.TrimSpace(externalID)
	raw := decodeTrustText(document)
	var compact bytes.Buffer
	if len(raw) == 0 || json.Compact(&compact, raw) != nil {
		v.Reasons = append(v.Reasons, "trust_document_unreadable")
		return v
	}
	sum := sha256.Sum256(compact.Bytes())
	v.Hash = "sha256:" + hex.EncodeToString(sum[:])
	doc, err := ParseTrustDocument(compact.Bytes())
	if err != nil {
		v.Reasons = append(v.Reasons, "trust_document_unreadable")
		return v
	}
	v.Statements = len(doc.Statements) + len(doc.Skipped)
	if expectedPrincipal == "" {
		v.Reasons = append(v.Reasons, "authsec_principal_not_configured")
		return v
	}
	if externalID == "" {
		v.Reasons = append(v.Reasons, "external_id_not_known")
		return v
	}
	if len(doc.Skipped) > 0 {
		// What a skipped statement declared would otherwise look absent.
		v.Reasons = append(v.Reasons, "trust_statement_unreadable")
		return v
	}
	reasons := map[string]bool{}
	kinds := map[string]bool{}
	extMissing, extMismatch, extMatched := false, false, false
	for _, st := range doc.Statements {
		if st.Effect != "allow" {
			continue // a Deny only narrows
		}
		assumes := false
		for _, a := range brokerAssumeActions {
			if st.allows(a) {
				assumes = true
			}
		}
		if st.HasNotPrincipal() {
			if assumes {
				kinds["not_principal"] = true
				reasons["not_principal_allow"] = true
				v.AssumePaths.Other++
			}
			continue
		}
		authsec, other := false, false
		for _, p := range st.Principals {
			if p.Type == PrincipalAWS && p.Value == expectedPrincipal {
				authsec = true
				continue
			}
			other = true
			if assumes {
				k := brokerPrincipalKind(p)
				kinds[k] = true
				reasons[k+"_principal"] = true
			}
		}
		if !assumes {
			if authsec {
				v.SetSourceIdentity = v.SetSourceIdentity || st.allows("sts:SetSourceIdentity")
				v.TagSession = v.TagSession || st.allows("sts:TagSession")
			}
			continue
		}
		if len(st.NotActions) > 0 {
			reasons["not_action_allow"] = true
		}
		if other {
			v.AssumePaths.Other++
		}
		if !authsec {
			continue
		}
		v.AssumePaths.AuthSec++
		v.SetSourceIdentity = v.SetSourceIdentity || st.allows("sts:SetSourceIdentity")
		v.TagSession = v.TagSession || st.allows("sts:TagSession")
		switch st.externalIDCondition(externalID) {
		case "matched":
			extMatched = true
		case "mismatch":
			extMismatch = true
		default:
			extMissing = true
		}
	}
	switch {
	case v.AssumePaths.AuthSec == 0:
		v.ExternalID = "not_applicable"
	case extMismatch:
		v.ExternalID = "mismatch"
		reasons["external_id_mismatch"] = true
	case extMissing:
		// The expected principal may assume the role without this
		// connector's ExternalId: an assumption path for anyone AuthSec
		// assumes roles for.
		v.ExternalID = "missing"
		reasons["external_id_condition_missing"] = true
	case extMatched:
		v.ExternalID = "matched"
	}
	nonExclusive := v.AssumePaths.Other > 0 || reasons["not_action_allow"] || v.ExternalID == "missing" || v.ExternalID == "mismatch"
	if v.AssumePaths.AuthSec == 0 {
		reasons["authsec_principal_not_trusted"] = true
	}
	if !v.SetSourceIdentity {
		reasons["set_source_identity_not_allowed"] = true
	}
	if !v.TagSession {
		reasons["tag_session_not_allowed"] = true
	}
	for k := range kinds {
		v.OtherPrincipalKinds = append(v.OtherPrincipalKinds, k)
	}
	sort.Strings(v.OtherPrincipalKinds)
	for r := range reasons {
		v.Reasons = append(v.Reasons, r)
	}
	sort.Strings(v.Reasons)
	switch {
	case nonExclusive:
		v.State = BrokerTrustNonExclusive
	case len(v.Reasons) > 0:
		v.State = BrokerTrustRequirementsUnmet
	default:
		v.State = BrokerTrustExclusive
	}
	return v
}

// brokerPrincipalKind is the kind of a principal that is not the expected one.
func brokerPrincipalKind(p TrustPrincipalEntry) string {
	switch p.Type {
	case PrincipalAnyone:
		return "wildcard"
	case PrincipalService:
		return "service"
	case PrincipalFederated:
		return "federated"
	}
	switch {
	case p.Value == "*":
		return "wildcard"
	case accountIDPattern.MatchString(p.Value) || accountRootPattern.MatchString(p.Value):
		return "account_root"
	}
	return "aws_principal"
}

// externalIDCondition: "matched" when a positive string-equality operator
// (no IfExists, no set prefix) requires sts:ExternalId to be exactly the
// expected value; "mismatch" when it requires another value; "missing"
// otherwise.
func (s TrustStatement) externalIDCondition(expected string) string {
	out := "missing"
	for op, keys := range s.cond {
		if op != "StringEquals" && op != "StringLike" {
			continue
		}
		for key, vals := range keys {
			if !strings.EqualFold(key, "sts:ExternalId") {
				continue
			}
			if len(vals) == 1 && vals[0] == expected && (op == "StringEquals" || !strings.ContainsAny(vals[0], "*?")) {
				return "matched"
			}
			out = "mismatch"
		}
	}
	return out
}

// decodeTrustText undoes GetRole's URL encoding (igagov.DecodePolicyText's
// rule: text starting with "{" is taken as is, "+" is left alone).
func decodeTrustText(text string) []byte {
	t := strings.TrimSpace(text)
	if t == "" {
		return nil
	}
	if strings.HasPrefix(t, "{") {
		return []byte(t)
	}
	u, err := url.PathUnescape(t)
	if err != nil {
		return nil
	}
	return []byte(strings.TrimSpace(u))
}
