package services

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/models"
)

// What coverage may say about event streams (C1), data events (C2),
// remediation (C11) and classification (C12), from what was read or received.
// A stream that delivers shows the path works, not that nothing is missing:
// no text here says that monitoring is complete.

// How a capability's state is known (agent_capability_state.evidence, 557).
const (
	EvidenceCurrent     = "current"
	EvidencePartial     = "partial"
	EvidenceStale       = "stale"
	EvidenceUnreadable  = "unreadable"
	EvidenceOff         = "off"
	EvidenceUnsupported = "unsupported"
	EvidenceUnknown     = "unknown"
)

// coverageEvidenceGate: without 557 the states are written and served as
// before, without evidence.
var coverageEvidenceGate = &agentSchemaGate{head: "557", relations: []string{"agent_capability_state"},
	columns: [][2]string{{"agent_capability_state", "evidence"}}}

const (
	// coverageFreshFor is how recent an arrival or a CloudTrail read must be to
	// speak for now. AWS scans run daily by default.
	coverageFreshFor = 48 * time.Hour
	// dataEventCountCap bounds the count of data events (gatherCoverage).
	dataEventCountCap = 10000
)

// evidenceOf is r's evidence; a capability that names none follows its state.
func (r CapabilityResult) evidenceOf() string {
	switch {
	case r.Evidence != "":
		return r.Evidence
	case r.State == CapabilityOn:
		return EvidenceCurrent
	case r.State == CapabilityPartial:
		return EvidencePartial
	}
	return EvidenceOff
}

// awsStreamFacts is what is known of an AWS account's event delivery.
type awsStreamFacts struct {
	Active, Silent bool
	LastReceived   *time.Time
	SilentSince    *time.Time
	// Regions are the selected ones; Heard those an event arrived from within
	// coverageFreshFor.
	Regions, Heard []string
	// PolledTo is how far CloudTrail's event history was read, in the region
	// read least far; PolledRegions how many selected regions were read.
	PolledTo      *time.Time
	PolledRegions int
}

func coverageTime(t time.Time) string { return t.UTC().Format("2006-01-02 15:04") + " UTC" }

const streamNotComplete = " AuthSec can't confirm that every management event arrives."

// awsStreamCapability is C1 for an AWS account. Pure.
func awsStreamCapability(s awsStreamFacts, now time.Time) CapabilityResult {
	r := CapabilityResult{Capability: "C1",
		Fallback: "CloudTrail's event history, read during scans (up to 90 days back). A backfill from the trail's bucket fills gaps in the stream."}
	polled := s.PolledTo != nil
	old := s.LastReceived != nil && now.Sub(*s.LastReceived) > coverageFreshFor
	switch {
	case s.Active && (s.Silent || old):
		r.State, r.Evidence = CapabilityPartial, EvidenceStale
		since := "No live event has arrived"
		if s.LastReceived != nil {
			since += " since " + coverageTime(*s.LastReceived)
		} else if s.SilentSince != nil {
			since += " since live monitoring was set up on " + coverageTime(*s.SilentSince)
		}
		r.Detail = since + ". Current activity may be missing."
	case s.Active && s.LastReceived == nil:
		r.State, r.Evidence = CapabilityOff, EvidenceUnknown
		if polled {
			r.State = CapabilityPartial
		}
		r.Detail = "Live monitoring is set up, but no event has arrived yet, so whether delivery works is unknown."
	case s.Active:
		r.State, r.Evidence = CapabilityOn, EvidenceCurrent
		r.Detail = "Live events are arriving, the newest on " + coverageTime(*s.LastReceived)
		quiet := without(s.Regions, s.Heard)
		if len(quiet) > 0 {
			r.State, r.Evidence = CapabilityPartial, EvidencePartial
			r.Detail += fmt.Sprintf(", from %d of %d selected regions. None in the last 2 days from %s: there was no activity, or delivery doesn't work there.",
				len(s.Regions)-len(quiet), len(s.Regions), someOf(quiet, 5))
		} else if len(s.Regions) > 0 {
			r.Detail += fmt.Sprintf(", from every selected region (%d).", len(s.Regions))
		} else {
			r.Detail += "."
		}
		r.Detail += streamNotComplete
	case polled:
		r.State, r.Evidence = CapabilityPartial, EvidencePartial
		r.Detail = "No live event stream. AuthSec reads CloudTrail's event history during scans, so far up to " + coverageTime(*s.PolledTo) + "."
		if s.PolledRegions < len(s.Regions) {
			r.Detail += fmt.Sprintf(" Only %d of %d selected regions have been read.", s.PolledRegions, len(s.Regions))
		}
		if now.Sub(*s.PolledTo) > coverageFreshFor {
			r.Evidence = EvidenceStale
			r.Detail += " Activity after that is not known."
		}
	default:
		r = capOff("C1", "No live event stream, and CloudTrail's event history hasn't been read yet.", "Run a scan, or turn on live monitoring.")
		r.Evidence = EvidenceUnknown
	}
	return r
}

// awsDataEventCapability is C2 for an AWS account: what the trails were read
// to record of S3 object calls, and how many data events arrived. Pure.
func awsDataEventCapability(reading *models.AWSTrailReading, received int64, now time.Time) CapabilityResult {
	r := CapabilityResult{Capability: "C2", State: CapabilityOff,
		Fallback: "Management events only: changes to buckets and policies, not reads or writes of objects. To record those, turn on data events in a trail; AWS charges for them."}
	arrived := "No data event reached AuthSec in the last 7 days."
	if received > 0 {
		r.State = CapabilityPartial
		n := fmt.Sprintf("%d data events", received)
		if received == 1 {
			n = "1 data event"
		} else if received >= dataEventCountCap {
			n = fmt.Sprintf("At least %d data events", dataEventCountCap)
		}
		arrived = n + " reached AuthSec in the last 7 days."
	}
	say := func(evidence string, parts ...string) CapabilityResult {
		r.Evidence, r.Detail = evidence, strings.Join(append(parts, arrived), " ")
		return r
	}
	switch {
	case reading == nil || reading.ReadAt == nil && reading.FailedAt == nil:
		return say(EvidenceUnknown, "AuthSec hasn't read which data events CloudTrail records in this account.")
	case reading.FailedAt != nil:
		why := "the read failed"
		if reading.Denied {
			why = "AWS refused the read"
		}
		last := ""
		if reading.ReadAt != nil {
			last = " Before that, on " + coverageTime(*reading.ReadAt) + ": " + s3Selection(reading)
		}
		return say(EvidenceUnreadable, "Which data events CloudTrail records is unknown: "+why+" on "+coverageTime(*reading.FailedAt)+"."+last)
	}
	asOf := "Read on " + coverageTime(*reading.ReadAt) + "."
	what := s3Selection(reading)
	switch {
	case now.Sub(*reading.ReadAt) > coverageFreshFor:
		return say(EvidenceStale, what, asOf, "This may have changed since.")
	case reading.RegionsFailed > 0 || reading.Unread > 0:
		return say(EvidencePartial, what, "Some trails or regions couldn't be read, so more may be recorded.", asOf)
	case len(reading.S3) == 0:
		return say(EvidenceOff, what, asOf)
	case received == 0:
		return say(EvidencePartial, what, asOf, "Either no such call was made, or live monitoring doesn't forward them.")
	}
	return say(EvidencePartial, what, asOf)
}

// s3Selection says which S3 object calls the logging trails record.
func s3Selection(t *models.AWSTrailReading) string {
	if t.Logging == 0 {
		return "No trail that AuthSec could read is recording, so none records reads or writes of S3 objects."
	}
	other := ""
	if len(t.OtherTypes) > 0 {
		other = " It also records calls to " + someOf(dataTypeNames(t.OtherTypes), 5) + "."
	}
	if len(t.S3) == 0 {
		return "No trail AuthSec read records reads or writes of S3 objects." + other
	}
	var parts []string
	for _, s := range t.S3 {
		parts = append(parts, s3SelectionText(s))
	}
	if t.S3More > 0 {
		parts = append(parts, fmt.Sprintf("%d more selections", t.S3More))
	}
	return "CloudTrail records " + strings.Join(parts, "; ") + "." + other
}

// dataTypeWords names CloudTrail's data event resource types as people do.
var dataTypeWords = map[string]string{
	"AWS::Bedrock::AgentAlias":         "Bedrock agents",
	"AWS::Bedrock::KnowledgeBase":      "Bedrock knowledge bases",
	"AWS::Bedrock::Model":              "Bedrock models",
	"AWS::Cognito::IdentityPool":       "Cognito identity pools",
	"AWS::DynamoDB::Table":             "DynamoDB tables",
	"AWS::Lambda::Function":            "Lambda functions",
	"AWS::S3::AccessPoint":             "S3 access points",
	"AWS::S3ObjectLambda::AccessPoint": "S3 Object Lambda access points",
	"AWS::SNS::Topic":                  "SNS topics",
	"AWS::SQS::Queue":                  "SQS queues",
	"AWS::SSM::ManagedNode":            "Systems Manager nodes",
}

// dataTypeNames are the types in words; one AuthSec has no word for keeps AWS's
// own ("Kinesis Stream").
func dataTypeNames(types []string) []string {
	out := make([]string, 0, len(types))
	for _, t := range types {
		word, ok := dataTypeWords[t]
		if !ok {
			word = strings.ReplaceAll(strings.TrimPrefix(t, "AWS::"), "::", " ")
		}
		out = append(out, word)
	}
	return out
}

func s3SelectionText(s models.AWSS3DataSelection) string {
	calls := "reads and writes"
	if !s.Write {
		calls = "reads"
	} else if !s.Read {
		calls = "writes"
	}
	if s.Narrowed {
		calls = "some " + calls
	}
	where := "every bucket"
	if !s.All {
		where = someOf(s.Buckets, len(s.Buckets))
		if more := s.BucketCount - len(s.Buckets); more > 0 {
			where += fmt.Sprintf(" and %d more buckets", more)
		}
	}
	if s.Region != "" {
		where += " (" + s.Region + " only)"
	}
	return calls + " of S3 objects in " + where
}

// someOf lists the first n of xs and counts the rest.
func someOf(xs []string, n int) string {
	if len(xs) <= n {
		return strings.Join(xs, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(xs[:n], ", "), len(xs)-n)
}

func without(all, some []string) []string {
	var out []string
	for _, x := range all {
		if !slices.Contains(some, x) {
			out = append(out, x)
		}
	}
	return out
}

// remediationCapability is C11: whether AuthSec's remediation role can write in
// this AWS account. binding is its state ("" when there is none). Pure.
func remediationCapability(binding string) CapabilityResult {
	fallback := "AuthSec prepares the fix, and someone applies it in AWS."
	switch binding {
	case "verified":
		return CapabilityResult{Capability: "C11", State: CapabilityPartial, Evidence: EvidencePartial, Fallback: fallback,
			Detail: "The remediation role is set up, so AuthSec can apply the fixes it supports once a person approves each one. Other fixes are applied in AWS."}
	case "pending":
		return capOff("C11", "The remediation role is waiting to be verified, so AuthSec can't apply fixes yet.", fallback)
	case "error":
		return capOff("C11", "AuthSec couldn't verify the remediation role, so it can't apply fixes.", fallback)
	}
	return capOff("C11", "No remediation role is set up in this account, so AuthSec can't apply fixes.", fallback)
}

// classificationCapability is C12: AuthSec estimates sensitivity, and people
// can set it themselves. Pure.
func classificationCapability(byPeople int64) CapabilityResult {
	set := "Nobody has classified a resource here yet."
	if byPeople == 1 {
		set = "A person has classified 1 resource here."
	} else if byPeople > 1 {
		set = fmt.Sprintf("People have classified %d resources here.", byPeople)
	}
	return CapabilityResult{Capability: "C12", State: CapabilityPartial, Evidence: EvidencePartial,
		Detail:   "You can set how sensitive a resource is, and your value is kept over AuthSec's. " + set + " AuthSec takes the rest from the resource's tags or estimates it from the service it belongs to. It doesn't read what is stored.",
		Fallback: "AuthSec's estimate."}
}

// loadAWSEvidence reads what awsStreamCapability and awsDataEventCapability
// need beyond gatherCoverage's own reads.
func loadAWSEvidence(tx *gorm.DB, ws, connector uuid.UUID, hb map[string]SourceHeartbeat, s *coverageScope, now time.Time) error {
	var c models.CloudConnector
	if err := tx.Select("id", "workspace_id", "attrs").Where("workspace_id = ? AND id = ?", ws, connector).Take(&c).Error; err != nil {
		return err
	}
	attrs := c.AWSAttrs()
	s.TrailReading, s.Stream.Regions = attrs.TrailReading, attrs.Regions
	ref := HeartbeatRef(connector)
	if h, ok := hb[agentruntime.DeliveryAWSStream+"|"+ref]; ok {
		s.Stream.LastReceived, s.Stream.SilentSince = h.LastReceivedAt, h.SilentSince
		s.Stream.Silent = h.State == "silent"
	}
	for _, region := range attrs.Regions {
		h, ok := hb[agentruntime.DeliveryAWSStream+"|"+RegionHeartbeatRef(connector, region)]
		if ok && h.LastReceivedAt != nil && now.Sub(*h.LastReceivedAt) <= coverageFreshFor {
			s.Stream.Heard = append(s.Stream.Heard, region)
		}
	}
	if ok, err := relExists(tx, "cloud_trail_cursor"); err != nil {
		return err
	} else if ok {
		var to struct {
			ReadTo  *time.Time
			Regions int
		}
		// The earliest region's mark: every selected region was read that far.
		if err := tx.Raw(`SELECT min(read_to) AS read_to, count(DISTINCT region) AS regions FROM cloud_trail_cursor
		                   WHERE workspace_id = ? AND connector_id = ? AND stream = 'general' AND (? OR region IN ?)`,
			ws, connector, len(attrs.Regions) == 0, append([]string{""}, attrs.Regions...)).Scan(&to).Error; err != nil {
			return err
		}
		s.Stream.PolledTo, s.Stream.PolledRegions = to.ReadTo, to.Regions
	}
	return loadRemediationState(tx, ws, connector, s)
}

func loadRemediationState(tx *gorm.DB, ws, connector uuid.UUID, s *coverageScope) error {
	if ok, err := relExists(tx, "cloud_remediation_binding"); err != nil {
		return err
	} else if ok {
		var states []string
		if err := tx.Raw(`SELECT state FROM cloud_remediation_binding WHERE workspace_id = ? AND connector_id = ? AND state <> 'revoked' LIMIT 1`,
			ws, connector).Scan(&states).Error; err != nil {
			return err
		}
		if len(states) == 1 {
			s.RemediationState = states[0]
		}
	}
	return nil
}
