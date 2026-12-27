package services

import (
	"strings"
	"testing"
	"time"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/models"
)

// What coverage may say, from what was read or received. Each way of not
// knowing is its own state, and none claims complete monitoring.

var covNow = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

func covAt(ago time.Duration) *time.Time { t := covNow.Add(-ago); return &t }

type covCase struct {
	name            string
	got             CapabilityResult
	state, evidence string
	says            string
}

func checkCoverage(t *testing.T, cases []covCase) {
	t.Helper()
	for _, c := range cases {
		if c.got.State != c.state || c.got.evidenceOf() != c.evidence || !strings.Contains(c.got.Detail, c.says) {
			t.Errorf("%s: %s, %s: %q\n  want %s, %s, saying %q", c.name, c.got.State, c.got.evidenceOf(), c.got.Detail, c.state, c.evidence, c.says)
		}
		for _, claim := range []string{"all management events", "every management event arrives.", "complete"} {
			if strings.Contains(c.got.Detail, claim) && !strings.Contains(c.got.Detail, "can't confirm that "+claim) {
				t.Errorf("%s claims complete monitoring: %q", c.name, c.got.Detail)
			}
		}
	}
}

func TestStreamCoverageStates(t *testing.T) {
	regions := []string{"eu-west-1", "us-east-1"}
	c1 := func(f awsStreamFacts) CapabilityResult { return awsStreamCapability(f, covNow) }
	checkCoverage(t, []covCase{
		{"arriving from every region", c1(awsStreamFacts{Active: true, LastReceived: covAt(time.Minute), Regions: regions, Heard: regions}),
			CapabilityOn, EvidenceCurrent, "can't confirm that every management event arrives"},
		{"arriving from one region", c1(awsStreamFacts{Active: true, LastReceived: covAt(time.Minute), Regions: regions, Heard: regions[1:]}),
			CapabilityPartial, EvidencePartial, "from 1 of 2 selected regions. None in the last 2 days from eu-west-1"},
		{"silent", c1(awsStreamFacts{Active: true, Silent: true, LastReceived: covAt(5 * time.Hour), Regions: regions, Heard: regions}),
			CapabilityPartial, EvidenceStale, "since 2026-11-24 07:00 UTC"},
		{"nothing for days, not yet marked silent", c1(awsStreamFacts{Active: true, LastReceived: covAt(70 * time.Hour), Regions: regions}),
			CapabilityPartial, EvidenceStale, "since 2026-11-21 14:00 UTC"},
		{"set up, nothing arrived", c1(awsStreamFacts{Active: true, Regions: regions}),
			CapabilityOff, EvidenceUnknown, "no event has arrived yet"},
		{"history only", c1(awsStreamFacts{PolledTo: covAt(time.Hour)}), CapabilityPartial, EvidencePartial, "up to 2026-11-24 11:00 UTC"},
		{"history of one region", c1(awsStreamFacts{PolledTo: covAt(time.Hour), Regions: regions, PolledRegions: 1}),
			CapabilityPartial, EvidencePartial, "Only 1 of 2 selected regions have been read"},
		{"old history only", c1(awsStreamFacts{PolledTo: covAt(80 * time.Hour)}), CapabilityPartial, EvidenceStale, "Activity after that is not known"},
		{"nothing read", c1(awsStreamFacts{}), CapabilityOff, EvidenceUnknown, "hasn't been read yet"},
	})
}

func TestDataEventCoverageStates(t *testing.T) {
	s3 := []models.AWSS3DataSelection{{Read: true, Buckets: []string{"example-docs", "example-logs"}, BucketCount: 4}}
	read := func(ago time.Duration, change func(*models.AWSTrailReading)) *models.AWSTrailReading {
		r := &models.AWSTrailReading{ReadAt: covAt(ago), Regions: 2, Logging: 1, S3: s3}
		if change != nil {
			change(r)
		}
		return r
	}
	c2 := func(r *models.AWSTrailReading, received int64) CapabilityResult {
		return awsDataEventCapability(r, received, covNow)
	}
	checkCoverage(t, []covCase{
		{"read, some buckets", c2(read(time.Hour, nil), 12), CapabilityPartial, EvidencePartial,
			"CloudTrail records reads of S3 objects in example-docs, example-logs and 2 more buckets. Read on 2026-11-24 11:00 UTC. 12 data events"},
		{"selected, none arrived", c2(read(time.Hour, nil), 0), CapabilityOff, EvidencePartial, "Either no such call was made, or live monitoring doesn't forward them. No data event reached AuthSec"},
		{"some trails unread", c2(read(time.Hour, func(r *models.AWSTrailReading) { r.Unread = 1 }), 1), CapabilityPartial, EvidencePartial, "couldn't be read, so more may be recorded"},
		{"old reading", c2(read(72*time.Hour, nil), 1), CapabilityPartial, EvidenceStale, "This may have changed since"},
		{"refused", c2(&models.AWSTrailReading{FailedAt: covAt(time.Hour), Denied: true}, 0), CapabilityOff, EvidenceUnreadable, "AWS refused the read on 2026-11-24 11:00 UTC"},
		{"failed after a good read", c2(read(30*time.Hour, func(r *models.AWSTrailReading) { r.FailedAt = covAt(time.Hour) }), 0),
			CapabilityOff, EvidenceUnreadable, "the read failed on 2026-11-24 11:00 UTC. Before that, on 2026-11-23 06:00 UTC: CloudTrail records reads"},
		{"not recorded", c2(read(time.Hour, func(r *models.AWSTrailReading) { r.S3, r.OtherTypes = nil, []string{"AWS::Lambda::Function"} }), 0),
			CapabilityOff, EvidenceOff, "No trail AuthSec read records reads or writes of S3 objects. Data events are also recorded for AWS::Lambda::Function."},
		{"never read", c2(nil, 0), CapabilityOff, EvidenceUnknown, "hasn't read which data events"},
	})
	azure := capsByID(computeScopeCapabilities(coverageScope{Provider: models.CloudProviderAzure}, coverageWorkspace{}, covNow))
	checkCoverage(t, []covCase{{"another provider", azure["C2"], CapabilityOff, EvidenceUnsupported, "doesn't read data events"}})
}

func TestRemediationAndClassificationCoverage(t *testing.T) {
	checkCoverage(t, []covCase{
		{"no role", remediationCapability(""), CapabilityOff, EvidenceOff, "No remediation role is set up"},
		{"role failed", remediationCapability("error"), CapabilityOff, EvidenceOff, "couldn't verify"},
		{"role verified", remediationCapability("verified"), CapabilityPartial, EvidencePartial, "once a person approves each one"},
		{"nothing classified", classificationCapability(0), CapabilityPartial, EvidencePartial, "Nobody has classified"},
		{"classified", classificationCapability(3), CapabilityPartial, EvidencePartial, "People have classified 3 resources here"},
	})
}

// The reading kept for coverage: logging trails of this account only, bucket
// names without keys, and a failed read beside the last good one.
func TestTrailReadingOfASnapshot(t *testing.T) {
	yes, no := true, false
	data := func(all bool, buckets ...string) *awsdiscovery.SelectorFacts {
		return &awsdiscovery.SelectorFacts{Data: []awsdiscovery.DataSelection{{Type: awsdiscovery.S3ObjectDataType, Read: true, Write: true, All: all, Buckets: buckets}}}
	}
	trail := func(name string, multi bool, logging *bool, sel *awsdiscovery.SelectorFacts) awsdiscovery.TrailFact {
		return awsdiscovery.TrailFact{ARN: "arn:aws:cloudtrail:us-east-1:111122223333:trail/" + name, Name: name, Account: "111122223333",
			HomeRegion: "us-east-1", MultiRegion: multi, Logging: logging, Selectors: sel}
	}
	other := trail("elsewhere", true, &yes, data(true))
	other.Account, other.Organization = "444455556666", true
	denied := &awsdiscovery.ReadFault{Code: "AccessDeniedException", Denied: true}
	trails := []awsdiscovery.TrailFact{trail("a", true, &yes, data(false, "example-docs")), trail("b", false, &yes, data(false, "example-logs")),
		trail("stopped", true, &no, data(true)), trail("unreadable", true, &yes, nil), other}
	snap := &MonitoringSnapshot{ReadAt: covNow, Trails: map[string]awsdiscovery.TrailsFact{
		"us-east-1": {Trails: trails, OrgManagementAccount: "777788889999"},
		"eu-west-1": {Trails: trails[:1]}, "eu-west-2": {Fault: denied}}}
	r := trailReadingOf("111122223333", snap)
	if r.Regions != 3 || r.RegionsFailed != 1 || r.Logging != 3 || r.Unread != 1 || len(r.S3) != 2 || r.FailedAt != nil ||
		strings.Join(r.S3[0].Buckets, ",") != "example-docs" || r.S3[0].Region != "" ||
		strings.Join(r.S3[1].Buckets, ",") != "example-logs" || r.S3[1].Region != "us-east-1" {
		t.Fatalf("reading %+v", r)
	}
	if again, changed := mergeTrailReading(r, trailReadingOf("111122223333", snap)); changed || again == nil {
		t.Error("an unchanged reading is written again at once")
	}
	failed := trailReadingOf("111122223333", &MonitoringSnapshot{ReadAt: covNow.Add(time.Hour),
		Trails: map[string]awsdiscovery.TrailsFact{"us-east-1": {Fault: denied}}})
	kept, changed := mergeTrailReading(r, failed)
	if !changed || kept.ReadAt == nil || !kept.ReadAt.Equal(covNow) || kept.FailedAt == nil || !kept.Denied || len(kept.S3) != 2 {
		t.Fatalf("after a refused read %+v; want the last good reading beside the failure", kept)
	}
	if good, changed := mergeTrailReading(kept, r); !changed || good.FailedAt != nil {
		t.Fatalf("after a good read %+v; want the failure gone", good)
	}
}
