package integration

import (
	"context"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/services"
)

// covFakeAWS is an account whose one trail records reads of one bucket, until
// AWS refuses the selector read.
type covFakeAWS struct {
	p1FakeAWS
	refuse bool
}

func (f *covFakeAWS) DescribeTrails(ctx context.Context, region string) ([]awsdiscovery.TrailFact, error) {
	if f.refuse {
		return nil, &awsdiscovery.ReadFault{Call: "cloudtrail:DescribeTrails", Code: "AccessDeniedException", Denied: true}
	}
	return f.p1FakeAWS.DescribeTrails(ctx, region)
}

func (f *covFakeAWS) GetEventSelectors(context.Context, string, string) (awsdiscovery.SelectorFacts, error) {
	return awsdiscovery.SelectorsFrom([]cttypes.EventSelector{{ReadWriteType: cttypes.ReadWriteTypeReadOnly, IncludeManagementEvents: aws.Bool(true),
		DataResources: []cttypes.DataResource{{Type: aws.String(awsdiscovery.S3ObjectDataType), Values: []string{"arn:aws:s3:::example-docs/payroll/"}}}}}, nil), nil
}

// Coverage from the real reads: the trail reader's S3 selection reaches the
// capability the API serves, a refused read is said to be one, a person's
// classification and the remediation role count, and another workspace sees
// its own state only.
func TestCoverageCapabilitiesComeFromEvidence(t *testing.T) {
	db := igaDB(t)
	ctx := context.Background()
	a, b := p3NewGov(t, db, "cov-ev-a"), p3NewGov(t, db, "cov-ev-b")
	fake := &covFakeAWS{p1FakeAWS: p1FakeAWS{trails: []awsdiscovery.TrailFact{{ARN: p1TrailARN, Name: "t", HomeRegion: "us-east-1",
		Account: "111111111111", MultiRegion: true, GlobalEvents: true}}}}
	// A new probe each time: one probe reads a connector at most once a minute.
	read := func(ws uuid.UUID) {
		t.Helper()
		probe := services.NewLiveMonitoringProbe(db, func(context.Context, uuid.UUID, uuid.UUID) (awsdiscovery.MonitoringAPI, error) { return fake, nil })
		if snap, _ := probe.Read(ctx, ws, a.conn, services.MonitoringReadInput{Account: "111111111111",
			Regions: []string{"eu-west-1", "us-east-1"}}); snap == nil || snap.Fault != nil {
			t.Fatalf("read %+v", snap)
		}
	}
	cov := services.NewAgentCoverageService(db)
	states := func(ws uuid.UUID) map[string]map[string]any {
		t.Helper()
		if err := cov.ComputeCapabilities(ctx, ws); err != nil {
			t.Fatal(err)
		}
		_, scopes := services.CoverageCapabilitiesBlock(ctx, db, ws)
		if len(scopes) != 1 {
			t.Fatalf("scopes %+v", scopes)
		}
		out := map[string]map[string]any{}
		for _, c := range scopes[0]["capabilities"].([]map[string]any) {
			out[c["capability"].(string)] = c
		}
		return out
	}
	want := func(name string, c map[string]any, state, evidence, says string) {
		t.Helper()
		if c["state"] != state || c["evidence"] != evidence || !strings.Contains(c["detail"].(string), says) {
			t.Fatalf("%s: %v, %v: %q; want %s, %s, saying %q", name, c["state"], c["evidence"], c["detail"], state, evidence, says)
		}
	}
	got := states(a.ws)
	want("C1 before anything", got["C1"], "off", "unknown", "hasn't been read yet")
	want("C2 before a read", got["C2"], "off", "unknown", "hasn't read which data events")
	want("C11 without a role", got["C11"], "off", "off", "No remediation role")
	want("C12 before", got["C12"], "partial", "partial", "Nobody has classified")

	read(a.ws)
	bucket, high := uuid.New(), "high"
	p3exec(t, db, `INSERT INTO cloud_resource (id, workspace_id, connector_id, kind, native_id, name, sensitivity)
	                VALUES (?, ?, ?, 's3_bucket', 'arn:aws:s3:::example-docs', 'example-docs', 'low')`, bucket, a.ws, a.conn)
	if _, err := services.NewResourceClassificationService(db).Set(ctx, a.ws, bucket, a.author,
		services.ResourceClassificationRequest{Sensitivity: &high, Reason: "holds contracts"}); err != nil {
		t.Fatal(err)
	}
	p3exec(t, db, `INSERT INTO cloud_remediation_binding (workspace_id, connector_id, account_ref, role_arn, state, consented_by, verified_at)
	                VALUES (?, ?, '111111111111', 'arn:aws:iam::111111111111:role/example', 'verified', ?, now())`, a.ws, a.conn, a.author)
	got = states(a.ws)
	want("C2 after a read", got["C2"], "off", "partial", "CloudTrail records some reads of S3 objects in example-docs.")
	want("C11 with a role", got["C11"], "partial", "partial", "once a person approves each one")
	want("C12 after", got["C12"], "partial", "partial", "A person has classified 1 resource")
	var attrs string
	if err := db.Raw(`SELECT attrs::text FROM cloud_connector WHERE id = ?`, a.conn).Row().Scan(&attrs); err != nil || strings.Contains(attrs, "payroll") {
		t.Fatalf("connector attrs hold an object key: %s (%v)", attrs, err)
	}

	fake.refuse = true
	read(a.ws)
	want("C2 after a refused read", states(a.ws)["C2"], "off", "unreadable", "AWS refused the read")

	// B, the same account in another workspace, has read nothing.
	got = states(b.ws)
	want("B's C2", got["C2"], "off", "unknown", "hasn't read which data events")
	want("B's C12", got["C12"], "partial", "partial", "Nobody has classified")
	// And A's connector can't be written through B.
	fake.refuse = false
	read(b.ws)
	want("A's C2 after B asked", states(a.ws)["C2"], "off", "unreadable", "AWS refused the read")
}
