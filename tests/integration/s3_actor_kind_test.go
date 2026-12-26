package integration

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/services"
)

// s3Rec is one S3 data event on bucket (and key), as CloudTrail writes it.
func s3Rec(at time.Time, name, bucket, key string, ident, extra map[string]any) map[string]any {
	req, res := map[string]any{"bucketName": bucket}, []map[string]any{{"type": "AWS::S3::Bucket", "ARN": "arn:aws:s3:::" + bucket}}
	if key != "" {
		req["key"] = key
		res = append(res, map[string]any{"type": "AWS::S3::Object", "ARN": "arn:aws:s3:::" + bucket + "/" + key})
	}
	r := c4Rec("s3-"+uuid.NewString()[:12], at, "s3.amazonaws.com", name, ident, extra)
	r["eventCategory"], r["requestParameters"] = "Data", req
	if _, set := r["resources"]; !set {
		r["resources"] = res
	}
	return r
}

// CloudTrail types an anonymous caller and another account's principal the
// same. Each reads as what it was in the case, the activity and the export,
// and the bucket's calls are found by the bucket alone.
func TestS3CallersAreToldApartAndMatchedToTheirBucket(t *testing.T) {
	db := igaDB(t)
	c4Setup(t, db)
	if ok, reason := services.AgentCasesStatus(db); !ok {
		t.Skipf("case schema not present: %s", reason)
	}
	w, other := c4NewWorld(t, db, "s3-actors"), c4NewWorld(t, db, "s3-actors-other")
	ctx, ws := context.Background(), w.g.ws
	const bucket, near, external = "acme-fleet-docs", "acme-fleet-docs-archive", "222222222222"
	base := time.Now().UTC().Add(-30 * time.Minute).Truncate(time.Second)
	at := func(i int) time.Time { return base.Add(time.Duration(i) * time.Second) }
	anon := map[string]any{"type": "AWSAccount", "principalId": "", "accountId": "anonymous"}
	ext := map[string]any{"type": "AWSAccount", "principalId": "AROAEXTERNAL0000001:job", "accountId": external}
	svc := map[string]any{"type": "AWSService", "invokedBy": "cloudfront.amazonaws.com"}
	unk := map[string]any{"type": "AWSAccount", "principalId": "AIDAUNKNOWN"}
	denied := map[string]any{"errorCode": "AccessDenied"}

	first := s3Rec(at(0), "GetObject", bucket, "drivers/licence 1.pdf", anon, nil)
	mine := []map[string]any{first,
		s3Rec(at(5), "GetObject", bucket, "drivers/licence 1.pdf", anon, nil),
		s3Rec(at(10), "GetObject", bucket, "drivers/licence%201.pdf", anon, denied), // another key: nothing is decoded
		s3Rec(at(15), "GetObject", bucket, "drivers/licence 2.pdf", anon, denied),
		s3Rec(at(20), "ListObjects", bucket, "", anon, denied)}
	e1, s1, u1 := s3Rec(at(25), "GetObject", bucket, "shared/a.csv", ext, nil), s3Rec(at(30), "GetObject", bucket, "shared/a.csv", svc, nil),
		s3Rec(at(35), "GetObject", bucket, "shared/a.csv", unk, denied)
	// Named by the request only, through an access point whose record lists the
	// bucket, and through one whose record does not.
	bare := s3Rec(at(40), "GetObject", bucket, "shared/b.csv", ext, map[string]any{"resources": nil})
	ap := "arn:aws:s3:us-east-1:" + c4Account + ":accesspoint/fleet"
	listed := s3Rec(at(45), "GetObject", ap, "shared/c.csv", ext, map[string]any{"resources": []map[string]any{{"type": "AWS::S3::Bucket", "ARN": "arn:aws:s3:::" + bucket}}})
	hidden := s3Rec(at(50), "GetObject", ap, "shared/d.csv", ext, map[string]any{"resources": nil})
	c5Post(t, w, append(append([]map[string]any{}, mine...), e1, s1, u1, bare, listed, hidden,
		s3Rec(at(55), "GetObject", near, "drivers/licence 1.pdf", ext, nil))...)
	c5Post(t, other, s3Rec(at(0), "GetObject", bucket, "drivers/licence 1.pdf", ext, nil))

	ev := services.NewAgentEvidenceService(db)
	on := func(ws uuid.UUID, resource string) map[string]services.TrackingItem {
		t.Helper()
		items, _, err := ev.Tracking(ctx, ws, services.TrackingFilter{Resource: resource}, "", 200)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]services.TrackingItem{}
		for _, it := range items {
			out[it.EventID] = it
		}
		return out
	}
	id := func(r map[string]any) string { return r["eventID"].(string) }
	got := on(ws, "arn:aws:s3:::"+bucket)
	want := map[string]string{id(e1): "other_account", id(s1): "aws_service", id(u1): "unknown", id(bare): "other_account", id(listed): "other_account"}
	for _, r := range mine {
		want[id(r)] = "anonymous"
	}
	if len(got) != len(want) {
		t.Fatalf("%d calls on the bucket, want %d", len(got), len(want))
	}
	for k, kind := range want {
		it, ok := got[k]
		if !ok || it.Principal.ActorKind != kind || it.AccountID != c4Account {
			t.Fatalf("%s: actor %q in account %q, want %q", k, it.Principal.ActorKind, it.AccountID, kind)
		}
	}
	object := on(ws, "arn:aws:s3:::"+bucket+"/drivers/licence 1.pdf")
	if len(object) != 2 || object[id(first)].EventID == "" {
		t.Fatalf("one object, read twice, by its exact key: %d", len(object))
	}
	if n := len(on(ws, "arn:aws-us-gov:s3:::"+bucket)); n != 0 {
		t.Fatalf("the same name in another partition is another bucket: %d", n)
	}
	if n := len(on(other.g.ws, "arn:aws:s3:::"+bucket)); n != 1 {
		t.Fatalf("another workspace sees its own call only: %d", n)
	}
	for _, bad := range []string{"arn:aws:s3:::acme-*", "arn:aws:s3:::" + bucket + "/", bucket, "arn:aws:iam::" + c4Account + ":role/x"} {
		if _, _, err := ev.Tracking(ctx, ws, services.TrackingFilter{Resource: bad}, "", 10); err == nil {
			t.Fatalf("%q is not one bucket or object", bad)
		}
	}

	// An alert says the same of its caller, and offers no identity to stop when
	// the only caller was not signed in.
	alerts, _, err := services.NewAgentAlertService(db).List(ctx, ws, services.AgentAlertFilter{}, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	// Containment is there and would act, so what refuses is the caller itself.
	contain := newACLab(t).svc
	for _, a := range alerts {
		if a.PrincipalType != "AWSAccount" || a.ActorKind == "" || a.ActorKind == "unknown" {
			t.Fatalf("alert names its caller: %+v", a)
		}
		if a.ActorKind != "anonymous" {
			continue
		}
		if _, err := contain.StopFrom(ctx, ws, w.g.author, "alert", a.ID, services.StopFromRequest{Scope: "identity"}); err == nil || !strings.Contains(err.Error(), "no identity to stop") {
			t.Fatalf("an anonymous caller cannot be stopped: %v", err)
		}
	}

	cases := services.NewAgentCaseService(db)
	rows, _, err := cases.List(ctx, ws, services.AgentCaseFilter{}, "", 0)
	if err != nil || len(rows) == 0 {
		t.Fatalf("the anonymous read is an incident: %d %v", len(rows), err)
	}
	seen := map[string]bool{}
	for _, r := range rows {
		v, err := cases.Get(ctx, ws, r.ID)
		if err != nil {
			t.Fatal(err)
		}
		out, err := cases.Export(ctx, ws, r.ID, uuid.New())
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range v.Attribution.Identities {
			seen[i.PrincipalType+"/"+i.ActorKind+"/"+i.AccountID] = true
			if !strings.Contains(string(out.Bundle), `"actor_kind":"`+i.ActorKind+`"`) {
				t.Fatalf("the export says who it was: %s", i.ActorKind)
			}
		}
	}
	if !seen["AWSAccount/anonymous/"] || !seen["AWSAccount/other_account/"+external] || len(seen) != 2 {
		t.Fatalf("who the incidents name: %v", seen)
	}
}
