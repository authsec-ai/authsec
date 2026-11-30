package services

import (
	"strings"
	"testing"
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/internal/awsactions"
	"github.com/authsec-ai/authsec/internal/igaread"
)

// Batch 3 wiring (secops_b3_wiring.go): every hook is installed by
// InstallSecOpsWiring's batch 3 step, and C3's classifier decides C4's
// R-MODEL-THEN-ACT.

func resetB3Wiring() {
	detect.SetActionClassifier(nil)
	SetExposureReachSource(nil)
	SetLogSecretSearchSource(nil)
	SetGuardDutyFindingSink(nil)
}

func TestB3WiringInstallsEveryHook(t *testing.T) {
	resetB3Wiring()
	t.Cleanup(resetB3Wiring)
	if guardDutySink() != nil || exposureReachSource().Name() != ExposureReachFallbackName ||
		logSecretSearchSource().Name() != (alertLogSearchSource{}).Name() {
		t.Fatal("defaults before the wiring")
	}
	installSecOpsBatch3Wiring(nil)
	if guardDutySink() == nil {
		t.Error("GuardDuty sink not installed")
	}
	if n := exposureReachSource().Name(); n != ExposureReachC3Name {
		t.Errorf("exposure reach source %q", n)
	}
	if n := logSecretSearchSource().Name(); n != (C4LogSecretSearchSource{}).Name() {
		t.Errorf("log search source %q", n)
	}
}

func b3Event(src, name string, at time.Time) agentruntime.Event {
	return agentruntime.Event{EventID: src + name + at.String(), EventTime: at, EventSource: src, EventName: name,
		EventType: "AwsApiCall", AccountID: "111111111111", Region: "us-east-1", SourceIP: "198.51.100.7",
		UserAgent: "aws-cli/2.15.0", PrincipalType: "AssumedRole", PrincipalARN: "arn:aws:sts::111111111111:assumed-role/fn/s",
		PrincipalAccountID: "111111111111"}
}

func b3ModelThenAct(now time.Time, action agentruntime.Event) []detect.Finding {
	b := detect.NewBaseline(now.Add(-72 * time.Hour))
	x := detect.EvalContext{Compute: true}
	out := detect.EvaluateCtx(detect.DefaultConfig(), b, b3Event("bedrock.amazonaws.com", "Converse", now), now, x)
	return append(out, detect.EvaluateCtx(detect.DefaultConfig(), b, action, now.Add(2*time.Minute), x)...)
}

func b3Has(fs []detect.Finding, id detect.ID) (detect.Finding, bool) {
	for _, f := range fs {
		if f.Detection == id {
			return f, true
		}
	}
	return detect.Finding{}, false
}

// kms:ScheduleKeyDeletion is "unknown" to C4's minimal classifier and
// "delete" to C3's: the rule fires only with C3's classifier installed.
func TestB3ClassifierDecidesModelThenAct(t *testing.T) {
	resetB3Wiring()
	t.Cleanup(resetB3Wiring)
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	act := b3Event("kms.amazonaws.com", "ScheduleKeyDeletion", now.Add(2*time.Minute))
	if _, ok := b3Has(b3ModelThenAct(now, act), detect.RModelThenAct); ok {
		t.Fatal("the minimal classifier already classes ScheduleKeyDeletion as sensitive; pick another action")
	}
	installSecOpsBatch3Wiring(nil)
	f, ok := b3Has(b3ModelThenAct(now, act), detect.RModelThenAct)
	if !ok || !strings.Contains(f.Detail, "(delete,") {
		t.Fatalf("R-MODEL-THEN-ACT with C3's class: %+v %v", f, ok)
	}
	// ec2:CreateKeyPair: write to the minimal classifier, credentials to C3.
	if f, ok := b3Has(b3ModelThenAct(now, b3Event("ec2.amazonaws.com", "CreateKeyPair", now.Add(2*time.Minute))),
		detect.RModelThenAct); !ok || !strings.Contains(f.Detail, "(credentials,") {
		t.Fatalf("CreateKeyPair: %+v %v", f, ok)
	}
}

func TestB3ClassifierFallsBackOnlyWhereC3IsUnknown(t *testing.T) {
	c := secopsActionClassifier{}
	for _, tc := range []struct{ src, action, want string }{
		{"secretsmanager.amazonaws.com", "GetSecretValue", "read"}, // C3-2: reading a secret is read
		{"kms.amazonaws.com", "ScheduleKeyDeletion", "delete"},
		{"iam.amazonaws.com", "AttachRolePolicy", "permissions"},
		{"monitoring.amazonaws.com", "DeleteAlarms", "delete"},  // eventSource monitoring = IAM cloudwatch
		{"guardduty.amazonaws.com", "DeleteDetector", "delete"}, // not in C3: C4's minimal class
	} {
		if got := c.ClassOf(tc.src, tc.action); got != tc.want {
			t.Errorf("%s %s: %q, want %q", tc.src, tc.action, got, tc.want)
		}
	}
	if awsactions.Classify("guardduty:DeleteDetector").Class != awsactions.ClassUnknown {
		t.Error("guardduty is now classed by C3; the fallback case needs another action")
	}
}

func TestB3ExposureReachFromC3KeepsDeniesAndBoundaries(t *testing.T) {
	v := &igaread.ReachView{Resources: []igaread.ReachResource{
		{Text: "arn:aws:s3:::payroll", State: igaread.ReachConfigured, Class: awsactions.ClassPermissions,
			ClassCounts:    map[awsactions.Class]int{awsactions.ClassPermissions: 1, awsactions.ClassRead: 2},
			Classification: &igaread.ReachClassification{CrownJewel: true}, Conditional: true,
			Paths: []igaread.ReachPath{{State: igaread.ReachConfigured, Policy: igaread.ReachPolicyRef{Name: "Dev"},
				Steps: []igaread.ReachStep{{Name: "dev"}, {Name: "AdminRole"}}}}},
		{Text: "arn:aws:kms:us-east-1:1:key/k", State: igaread.ReachDenied, Class: awsactions.ClassRead,
			ClassCounts: map[awsactions.Class]int{awsactions.ClassRead: 1}},
		{Text: "arn:aws:lambda:us-east-1:1:function:f", State: igaread.ReachOutsideBoundary, Class: awsactions.ClassWrite,
			ClassCounts: map[awsactions.Class]int{awsactions.ClassWrite: 1}},
	}, Limitations: []igaread.ReachLimitation{{Code: "scp", Text: "SCPs are not evaluated."}}}
	r := exposureReachFromC3(v)
	if !r.Known || r.Source != ExposureReachC3Name || strings.Join(r.Classes, ",") != "permissions,read" {
		t.Fatalf("reach %+v", r)
	}
	if len(r.Resources) != 1 || r.Resources[0].Ref != "arn:aws:s3:::payroll" || r.Resources[0].Path != "as AdminRole, policy Dev" {
		t.Fatalf("resources %+v", r.Resources)
	}
	if len(r.CrownJewels) != 1 || !r.CrownJewels[0].CrownJewel {
		t.Fatalf("crown jewels %+v", r.CrownJewels)
	}
	notes := strings.Join(r.Notes, "|")
	for _, want := range []string{"explicit deny", "permissions boundary", "SCPs are not evaluated.", "conditions are recorded"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes %q lack %q", notes, want)
		}
	}
	if !r.HasClass(ActionClassPermissions) || r.HasClass(ActionClassWrite) {
		t.Errorf("classes %v: the boundary-removed write must not count", r.Classes)
	}
}

func TestB3LogGroupARN(t *testing.T) {
	for _, tc := range []struct{ group, region, account, want string }{
		{"/aws/lambda/payments", "us-east-1", "111111111111", "arn:aws:logs:us-east-1:111111111111:log-group:/aws/lambda/payments"},
		{"arn:aws:logs:eu-west-1:1:log-group:/x:*", "", "", "arn:aws:logs:eu-west-1:1:log-group:/x"},
		{"/aws/lambda/payments", "", "111111111111", ""},
		{"", "us-east-1", "1", ""},
	} {
		if got := logGroupARN(tc.group, tc.region, tc.account); got != tc.want {
			t.Errorf("%q: %q, want %q", tc.group, got, tc.want)
		}
	}
}
