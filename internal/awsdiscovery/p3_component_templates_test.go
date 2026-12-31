package awsdiscovery_test

import (
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/awsenforce/enforcetest"
)

// P3 Complete setup's component templates (wt/CONTRACT-aws-health.md §U.3),
// version 2026-12-19, pinned against the event stream template's trail and
// the detector feature list.

func TestP3ComponentTemplateVersions(t *testing.T) {
	if awsdiscovery.ComponentTemplateVersion != "2026-12-19" {
		t.Fatalf("version %s", awsdiscovery.ComponentTemplateVersion)
	}
	for name, src := range map[string]string{"trail": awsdiscovery.TrailTemplate, "guardduty": awsdiscovery.GuardDutyTemplate} {
		tpl := mustParse(t, name, src)
		if v := enforcetest.Dig(tpl, "Metadata", "AuthSec", "TemplateVersion"); v != awsdiscovery.ComponentTemplateVersion {
			t.Errorf("%s: metadata version %v", name, v)
		}
		if v := enforcetest.Dig(tpl, "Outputs", "TemplateVersion", "Value"); v != awsdiscovery.ComponentTemplateVersion {
			t.Errorf("%s: output version %v", name, v)
		}
		// Only ConnectorId and the fixed component marker; nothing NoEcho,
		// no secret, no ExternalId.
		params, _ := enforcetest.Dig(tpl, "Parameters").(map[string]any)
		var keys []string
		for k := range params {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if strings.Join(keys, ",") != "AuthSecComponent,ConnectorId" {
			t.Errorf("%s: parameters %v", name, keys)
		}
		allowed, _ := enforcetest.Dig(tpl, "Parameters", "AuthSecComponent", "AllowedValues").([]any)
		if len(allowed) != 1 || allowed[0] != name || enforcetest.Dig(tpl, "Parameters", "AuthSecComponent", "Default") != name {
			t.Errorf("%s: AuthSecComponent %v", name, allowed)
		}
		// Only AuthSec's own resources: no role, rule, destination or second stream.
		res, _ := enforcetest.Dig(tpl, "Resources").(map[string]any)
		for id, r := range res {
			typ := enforcetest.Dig(r, "Type")
			switch typ {
			case "AWS::S3::Bucket", "AWS::S3::BucketPolicy", "AWS::CloudTrail::Trail", "AWS::GuardDuty::Detector":
			default:
				t.Errorf("%s: unexpected resource %s %v", name, id, typ)
			}
		}
	}
}

func TestP3TrailTemplateMatchesEventStreamTrail(t *testing.T) {
	trail := mustParse(t, "trail", awsdiscovery.TrailTemplate)
	es := mustParse(t, "region", awsdiscovery.AgentEventStreamTemplate)
	for _, id := range []string{"AuthSecTrailBucket", "AuthSecTrailBucketPolicy"} {
		got, want := enforcetest.Dig(trail, "Resources", id, "Properties"), enforcetest.Dig(es, "Resources", id, "Properties")
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s differs from the event stream template's:\n%v\n%v", id, got, want)
		}
	}
	if enforcetest.Dig(trail, "Resources", "AuthSecTrailBucket", "DeletionPolicy") != "Retain" {
		t.Errorf("the bucket is not retained")
	}
	p := enforcetest.Dig(trail, "Resources", "AuthSecTrail", "Properties")
	for k, want := range map[string]any{"IsLogging": true, "IsMultiRegionTrail": true, "IncludeGlobalServiceEvents": true, "EnableLogFileValidation": true} {
		if got := enforcetest.Dig(p, k); got != want {
			t.Errorf("trail %s = %v", k, got)
		}
	}
	if got, want := enforcetest.Dig(p, "TrailName"), enforcetest.Dig(es, "Resources", "AuthSecTrail", "Properties", "TrailName"); !reflect.DeepEqual(got, want) {
		t.Errorf("trail name %v, want the event stream's %v (a duplicate must collide)", got, want)
	}
	sel, _ := enforcetest.Dig(p, "AdvancedEventSelectors").([]any)
	if len(sel) != 1 || !reflect.DeepEqual(enforcetest.Dig(sel[0], "FieldSelectors"), []any{map[string]any{"Field": "eventCategory", "Equals": []any{"Management"}}}) {
		t.Errorf("selectors %v: management events only, no data events", sel)
	}
	tags, _ := enforcetest.Dig(p, "Tags").([]any)
	if len(tags) != 2 || enforcetest.Dig(tags[0], "Key") != "authsec:managed-by" || enforcetest.Dig(tags[1], "Key") != "authsec:connector" {
		t.Errorf("tags %v", tags)
	}
}

func TestP3GuardDutyTemplateFeaturesDisabled(t *testing.T) {
	tpl := mustParse(t, "guardduty", awsdiscovery.GuardDutyTemplate)
	det := enforcetest.Dig(tpl, "Resources", "AuthSecGuardDutyDetector")
	if enforcetest.Dig(det, "Type") != "AWS::GuardDuty::Detector" || enforcetest.Dig(det, "Properties", "Enable") != true {
		t.Fatalf("detector %v", det)
	}
	feats, _ := enforcetest.Dig(det, "Properties", "Features").([]any)
	var names []string
	for _, f := range feats {
		names = append(names, sv(enforcetest.Dig(f, "Name")))
		if enforcetest.Dig(f, "Status") != "DISABLED" {
			t.Errorf("feature %v not DISABLED", enforcetest.Dig(f, "Name"))
		}
		add, _ := enforcetest.Dig(f, "AdditionalConfiguration").([]any)
		for _, a := range add {
			if enforcetest.Dig(a, "Status") != "DISABLED" {
				t.Errorf("setting %v not DISABLED", enforcetest.Dig(a, "Name"))
			}
		}
	}
	sort.Strings(names)
	want := append([]string{}, awsdiscovery.GuardDutyDetectorDisabledFeatures...)
	sort.Strings(want)
	if !reflect.DeepEqual(names, want) {
		t.Errorf("features %v, want %v", names, want)
	}
	// Same detector definition as the event stream template's.
	es := mustParse(t, "region", awsdiscovery.AgentEventStreamTemplate)
	if !reflect.DeepEqual(enforcetest.Dig(det, "Properties"), enforcetest.Dig(es, "Resources", "AuthSecGuardDutyDetector", "Properties")) {
		t.Errorf("detector differs from the event stream template's")
	}
}

func TestP3ComponentQuickCreate(t *testing.T) {
	base := awsdiscovery.CallbackConfig{TemplateBaseURL: "https://b.example.com"}
	u := base.ComponentTemplateURL(awsdiscovery.TrailTemplateFile)
	if u != "https://b.example.com/aws/components/2026-12-19/authsec-aws-trail.yaml" {
		t.Fatalf("url %s", u)
	}
	link, err := awsdiscovery.ComponentQuickCreateURL(awsdiscovery.TrailTemplateFile, "us-east-1", u, awsdiscovery.TrailStackName("3c2f4e87"),
		map[string]string{"ConnectorId": "3c2f4e87-6c23-478b-ab22-1a1b5ad09395"})
	if err != nil || !strings.Contains(link, "stackName=AuthSec-Trail-3c2f4e87") {
		t.Fatalf("link %s %v", link, err)
	}
	if _, err := awsdiscovery.ComponentQuickCreateURL(awsdiscovery.GuardDutyTemplateFile, "us-east-1", u, "AuthSec-GuardDuty-x-us-east-1",
		map[string]string{"EventSecret": "x"}); err == nil {
		t.Errorf("an undeclared parameter was accepted")
	}
	if (awsdiscovery.CallbackConfig{}).ComponentTemplateURL(awsdiscovery.TrailTemplateFile) != "" {
		t.Errorf("a URL without a base")
	}
}
