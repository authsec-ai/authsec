package awsdiscovery

import (
	"reflect"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
)

// What a trail records of S3 object calls is kept as AWS returned it: which
// buckets, reads or writes, and whether something narrows it. Never a key.
func TestSelectorsKeepTheS3DataSelection(t *testing.T) {
	field := func(name string, set func(*cttypes.AdvancedFieldSelector)) cttypes.AdvancedFieldSelector {
		f := cttypes.AdvancedFieldSelector{Field: aws.String(name)}
		set(&f)
		return f
	}
	equals := func(name string, v ...string) cttypes.AdvancedFieldSelector {
		return field(name, func(f *cttypes.AdvancedFieldSelector) { f.Equals = v })
	}
	adv := func(fs ...cttypes.AdvancedFieldSelector) []cttypes.AdvancedEventSelector {
		return []cttypes.AdvancedEventSelector{{FieldSelectors: append([]cttypes.AdvancedFieldSelector{
			equals("eventCategory", "Data"), equals("resources.type", S3ObjectDataType)}, fs...)}}
	}
	basic := func(rw cttypes.ReadWriteType, typ string, values ...string) []cttypes.EventSelector {
		return []cttypes.EventSelector{{ReadWriteType: rw, IncludeManagementEvents: aws.Bool(true),
			DataResources: []cttypes.DataResource{{Type: aws.String(typ), Values: values}}}}
	}
	s3 := func(read, write, all, narrowed bool, buckets ...string) []DataSelection {
		return []DataSelection{{Type: S3ObjectDataType, Read: read, Write: write, All: all, Narrowed: narrowed, Buckets: buckets}}
	}
	for name, c := range map[string]struct {
		basic []cttypes.EventSelector
		adv   []cttypes.AdvancedEventSelector
		want  []DataSelection
	}{
		"no selectors: management only": {},
		"every bucket":                  {basic: basic(cttypes.ReadWriteTypeAll, S3ObjectDataType, "arn:aws:s3"), want: s3(true, true, true, false)},
		"one bucket, writes":            {basic: basic(cttypes.ReadWriteTypeWriteOnly, S3ObjectDataType, "arn:aws:s3:::example-docs/"), want: s3(false, true, false, false, "example-docs")},
		"a key prefix is not kept":      {basic: basic(cttypes.ReadWriteTypeReadOnly, S3ObjectDataType, "arn:aws:s3:::example-docs/payroll/"), want: s3(true, false, false, true, "example-docs")},
		"a type without values":         {basic: basic(cttypes.ReadWriteTypeAll, S3ObjectDataType)},
		"advanced: every bucket":        {adv: adv(), want: s3(true, true, true, false)},
		"advanced: reads of two buckets": {adv: adv(equals("readOnly", "true"), field("resources.ARN", func(f *cttypes.AdvancedFieldSelector) {
			f.StartsWith = []string{"arn:aws:s3:::example-docs/", "arn:aws:s3:::example-logs/"}
		})), want: s3(true, false, false, false, "example-docs", "example-logs")},
		"advanced: one object": {adv: adv(equals("resources.ARN", "arn:aws:s3:::example-docs/a.txt")), want: s3(true, true, false, true, "example-docs")},
		"advanced: all but one": {adv: adv(field("resources.ARN", func(f *cttypes.AdvancedFieldSelector) {
			f.NotStartsWith = []string{"arn:aws:s3:::example-logs/"}
		})), want: s3(true, true, true, true)},
		"advanced: named operations": {adv: adv(equals("eventName", "DeleteObject")), want: s3(true, true, true, true)},
	} {
		if got := SelectorsFrom(c.basic, c.adv).Data; !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
	// Another service's data events are named by type, nothing more.
	lambda := SelectorsFrom(basic(cttypes.ReadWriteTypeAll, "AWS::Lambda::Function", "arn:aws:lambda"), nil).Data
	if got := OtherDataTypes(lambda); len(got) != 1 || got[0] != "AWS::Lambda::Function" || len(lambda[0].Buckets) != 0 {
		t.Errorf("lambda selection %+v", lambda)
	}
}
