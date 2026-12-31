package awsdiscovery

import (
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
)

// S3ObjectDataType is CloudTrail's resource type of S3 object calls
// (GetObject, PutObject, DeleteObject ...).
const S3ObjectDataType = "AWS::S3::Object"

// DataSelection is one selection of data events a trail records. Bucket names
// only: never an object key or prefix.
type DataSelection struct {
	Type  string `json:"type"` // CloudTrail's resource type
	Read  bool   `json:"read"`
	Write bool   `json:"write"`
	// All: every resource of the type. Otherwise, for S3, Buckets are the ones
	// selected ("name*" when the selector matches bucket names by prefix).
	All     bool     `json:"all"`
	Buckets []string `json:"buckets,omitempty"`
	// Narrowed: the selection leaves some calls out (a key prefix, named
	// operations or callers, or resources it excludes).
	Narrowed bool `json:"narrowed"`
}

// dataSelections are the data events basic and advanced selectors record.
func dataSelections(basic []cttypes.EventSelector, advanced []cttypes.AdvancedEventSelector) []DataSelection {
	var out []DataSelection
	for _, s := range basic {
		for _, r := range s.DataResources {
			// AWS records nothing for a resource type without values.
			if len(r.Values) == 0 {
				continue
			}
			d := DataSelection{Type: aws.ToString(r.Type), Read: s.ReadWriteType != cttypes.ReadWriteTypeWriteOnly,
				Write: s.ReadWriteType != cttypes.ReadWriteTypeReadOnly}
			d.selectARNs(r.Values, true)
			out = append(out, d)
		}
	}
	for _, s := range advanced {
		out = append(out, advancedDataSelections(s)...)
	}
	return out
}

func advancedDataSelections(s cttypes.AdvancedEventSelector) []DataSelection {
	d := DataSelection{Read: true, Write: true, All: true}
	data := false
	var types []string
	for _, f := range s.FieldSelectors {
		excludes := len(f.NotEquals)+len(f.NotStartsWith)+len(f.NotEndsWith)+len(f.EndsWith) > 0
		switch aws.ToString(f.Field) {
		case "eventCategory":
			for _, v := range f.Equals {
				data = data || strings.EqualFold(v, "Data")
			}
		case "resources.type":
			types = append(types, f.Equals...)
		case "readOnly":
			if len(f.Equals) == 1 {
				d.Read = strings.EqualFold(f.Equals[0], "true")
				d.Write = !d.Read
			}
		case "resources.ARN":
			d.Narrowed = d.Narrowed || excludes
			if len(f.Equals)+len(f.StartsWith) > 0 {
				d.All = false
				d.selectARNs(f.StartsWith, true)
				d.selectARNs(f.Equals, false)
			}
		default:
			d.Narrowed = true
		}
	}
	if !data {
		return nil
	}
	var out []DataSelection
	for _, t := range types {
		x := d
		x.Type = t
		if t != S3ObjectDataType {
			x.Buckets = nil
		}
		out = append(out, x)
	}
	return out
}

// selectARNs adds the resources ARNs name. prefix: they match the start of a
// resource's ARN; otherwise one whole object.
func (d *DataSelection) selectARNs(arns []string, prefix bool) {
	for _, arn := range arns {
		p := strings.SplitN(strings.TrimSpace(arn), ":", 6)
		if len(p) < 3 || p[2] != "s3" {
			// Another service: which resources isn't read, only that some are.
			d.All = d.All || prefix && len(p) <= 3
			continue
		}
		resource := ""
		if len(p) == 6 {
			resource = p[5]
		}
		bucket, key, whole := strings.Cut(resource, "/")
		switch {
		case bucket == "":
			d.All = true
			continue
		case !whole && prefix:
			bucket += "*"
		case key != "" || !prefix:
			d.Narrowed = true
		}
		d.Buckets = append(d.Buckets, bucket)
	}
	slices.Sort(d.Buckets)
	d.Buckets = slices.Compact(d.Buckets)
}

// OtherDataTypes are the resource types other than S3 objects that selections
// record, sorted.
func OtherDataTypes(selections []DataSelection) []string {
	var out []string
	for _, d := range selections {
		if d.Type != "" && d.Type != S3ObjectDataType {
			out = append(out, d.Type)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
