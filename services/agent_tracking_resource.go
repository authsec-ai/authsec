package services

import (
	"regexp"
	"strings"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// Calls on one S3 bucket or object, matched on what the evidence record
// itself names. It is a filter, not a resolved target: it changes no
// sensitivity and no decision.
//
// A bucket name belongs to one bucket at a time in a partition, whoever owns
// it, so a name is enough inside the call's partition. A request through an
// access point names the access point: it matches only when AWS also listed the
// bucket. A key is compared exactly as recorded: nothing is decoded, folded or
// taken as a pattern, and the version a call asked for is not recorded.

var (
	s3BucketName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{1,253}[A-Za-z0-9]$`)
	s3Partitions = map[string]string{ // SQL for records of the partition, by their region
		"aws":        `(region NOT LIKE 'cn-%' AND region NOT LIKE 'us-gov-%')`,
		"aws-cn":     `(region LIKE 'cn-%')`,
		"aws-us-gov": `(region LIKE 'us-gov-%')`,
	}
)

// trackingResourceSQL is the condition on agent_evidence_event rows for the S3
// bucket or object arn names; ok false when arn is neither.
func trackingResourceSQL(arn string) (string, []any, bool) {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" || parts[2] != "s3" || parts[3] != "" || parts[4] != "" {
		return "", nil, false
	}
	inPartition, ok := s3Partitions[parts[1]]
	bucket, key, object := strings.Cut(parts[5], "/")
	if !ok || !s3BucketName.MatchString(bucket) || (object && key == "") {
		return "", nil, false
	}
	if agentruntime.RedactFree(key) != key { // recorded otherwise, so several keys could read the same
		return "", nil, false
	}
	const (
		named  = `body->'facts'->>'bucket' = ?`
		listed = `body @> jsonb_build_object('resources', jsonb_build_array(?::text))`
		within = `EXISTS (SELECT 1 FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(body->'resources') = 'array'
		                 THEN body->'resources' ELSE '[]'::jsonb END) r WHERE starts_with(r, ?))`
	)
	q := `event_source = 's3.amazonaws.com' AND `
	if object {
		return q + `((` + named + ` AND body->'facts'->>'object_key' = ? AND ` + inPartition + `) OR ` + listed + `)`,
			[]any{bucket, key, arn}, true
	}
	return q + `((` + named + ` AND ` + inPartition + `) OR ` + listed + ` OR ` + within + `)`,
		[]any{bucket, arn, arn + "/"}, true
}

// trackingAlertSQL is the condition on agent_evidence_event rows for the calls
// alert's rule matched, in ws alone: the event ids it cites, and those of the
// stored decisions made while it was open that name it. The alert keeps at
// most 50 references; the decisions name them all.
func trackingAlertSQL(ws, alert uuid.UUID, decisions bool) (string, []any) {
	q := `event_id IN (SELECT btrim(r.ref->>'event_id') FROM agent_alert a
	                    CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(a.evidence) = 'array' THEN a.evidence ELSE '[]'::jsonb END) AS r(ref)
	                   WHERE a.workspace_id = ? AND a.id = ?`
	args := []any{ws, alert}
	if decisions {
		q += ` UNION SELECT d.event_id FROM agent_alert a
		         JOIN agent_tracking_decision d ON d.workspace_id = a.workspace_id AND d.event_time BETWEEN a.first_seen AND a.last_seen
		        WHERE a.workspace_id = ? AND a.id = ? AND d.provider = 'aws'
		          AND d.observed @> jsonb_build_object('detections', jsonb_build_array(jsonb_build_object('alert_id', a.id::text)))`
		args = append(args, ws, alert)
	}
	return q + `)`, args
}
