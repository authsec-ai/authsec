package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/services"
)

// SecOps N2 (PR #114 review §2, SPEC-authsec-iga-backend §5.1, §8 "Redacted
// export"): raw_hash is over the record's canonical JSON, so a body that went
// through Postgres jsonb (keys reordered) re-hashes to it after
// canonicalisation, and the body as a case export carries it hashes to it as
// it stands. A version 2 row (hashed over Go's encoding before N2) still
// verifies under its own algorithm, and the export says which one applies.
// Needs IGA_TEST_DSN (skipped otherwise).
func TestN2EvidenceCanonicalHashRoundTripsThroughJSONB(t *testing.T) {
	db := igaDB(t)
	if ok, reason := services.AgentEvidenceStatus(db); !ok {
		t.Skipf("evidence schema not present: %s", reason)
	}
	a := p3NewGov(t, db, "n2-canon")
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)

	// Through the evidence writer (redact, then hash, then insert), with
	// values Go's encoder and jsonb write differently: HTML characters,
	// U+2028, non-ASCII, a control character, and many keys to reorder.
	e := agentruntime.Event{EventID: "n2-canon-" + uuid.NewString()[:8], EventTime: now.Add(-3 * time.Second),
		EventSource: "lambda.amazonaws.com", EventName: "UpdateFunctionConfiguration20150331v2", EventType: "AwsApiCall",
		AccountID: "111111111111", Region: "eu-west-1", PrincipalType: "AssumedRole",
		PrincipalARN: "arn:aws:sts::111111111111:assumed-role/deploy/ci", AccessKeyID: "ASIAEXAMPLEN2CANON01",
		SessionIssuerARN: "arn:aws:iam::111111111111:role/deploy", SessionName: "ci <run> & café x\ttab",
		SourceIP: "198.51.100.9", UserAgent: "aws-sdk-go-v2/1.30 <b>&amp; ü",
		RequestFacts: map[string]string{agentruntime.FactPassedRole: "arn:aws:iam::111111111111:role/web",
			agentruntime.FactLambdaChange: "role,layers", agentruntime.FactFunction: "api-<prod>"}}
	if err := services.NewAgentEvidenceSink(db).Process(ctx, a.ws, a.conn, []agentruntime.Event{e}); err != nil {
		t.Fatal(err)
	}
	var row struct {
		Body          string
		RawHash       string
		RecordVersion int
	}
	if err := db.Raw(`SELECT body::text AS body, raw_hash, record_version FROM agent_evidence_event WHERE workspace_id = ? AND event_id = ?`,
		a.ws, e.EventID).Scan(&row).Error; err != nil || row.RawHash == "" {
		t.Fatalf("row: %v %+v", err, row)
	}
	if row.RecordVersion != agentruntime.EvidenceRecordVersion || agentruntime.EvidenceRecordVersion != 3 {
		t.Fatalf("record_version %d", row.RecordVersion)
	}
	canon, err := agentruntime.CanonicalJSON([]byte(row.Body))
	if err != nil {
		t.Fatal(err)
	}
	if agentruntime.RawHash(canon) != row.RawHash || !agentruntime.VerifyRecordHash([]byte(row.Body), row.RawHash) {
		t.Fatalf("the jsonb body does not re-hash to raw_hash:\n%s\n%s", row.Body, canon)
	}
	if again, _ := agentruntime.CanonicalJSON(canon); !bytes.Equal(again, canon) {
		t.Error("the canonical form is not a fixed point")
	}
	if !bytes.Contains(canon, []byte("<b>&amp;")) || !bytes.Contains(canon, []byte(" ")) {
		t.Errorf("canonical form escapes what it must keep: %s", canon)
	}

	// The export form: the bundle is canonicalised as a whole, and the
	// record's body in it, as it stands, hashes to raw_hash.
	rows, _, err := services.NewAgentEvidenceService(db).List(ctx, a.ws, services.AgentEvidenceFilter{}, "", 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("list: %v %d", err, len(rows))
	}
	entry := services.AgentCaseTimelineEntry{AgentEvidenceEvent: rows[0], HashAlgorithm: agentruntime.RecordHashAlgorithm(rows[0].RecordVersion)}
	raw, err := json.Marshal(map[string]any{"format": services.AgentCaseExportFormat, "records": []services.AgentCaseTimelineEntry{entry}})
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := services.AgentCaseCanonicalJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Records []struct {
			Body          json.RawMessage `json:"body"`
			RawHash       string          `json:"raw_hash"`
			HashAlgorithm string          `json:"hash_algorithm"`
		} `json:"records"`
	}
	if err := json.Unmarshal(bundle, &got); err != nil || len(got.Records) != 1 {
		t.Fatalf("bundle: %v", err)
	}
	r := got.Records[0]
	if r.HashAlgorithm != agentruntime.HashCanonicalJSON || agentruntime.RawHash(r.Body) != r.RawHash || r.RawHash != row.RawHash {
		t.Fatalf("exported body does not hash to raw_hash (%s): %s", r.HashAlgorithm, r.Body)
	}

	// An existing version 2 row (Go's encoding of the record, as written
	// before N2) keeps its algorithm: it verifies, and says which.
	old := agentruntime.NewEvidenceRecord(e, agentruntime.DeliveryAWSStream, a.conn, now)
	old.V, old.EventID = 2, "n2-v2-"+uuid.NewString()[:8]
	v2body, _ := json.Marshal(old)
	v2hash := agentruntime.RawHash(v2body)
	if err := db.Exec(`INSERT INTO agent_evidence_event (workspace_id, provider, source, event_id, connector_id, event_time, raw_hash, body, record_version)
	                   VALUES (?, 'aws', 'aws_stream', ?, ?, ?, ?, ?::jsonb, 2)`, a.ws, old.EventID, a.conn, e.EventTime, v2hash, string(v2body)).Error; err != nil {
		t.Fatal(err)
	}
	var v2 struct {
		Body          string
		RecordVersion int
	}
	db.Raw(`SELECT body::text AS body, record_version FROM agent_evidence_event WHERE workspace_id = ? AND event_id = ?`, a.ws, old.EventID).Scan(&v2)
	if !agentruntime.VerifyRecordHash([]byte(v2.Body), v2hash) || !agentruntime.VerifyRecordHashVersion(v2.RecordVersion, []byte(v2.Body), v2hash) {
		t.Errorf("a version 2 row no longer verifies: %s", v2.Body)
	}
	if agentruntime.RecordHashAlgorithm(v2.RecordVersion) != agentruntime.HashGoStructJSON {
		t.Errorf("version 2 algorithm %q", agentruntime.RecordHashAlgorithm(v2.RecordVersion))
	}
	// Version 2 bodies are not canonical-JSON hashes (the algorithms differ).
	if c2, _ := agentruntime.CanonicalJSON([]byte(v2.Body)); agentruntime.RawHash(c2) == v2hash {
		t.Log("note: this version 2 body happens to be canonical")
	}
}
