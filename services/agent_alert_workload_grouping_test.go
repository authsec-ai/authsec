package services

import (
	"testing"

	"github.com/google/uuid"

	"github.com/authsec-ai/authsec/internal/agentruntime"
	"github.com/authsec-ai/authsec/internal/agentruntime/detect"
	"github.com/authsec-ai/authsec/models"
)

// AS-390: which sessions are a workload's runs, and which findings group.
func TestAgentAlertWorkloadSession(t *testing.T) {
	lambda := &agentAlertWorkload{ID: uuid.New(), RuntimeKind: models.WorkloadLambdaFunction, Name: "uberx-ureview"}
	ecs := &agentAlertWorkload{ID: uuid.New(), RuntimeKind: models.WorkloadECSTaskDefinition, Name: "orders"}
	role := "arn:aws:iam::111111111111:role/exec"
	sess := func(name string) agentruntime.Event {
		return agentruntime.Event{PrincipalType: "AssumedRole", SessionIssuerType: "Role", SessionIssuerARN: role,
			SessionName: name, AccessKeyID: "ASIAX", SourceIP: "10.0.0.1"}
	}
	cases := []struct {
		name string
		wl   *agentAlertWorkload
		e    agentruntime.Event
		want bool
	}{
		{"lambda session named after the function", lambda, sess("uberx-ureview"), true},
		{"another session name on the role", lambda, sess("botocore-session-1"), false},
		{"a person's session on the role", lambda, sess("alice@example.com"), false},
		{"no workload (shared role or none)", nil, sess("uberx-ureview"), false},
		{"ecs task session", ecs, sess("0123456789abcdef0123456789abcdef"), true},
		{"ecs, not a task id", ecs, sess("orders"), false},
		{"iam user", lambda, agentruntime.Event{PrincipalType: "IAMUser", PrincipalARN: "arn:aws:iam::111111111111:user/u",
			AccessKeyID: "AKIAX"}, false},
	}
	for _, c := range cases {
		if got := agentAlertWorkloadSession(c.wl, c.e); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestAgentAlertWorkloadGroupKey(t *testing.T) {
	wl := &agentAlertWorkload{ID: uuid.New(), RuntimeKind: models.WorkloadLambdaFunction, Name: "fn"}
	read := func(secret string) agentruntime.Event {
		return agentruntime.Event{EventSource: "secretsmanager.amazonaws.com", EventName: "GetSecretValue",
			RequestFacts: map[string]string{agentruntime.FactSecretID: secret}}
	}
	d1 := detect.Finding{Detection: detect.D1}
	a, a2, b := agentAlertWorkloadGroupKey(wl, d1, read("a")), agentAlertWorkloadGroupKey(wl, d1, read("a")), agentAlertWorkloadGroupKey(wl, d1, read("b"))
	if a == "" || a != a2 || a == b || len(a) > 128 {
		t.Fatalf("keys %q %q %q: same target same key, other target other key", a, a2, b)
	}
	other := &agentAlertWorkload{ID: uuid.New(), RuntimeKind: models.WorkloadLambdaFunction, Name: "fn"}
	if agentAlertWorkloadGroupKey(other, d1, read("a")) == a {
		t.Fatal("two workloads share a key")
	}
	if k := agentAlertWorkloadGroupKey(wl, detect.Finding{Detection: detect.RSecretSweep}, read("a")); k != "" {
		t.Fatalf("a behavioural rule grouped: %q", k)
	}
	noTarget := read("")
	if k := agentAlertWorkloadGroupKey(wl, d1, noTarget); k != "" {
		t.Fatalf("an unknown target grouped: %q", k)
	}
}
