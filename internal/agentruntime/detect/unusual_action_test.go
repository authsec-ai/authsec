package detect

import (
	"strings"
	"testing"
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// watched is an agent AuthSec has observed for days, which lists and reads a
// bucket and writes to DynamoDB.
func watched(days int) *Baseline {
	b := NewBaseline(c4Now.Add(-time.Duration(days) * 24 * time.Hour))
	for _, a := range []string{"s3:ListBuckets", "s3:GetBucketLocation", "dynamodb:CreateTable"} {
		b.Know(KindAction, a)
	}
	return b
}

func TestUnusualAction(t *testing.T) {
	ai := EvalContext{AI: true}
	ev := func(svc, name string, kv ...string) agentruntime.Event {
		return cfacts(cev(svc+".amazonaws.com", name, c4Now), kv...)
	}
	byService := ev("dynamodb", "DeleteTable")
	byService.InvokedBy = "cloudformation.amazonaws.com"
	for _, c := range []struct {
		name string
		days int
		x    EvalContext
		e    agentruntime.Event
		want bool
	}{
		{"deletes for the first time", 8, ai, ev("dynamodb", "DeleteTable"), true},
		{"first write in a new service", 8, ai, ev("ses", "CreateEmailIdentity"), true},
		{"changes a bucket's policy for the first time", 8, ai, ev("s3", "DeleteBucketPolicy"), true},

		{"observed for six days", 6, ai, ev("dynamodb", "DeleteTable"), false},
		{"not an agent", 8, EvalContext{Compute: true}, ev("dynamodb", "DeleteTable"), false},
		{"refused", 8, ai, cdenied(ev("dynamodb", "DeleteTable")), false},
		{"made by a service", 8, ai, byService, false},
		{"a new read", 8, ai, ev("ec2", "DescribeInstances"), false},
		{"a new write in a service it uses", 8, ai, ev("dynamodb", "UpdateTable"), false},
		{"a parameter that is not a secret", 8, ai, ev("ssm", "GetParameter"), false},
		{"a model call", 8, ai, ev("bedrock", "InvokeModel", agentruntime.FactModelID, "m"), false},
		{"a user, which D3 reports", 8, ai, ev("iam", "CreateUser"), false},
		{"a secret, which D1 reports", 8, ai, ev("secretsmanager", "GetSecretValue"), false},
		{"a new role, which D7 reports", 8, ai, ev("sts", "AssumeRole", agentruntime.FactRoleARN, "arn:aws:iam::111111111111:role/x"), false},
	} {
		fs := crun(watched(c.days), c.x, c.e)
		if chas(fs, RUnusualAction) != c.want {
			t.Errorf("%s: %+v, want fired %v", c.name, fs, c.want)
		}
		if strings.Contains(c.name, "which D") && len(fs) == 0 {
			t.Errorf("%s: nothing reports it", c.name)
		}
	}
	// Once: then it is known.
	b := watched(8)
	fs := crun(b, ai, ev("dynamodb", "DeleteTable"), ev("dynamodb", "DeleteTable"))
	if len(fs) != 1 || fs[0].Severity != SeverityMedium || !strings.Contains(fs[0].Detail, "dynamodb:DeleteTable (delete)") ||
		!strings.Contains(fs[0].Detail, "8 days") {
		t.Errorf("%+v", fs)
	}
	// A refused attempt does not teach it.
	if fs := crun(watched(8), ai, cdenied(ev("dynamodb", "DeleteTable")), ev("dynamodb", "DeleteTable")); !chas(fs, RUnusualAction) {
		t.Error("quiet after a refused attempt")
	}
	// Reported by the model rule, it is not reported twice.
	fs = crun(watched(8), ai, ev("bedrock", "InvokeModel"), ev("dynamodb", "DeleteTable"))
	if !chas(fs, RModelThenAct) || chas(fs, RUnusualAction) {
		t.Errorf("after a model call: %+v", fs)
	}
	// Turned off, it still learns.
	cfg := DefaultConfig()
	cfg.Disabled[RUnusualAction] = true
	b = watched(8)
	if fs := EvaluateCtx(cfg, b, ev("dynamodb", "DeleteTable"), c4Now, ai); len(fs) != 0 || !b.Seen(KindAction, "dynamodb:DeleteTable") {
		t.Errorf("turned off: %+v", fs)
	}
}
