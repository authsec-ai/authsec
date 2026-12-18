package awsremediate_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/authsec-ai/authsec/internal/awsremediate"
	"github.com/authsec-ai/authsec/internal/awsremediate/remediatetest"
)

// PR #114 review fixes, L3 (review §1.5): every awsremediate op, with faults
// injected into the AWS fake, is written at most once per intent. The answer
// lost after AWS applied the write and a crash after the call both reconcile
// to applied (no second write); a call that never reached AWS reconciles to
// not_applied and only then is sent again; a target changed outside AuthSec
// meanwhile reconciles to unknown.

type l3Op struct {
	name   string
	method string // the fake writer's method (fault key)
	action string // the IAM action the fake records
	// setup builds a fresh account and the step.
	setup func(t *testing.T) (awsremediate.Account, *remediatetest.Account, awsremediate.Step)
	// outside changes the target outside AuthSec to neither state (nil: the
	// op has only two states).
	outside func(t *testing.T, a *remediatetest.Account, x *remediatetest.Exposure)
}

const l3Doc2 = `{"Version":"2012-10-17","Statement":[{"Sid":"Read","Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`
const l3Doc3 = `{"Version":"2012-10-17","Statement":[{"Sid":"Other","Effect":"Allow","Action":"sqs:*","Resource":"*"}]}`

func l3Account(t *testing.T) *remediatetest.Account { return fake(t) }

var l3x *remediatetest.Exposure // the exposure fake of the running case

func l3Ops() []l3Op {
	pol := "arn:aws:iam::" + acct + ":policy/S3Wide"
	retire := awsremediate.PolicyARN("aws", acct, "/authsec/remediation/", awsremediate.RetirePolicyName("AROA1", "abcd1234"))
	denyAll := `{"Version":"2012-10-17","Statement":[{"Sid":"AuthSecDenyAll","Effect":"Deny","Action":"*","Resource":"*"}]}`
	return []l3Op{
		{name: "detach_policy", method: "DetachPolicy", action: "iam:DetachRolePolicy",
			setup: func(t *testing.T) (awsremediate.Account, *remediatetest.Account, awsremediate.Step) {
				a := l3Account(t)
				a.AddPolicy(pol, s3Doc, nil)
				a.AddRole("agent-role", nil).Attached = []string{pol}
				p, _ := awsremediate.PrincipalOf(a.RoleARN("agent-role"))
				return a.Session("s"), a, awsremediate.DetachStep(p, pol)
			}},
		{name: "attach_policy", method: "AttachPolicy", action: "iam:AttachRolePolicy",
			setup: func(t *testing.T) (awsremediate.Account, *remediatetest.Account, awsremediate.Step) {
				a := l3Account(t)
				// F3: the only attach the role makes is the stack's own
				// deny-all policy.
				a.AddRole("agent-role", nil)
				p, _ := awsremediate.PrincipalOf(a.RoleARN("agent-role"))
				return a.Session("s"), a, awsremediate.AttachStep(p, a.RetireDenyARN())
			}},
		{name: "put_inline_policy", method: "PutInlinePolicy", action: "iam:PutRolePolicy",
			setup: func(t *testing.T) (awsremediate.Account, *remediatetest.Account, awsremediate.Step) {
				a := l3Account(t)
				a.AddRole("agent-role", nil).Inline["inline-s3"] = s3Doc
				p, _ := awsremediate.PrincipalOf(a.RoleARN("agent-role"))
				st, err := awsremediate.PutInlineStep(p, "inline-s3", s3Doc, l3Doc2)
				if err != nil {
					t.Fatal(err)
				}
				return a.Session("s"), a, st
			},
			outside: func(t *testing.T, a *remediatetest.Account, _ *remediatetest.Exposure) {
				a.Principals[a.RoleARN("agent-role")].Inline["inline-s3"] = l3Doc3
			}},
		{name: "delete_inline_policy", method: "DeleteInlinePolicy", action: "iam:DeleteRolePolicy",
			setup: func(t *testing.T) (awsremediate.Account, *remediatetest.Account, awsremediate.Step) {
				a := l3Account(t)
				a.AddRole("agent-role", nil).Inline["only"] = s3Doc
				p, _ := awsremediate.PrincipalOf(a.RoleARN("agent-role"))
				st, err := awsremediate.DeleteInlineStep(p, "only", s3Doc)
				if err != nil {
					t.Fatal(err)
				}
				return a.Session("s"), a, st
			},
			outside: func(t *testing.T, a *remediatetest.Account, _ *remediatetest.Exposure) {
				a.Principals[a.RoleARN("agent-role")].Inline["only"] = l3Doc3
			}},
		{name: "create_policy_version", method: "CreatePolicyVersion", action: "iam:CreatePolicyVersion",
			setup: func(t *testing.T) (awsremediate.Account, *remediatetest.Account, awsremediate.Step) {
				a := l3Account(t)
				p := a.AddPolicy(pol, s3Doc, nil)
				v, doc := p.Default()
				st, err := awsremediate.PolicyVersionStep(pol, v, doc, l3Doc2)
				if err != nil {
					t.Fatal(err)
				}
				return a.Session("s"), a, st
			},
			outside: func(t *testing.T, a *remediatetest.Account, _ *remediatetest.Exposure) {
				if _, err := a.Session("someone").CreatePolicyVersion(context.Background(), pol, l3Doc3, true); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "delete_policy_version", method: "DeletePolicyVersion", action: "iam:DeletePolicyVersion",
			setup: func(t *testing.T) (awsremediate.Account, *remediatetest.Account, awsremediate.Step) {
				a := l3Account(t)
				a.AddPolicy(pol, s3Doc, nil)
				st, err := awsremediate.DeletePolicyVersionStep(pol, "v1", s3Doc)
				if err != nil {
					t.Fatal(err)
				}
				return a.Session("s"), a, st
			}},
		{name: "create_policy", method: "CreatePolicy", action: "iam:CreatePolicy",
			setup: func(t *testing.T) (awsremediate.Account, *remediatetest.Account, awsremediate.Step) {
				a := l3Account(t)
				st, err := awsremediate.CreatePolicyStep(retire, "/authsec/remediation/", awsremediate.RetirePolicyName("AROA1", "abcd1234"),
					denyAll, map[string]string{"ManagedBy": "AuthSec"})
				if err != nil {
					t.Fatal(err)
				}
				return a.Session("s"), a, st
			},
			outside: func(t *testing.T, a *remediatetest.Account, _ *remediatetest.Exposure) {
				a.AddPolicy(retire, l3Doc3, nil)
			}},
		{name: "deactivate_access_key", method: "UpdateAccessKey", action: "iam:UpdateAccessKey",
			setup: func(t *testing.T) (awsremediate.Account, *remediatetest.Account, awsremediate.Step) {
				a := l3Account(t)
				a.AddUser("bot", nil, awsremediate.AccessKey{ID: "AKIAOLD0000000000001", Active: true})
				p, _ := awsremediate.PrincipalOf(a.UserARN("bot"))
				return a.Session("s"), a, awsremediate.DeactivateKeyStep(p, "AKIAOLD0000000000001", true)
			}},
		{name: "rotate_secret", method: "RotateSecret", action: "secretsmanager:RotateSecret",
			setup: func(t *testing.T) (awsremediate.Account, *remediatetest.Account, awsremediate.Step) {
				a := l3Account(t)
				sec := a.AddSecret("db-password", nil, true)
				info, _ := a.DescribeSecret(context.Background(), sec.ARN)
				return a.Session("s"), a, awsremediate.RotateSecretStep(*info)
			},
			outside: func(t *testing.T, a *remediatetest.Account, _ *remediatetest.Exposure) {
				// The secret's own schedule rotates it meanwhile.
				if _, err := a.Session("schedule").RotateSecret(context.Background(), a.SecretARN("db-password"), ""); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "cognito_admin_only_signup", method: "UpdateUserPoolAdminOnly", action: "cognito-idp:UpdateUserPool",
			setup: func(t *testing.T) (awsremediate.Account, *remediatetest.Account, awsremediate.Step) {
				x := c6Fake(t)
				l3x = x
				p := x.AddUserPool("us-east-1", "us-east-1_open", false)
				cfg, _ := x.DescribeUserPoolConfig(context.Background(), p.ARN)
				return x.Session("s"), x.Account, awsremediate.AdminOnlySignUpStep(*cfg)
			}},
		{name: "cognito_disable_unauthenticated", method: "UpdateIdentityPoolUnauthenticated", action: "cognito-identity:UpdateIdentityPool",
			setup: func(t *testing.T) (awsremediate.Account, *remediatetest.Account, awsremediate.Step) {
				x := c6Fake(t)
				l3x = x
				p := x.AddIdentityPool("us-east-1", "us-east-1:guests", true, map[string]string{"unauthenticated": "arn:aws:iam::111122223333:role/guest"})
				cfg, _ := x.DescribeIdentityPoolConfig(context.Background(), p.ARN)
				return x.Session("s"), x.Account, awsremediate.DisableUnauthenticatedStep(*cfg)
			}},
		{name: "cognito_set_identity_pool_roles", method: "SetIdentityPoolRoles", action: "cognito-identity:SetIdentityPoolRoles",
			setup: func(t *testing.T) (awsremediate.Account, *remediatetest.Account, awsremediate.Step) {
				x := c6Fake(t)
				l3x = x
				p := x.AddIdentityPool("us-east-1", "us-east-1:roles", false, map[string]string{
					"authenticated": "arn:aws:iam::111122223333:role/admin", "unauthenticated": "arn:aws:iam::111122223333:role/guest"})
				cfg, _ := x.DescribeIdentityPoolConfig(context.Background(), p.ARN)
				return x.Session("s"), x.Account, awsremediate.SetRolesStep(*cfg, map[string]string{"authenticated": "arn:aws:iam::111122223333:role/admin"})
			},
			outside: func(t *testing.T, _ *remediatetest.Account, x *remediatetest.Exposure) {
				for _, p := range x.IdentityPools {
					p.Roles = map[string]string{"authenticated": "arn:aws:iam::111122223333:role/other"}
				}
			}},
		{name: "bucket_block_public_access", method: "PutBucketPublicAccessBlock", action: "s3:PutBucketPublicAccessBlock",
			setup: func(t *testing.T) (awsremediate.Account, *remediatetest.Account, awsremediate.Step) {
				x := c6Fake(t)
				l3x = x
				x.AddBucket("open-bucket", "us-east-1")
				b, _ := x.GetBucketPublicAccessBlock(context.Background(), "open-bucket", "us-east-1")
				return x.Session("s"), x.Account, awsremediate.BlockPublicAccessStep("arn:aws:s3:::open-bucket", *b)
			},
			outside: func(t *testing.T, _ *remediatetest.Account, x *remediatetest.Exposure) {
				x.Buckets["open-bucket"].Block = awsremediate.BucketBlock{Bucket: "open-bucket", Region: "us-east-1", Configured: true, BlockPublicAcls: true}
			}},
	}
}

// l3Apply prepares the intent and applies under faults, recovering an
// injected crash.
func l3Apply(t *testing.T, e *awsremediate.Engine, st *awsremediate.Step, attempt int) (in awsremediate.Intent, err error, crashed bool) {
	t.Helper()
	ctx := context.Background()
	in, perr := e.PrepareIntent(ctx, st, attempt, time.Now())
	if perr != nil {
		t.Fatalf("intent: %v", perr)
	}
	func() {
		defer func() {
			if p := recover(); p != nil {
				if _, ok := p.(remediatetest.Crash); !ok {
					panic(p)
				}
				crashed = true
			}
		}()
		var out map[string]any
		out, err = e.ApplyIntent(ctx, st, in, nil)
		for k, v := range out {
			st.After[k] = v
		}
	}()
	return in, err, crashed
}

func TestL3EveryOpReconcilesInsteadOfWritingTwice(t *testing.T) {
	ctx := context.Background()
	for _, op := range l3Ops() {
		op := op
		t.Run(op.name, func(t *testing.T) {
			// F3: an op the least-privilege role may not make is refused by
			// the engine before AWS is called, with or without an intent:
			// there is never an outcome to reconcile.
			if acct, a, st := op.setup(t); awsremediate.PreparedOnlyReason(st) != "" {
				e := &awsremediate.Engine{A: acct}
				if err := e.Check(ctx, &st); awsremediate.CodeOf(err) != awsremediate.CodePreparedOnly {
					t.Fatalf("prepared-only op checked: %v", err)
				}
				if _, err := e.ApplyIntent(ctx, &st, awsremediate.Intent{"op": st.Op}, nil); awsremediate.CodeOf(err) != awsremediate.CodePreparedOnly {
					t.Fatalf("prepared-only op applied: %v", err)
				}
				if n := a.Writes(op.action); n != 0 {
					t.Fatalf("%d writes of %s", n, op.action)
				}
				return
			}
			// 1. The answer is lost after AWS applied it; 2. the process
			// crashes after the call returned. Both reconcile to applied: no
			// second write.
			for _, fault := range []string{"lose", "crash"} {
				acct, a, st := op.setup(t)
				f := remediatetest.NewFaults()
				if fault == "lose" {
					f.Set(f.Lose, op.method, 1)
				} else {
					f.Set(f.Crash, op.method, 1)
				}
				e := &awsremediate.Engine{A: f.Wrap(acct)}
				if err := e.Check(ctx, &st); err != nil {
					t.Fatalf("%s: check: %v", fault, err)
				}
				in, err, crashed := l3Apply(t, e, &st, 1)
				if fault == "lose" && !awsremediate.OutcomeUnknown(err) {
					t.Fatalf("lose: a lost answer must be an unknown outcome, got %v", err)
				}
				if fault == "crash" && !crashed {
					t.Fatalf("crash: no crash")
				}
				rec, err := e.Reconcile(ctx, &st, in)
				if err != nil || rec.Result != awsremediate.ReconcileApplied {
					t.Fatalf("%s: reconcile %+v %v", fault, rec, err)
				}
				for k, v := range rec.After {
					st.After[k] = v
				}
				if ok, _, err := awsremediate.Readback(ctx, acct, &st); err != nil || !ok {
					t.Fatalf("%s: readback after reconcile: %v %v", fault, ok, err)
				}
				if n := a.Writes(op.action); n != 1 {
					t.Fatalf("%s: %d writes of %s, want 1", fault, n, op.action)
				}
			}
			// 3. The call never reached AWS: not_applied, and only then sent
			// again, once.
			acct, a, st := op.setup(t)
			f := remediatetest.NewFaults()
			f.Set(f.Drop, op.method, 1)
			e := &awsremediate.Engine{A: f.Wrap(acct)}
			in, err, _ := l3Apply(t, e, &st, 1)
			if !awsremediate.OutcomeUnknown(err) {
				t.Fatalf("drop: want an unknown outcome, got %v", err)
			}
			rec, err := e.Reconcile(ctx, &st, in)
			if err != nil || rec.Result != awsremediate.ReconcileNotApplied {
				t.Fatalf("drop: reconcile %+v %v", rec, err)
			}
			if err := e.Check(ctx, &st); err != nil {
				t.Fatalf("drop: check before the retry: %v", err)
			}
			if _, err, _ := l3Apply(t, e, &st, 2); err != nil {
				t.Fatalf("drop: retry: %v", err)
			}
			if n := a.Writes(op.action); n != 1 {
				t.Fatalf("drop: %d writes, want 1", n)
			}
			// 4. Changed outside AuthSec while the call's answer was lost:
			// unknown, never written again.
			if op.outside == nil {
				return
			}
			l3x = nil
			acct, a, st = op.setup(t)
			f = remediatetest.NewFaults()
			f.Set(f.Drop, op.method, 1)
			e = &awsremediate.Engine{A: f.Wrap(acct)}
			in, _, _ = l3Apply(t, e, &st, 1)
			op.outside(t, a, l3x)
			if rec, err := e.Reconcile(ctx, &st, in); err != nil || rec.Result != awsremediate.ReconcileUnknown {
				t.Fatalf("outside change: reconcile %+v %v", rec, err)
			}
		})
	}
}

// Reviewer example (review §1.5, verbatim): "The check for rotate_secret only
// tests that rotation is enabled. A crash after RotateSecret therefore
// rotates the secret twice." The intent's ClientRequestToken is the new
// version's id: the reconcile finds it and nothing rotates again.
func TestL3RotateSecretCrashAfterRotateSecretRotatesOnce(t *testing.T) {
	ctx := context.Background()
	a := fake(t)
	sec := a.AddSecret("db-password", nil, true)
	info, _ := a.DescribeSecret(ctx, sec.ARN)
	st := awsremediate.RotateSecretStep(*info)
	f := remediatetest.NewFaults()
	f.Set(f.Crash, "RotateSecret", 1)
	e := &awsremediate.Engine{A: f.Wrap(a.Session("s"))}
	in, _, crashed := l3Apply(t, e, &st, 1)
	if !crashed {
		t.Fatal("no crash")
	}
	// The old check still passes (rotation is enabled): it proves nothing.
	if err := e.Check(ctx, &st); err != nil {
		t.Fatalf("check: %v", err)
	}
	rec, err := e.Reconcile(ctx, &st, in)
	if err != nil || rec.Result != awsremediate.ReconcileApplied || rec.After["version_id"] != in["client_token"] {
		t.Fatalf("reconcile %+v %v", rec, err)
	}
	if n := a.Writes("secretsmanager:RotateSecret"); n != 1 {
		t.Fatalf("rotated %d times", n)
	}
}

// Reviewer example (review §1.5, verbatim): "A crash during rotate-key
// leaves a new live key nobody received." The reconcile finds it, says
// undelivered, proposes removing it -- and never creates a third key.
func TestL3RotateKeyCrashBeforeHandoverIsUndelivered(t *testing.T) {
	ctx := context.Background()
	a := fake(t)
	u := a.AddUser("bot", map[string]string{"authsec:key-rotation": "true"}, awsremediate.AccessKey{ID: "AKIAOLD0000000000001", Active: true})
	sec := a.AddSecret("bot-key", map[string]string{"authsec:key-handover": "true"}, false)
	p, _ := awsremediate.PrincipalOf(a.UserARN("bot"))
	keys, _ := a.ListAccessKeys(ctx, "bot")
	st := awsremediate.RotateKeyStep(p, "AKIAOLD0000000000001", sec.ARN, keys)
	f := remediatetest.NewFaults()
	f.Set(f.Crash, "CreateAccessKey", 1)
	e := &awsremediate.Engine{A: f.Wrap(a.Session("s"))}
	in, _, crashed := l3Apply(t, e, &st, 1)
	if !crashed || len(u.Keys) != 2 {
		t.Fatalf("crashed=%v keys=%v", crashed, u.Keys)
	}
	// What used to happen: the re-run's check refuses with key_limit and the
	// new key stays live, unknown to anyone.
	if err := e.Check(ctx, &st); awsremediate.CodeOf(err) != awsremediate.CodeKeyLimit {
		t.Fatalf("check: %v", err)
	}
	rec, err := e.Reconcile(ctx, &st, in)
	if err != nil || rec.Result != awsremediate.ReconcileUndelivered || rec.Proposed["action"] != awsremediate.ProposedRemoveUndeliveredKey {
		t.Fatalf("reconcile %+v %v", rec, err)
	}
	newID := rec.Proposed["key_id"].(string)
	if !strings.HasPrefix(newID, "AKIANEWKEY") || newID == "AKIAOLD0000000000001" {
		t.Fatalf("proposed key %q", newID)
	}
	if n := a.Writes("iam:CreateAccessKey"); n != 1 {
		t.Fatalf("%d keys created", n)
	}
	// The approved removal: idempotent; the old key stays active.
	if err := e.RemoveUndeliveredKey(ctx, "bot", newID); err != nil {
		t.Fatal(err)
	}
	if err := e.RemoveUndeliveredKey(ctx, "bot", newID); err != nil {
		t.Fatalf("second removal: %v", err)
	}
	if gone, err := e.KeyGone(ctx, "bot", newID); err != nil || !gone {
		t.Fatalf("gone=%v %v", gone, err)
	}
	if len(u.Keys) != 1 || !u.Keys[0].Active || u.Keys[0].ID != "AKIAOLD0000000000001" {
		t.Fatalf("keys %v", u.Keys)
	}
}

// A crash after the handover landed reconciles to applied: the key was
// delivered; the rotation goes on (the old key is deactivated after its
// grace by the next step).
func TestL3RotateKeyCrashAfterHandoverIsApplied(t *testing.T) {
	ctx := context.Background()
	a := fake(t)
	a.AddUser("bot", map[string]string{"authsec:key-rotation": "true"}, awsremediate.AccessKey{ID: "AKIAOLD0000000000001", Active: true})
	sec := a.AddSecret("bot-key", map[string]string{"authsec:key-handover": "true"}, false)
	p, _ := awsremediate.PrincipalOf(a.UserARN("bot"))
	keys, _ := a.ListAccessKeys(ctx, "bot")
	st := awsremediate.RotateKeyStep(p, "AKIAOLD0000000000001", sec.ARN, keys)
	f := remediatetest.NewFaults()
	f.Set(f.Crash, "PutSecretValue", 1)
	e := &awsremediate.Engine{A: f.Wrap(a.Session("s"))}
	in, _, crashed := l3Apply(t, e, &st, 1)
	if !crashed {
		t.Fatal("no crash")
	}
	rec, err := e.Reconcile(ctx, &st, in)
	if err != nil || rec.Result != awsremediate.ReconcileApplied || rec.After["new_key_id"] == "" {
		t.Fatalf("reconcile %+v %v", rec, err)
	}
	if n := a.Writes("iam:CreateAccessKey"); n != 1 {
		t.Fatalf("%d keys created", n)
	}
	// A lost handover answer is retried with the same token: one version.
	b := fake(t)
	b.AddUser("bot", map[string]string{"authsec:key-rotation": "true"}, awsremediate.AccessKey{ID: "AKIAOLD0000000000001", Active: true})
	bsec := b.AddSecret("bot-key", map[string]string{"authsec:key-handover": "true"}, false)
	bkeys, _ := b.ListAccessKeys(ctx, "bot")
	st2 := awsremediate.RotateKeyStep(p, "AKIAOLD0000000000001", bsec.ARN, bkeys)
	g := remediatetest.NewFaults()
	g.Set(g.Lose, "PutSecretValue", 1)
	e2 := &awsremediate.Engine{A: g.Wrap(b.Session("s"))}
	in2, err, _ := l3Apply(t, e2, &st2, 1)
	if err != nil || len(bsec.Values) != 2 || bsec.Current != in2["handover_token"] {
		t.Fatalf("lost handover answer: err=%v versions=%d", err, len(bsec.Values))
	}
	// A handover that never gets an answer: unknown; the reconcile finds no
	// version of the token, so the key is undelivered.
	c := fake(t)
	c.AddUser("bot", map[string]string{"authsec:key-rotation": "true"}, awsremediate.AccessKey{ID: "AKIAOLD0000000000001", Active: true})
	csec := c.AddSecret("bot-key", map[string]string{"authsec:key-handover": "true"}, false)
	ckeys, _ := c.ListAccessKeys(ctx, "bot")
	st3 := awsremediate.RotateKeyStep(p, "AKIAOLD0000000000001", csec.ARN, ckeys)
	h := remediatetest.NewFaults()
	h.Set(h.Drop, "PutSecretValue", -1)
	e3 := &awsremediate.Engine{A: h.Wrap(c.Session("s"))}
	in3, err, _ := l3Apply(t, e3, &st3, 1)
	if !awsremediate.OutcomeUnknown(err) || in3["new_key_id"] == nil {
		t.Fatalf("dropped handover: %v %v", err, in3)
	}
	if rec, err := e3.Reconcile(ctx, &st3, in3); err != nil || rec.Result != awsremediate.ReconcileUndelivered {
		t.Fatalf("dropped handover reconcile %+v %v", rec, err)
	}
}
