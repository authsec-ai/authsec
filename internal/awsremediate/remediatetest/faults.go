package remediatetest

import (
	"context"
	"errors"
	"sync"

	"github.com/authsec-ai/authsec/internal/awsremediate"
)

// Fault injection for the write-safety tests (PR #114 review §1.5): a writer
// wrapper that, per method name (CreateAccessKey, RotateSecret,
// PutSecretValue, DetachPolicy, UpdateUserPoolAdminOnly ...),
//
//	Drop   fails the call with a transport error WITHOUT sending it (AWS
//	       never saw it; the caller cannot know)
//	Lose   sends the call (AWS applies it) and then fails with a transport
//	       error (the answer was lost)
//	Crash  sends the call and then panics with a Crash value (the process
//	       died before it could record the answer)
//
// each the given number of times (-1: always).

// Crash is the panic value of an injected crash.
type Crash struct{ Method string }

// ErrTransport is the injected "no answer" error: not an AWS API error, so
// the outcome is unknown.
var ErrTransport = errors.New("read tcp: connection reset by peer (injected)")

// Faults are the injected faults of one test.
type Faults struct {
	mu    sync.Mutex
	Drop  map[string]int
	Lose  map[string]int
	Crash map[string]int
}

// NewFaults builds an empty set.
func NewFaults() *Faults {
	return &Faults{Drop: map[string]int{}, Lose: map[string]int{}, Crash: map[string]int{}}
}

// Set sets one fault (m is f.Drop, f.Lose or f.Crash) under the lock.
func (f *Faults) Set(m map[string]int, method string, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m[method] = n
}

func (f *Faults) take(m map[string]int, method string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := m[method]
	switch {
	case n == 0:
		return false
	case n > 0:
		m[method] = n - 1
	}
	return true
}

func (f *Faults) before(method string) error {
	if f.take(f.Drop, method) {
		return ErrTransport
	}
	return nil
}

func (f *Faults) after(method string, err error) error {
	if err != nil {
		return err
	}
	if f.take(f.Crash, method) {
		panic(Crash{Method: method})
	}
	if f.take(f.Lose, method) {
		return ErrTransport
	}
	return nil
}

// Wrap returns acct with its writes passing through the faults.
func (f *Faults) Wrap(acct awsremediate.Account) awsremediate.Account {
	fw := faultyWriter{w: acct, f: f}
	if xw, ok := acct.(awsremediate.ExposureWriter); ok {
		return awsremediate.Join(acct, faultyExposureWriter{faultyWriter: fw, x: xw})
	}
	return awsremediate.Join(acct, fw)
}

type faultyWriter struct {
	w awsremediate.Writer
	f *Faults
}

func (w faultyWriter) DetachPolicy(ctx context.Context, p awsremediate.Principal, arn string) error {
	if err := w.f.before("DetachPolicy"); err != nil {
		return err
	}
	return w.f.after("DetachPolicy", w.w.DetachPolicy(ctx, p, arn))
}

func (w faultyWriter) AttachPolicy(ctx context.Context, p awsremediate.Principal, arn string) error {
	if err := w.f.before("AttachPolicy"); err != nil {
		return err
	}
	return w.f.after("AttachPolicy", w.w.AttachPolicy(ctx, p, arn))
}

func (w faultyWriter) CreatePolicy(ctx context.Context, path, name, doc string, tags map[string]string) (string, error) {
	if err := w.f.before("CreatePolicy"); err != nil {
		return "", err
	}
	v, err := w.w.CreatePolicy(ctx, path, name, doc, tags)
	return v, w.f.after("CreatePolicy", err)
}

func (w faultyWriter) PutInlinePolicy(ctx context.Context, p awsremediate.Principal, name, doc string) error {
	if err := w.f.before("PutInlinePolicy"); err != nil {
		return err
	}
	return w.f.after("PutInlinePolicy", w.w.PutInlinePolicy(ctx, p, name, doc))
}

func (w faultyWriter) DeleteInlinePolicy(ctx context.Context, p awsremediate.Principal, name string) error {
	if err := w.f.before("DeleteInlinePolicy"); err != nil {
		return err
	}
	return w.f.after("DeleteInlinePolicy", w.w.DeleteInlinePolicy(ctx, p, name))
}

func (w faultyWriter) CreatePolicyVersion(ctx context.Context, arn, doc string, setDefault bool) (string, error) {
	if err := w.f.before("CreatePolicyVersion"); err != nil {
		return "", err
	}
	v, err := w.w.CreatePolicyVersion(ctx, arn, doc, setDefault)
	return v, w.f.after("CreatePolicyVersion", err)
}

func (w faultyWriter) DeletePolicyVersion(ctx context.Context, arn, versionID string) error {
	if err := w.f.before("DeletePolicyVersion"); err != nil {
		return err
	}
	return w.f.after("DeletePolicyVersion", w.w.DeletePolicyVersion(ctx, arn, versionID))
}

func (w faultyWriter) CreateAccessKey(ctx context.Context, user string) (awsremediate.NewKey, error) {
	if err := w.f.before("CreateAccessKey"); err != nil {
		return awsremediate.NewKey{}, err
	}
	k, err := w.w.CreateAccessKey(ctx, user)
	return k, w.f.after("CreateAccessKey", err)
}

func (w faultyWriter) UpdateAccessKey(ctx context.Context, user, keyID string, active bool) error {
	if err := w.f.before("UpdateAccessKey"); err != nil {
		return err
	}
	return w.f.after("UpdateAccessKey", w.w.UpdateAccessKey(ctx, user, keyID, active))
}

func (w faultyWriter) DeleteAccessKey(ctx context.Context, user, keyID string) error {
	if err := w.f.before("DeleteAccessKey"); err != nil {
		return err
	}
	return w.f.after("DeleteAccessKey", w.w.DeleteAccessKey(ctx, user, keyID))
}

func (w faultyWriter) RotateSecret(ctx context.Context, arn, token string) (string, error) {
	if err := w.f.before("RotateSecret"); err != nil {
		return "", err
	}
	v, err := w.w.RotateSecret(ctx, arn, token)
	return v, w.f.after("RotateSecret", err)
}

func (w faultyWriter) PutSecretValue(ctx context.Context, arn, value, token string) (string, error) {
	if err := w.f.before("PutSecretValue"); err != nil {
		return "", err
	}
	v, err := w.w.PutSecretValue(ctx, arn, value, token)
	return v, w.f.after("PutSecretValue", err)
}

type faultyExposureWriter struct {
	faultyWriter
	x awsremediate.ExposureWriter
}

func (w faultyExposureWriter) UpdateUserPoolAdminOnly(ctx context.Context, c *awsremediate.UserPoolConfig) error {
	if err := w.f.before("UpdateUserPoolAdminOnly"); err != nil {
		return err
	}
	return w.f.after("UpdateUserPoolAdminOnly", w.x.UpdateUserPoolAdminOnly(ctx, c))
}

func (w faultyExposureWriter) UpdateIdentityPoolUnauthenticated(ctx context.Context, c *awsremediate.IdentityPoolConfig, allow bool) error {
	if err := w.f.before("UpdateIdentityPoolUnauthenticated"); err != nil {
		return err
	}
	return w.f.after("UpdateIdentityPoolUnauthenticated", w.x.UpdateIdentityPoolUnauthenticated(ctx, c, allow))
}

func (w faultyExposureWriter) SetIdentityPoolRoles(ctx context.Context, c *awsremediate.IdentityPoolConfig, roles map[string]string) error {
	if err := w.f.before("SetIdentityPoolRoles"); err != nil {
		return err
	}
	return w.f.after("SetIdentityPoolRoles", w.x.SetIdentityPoolRoles(ctx, c, roles))
}

func (w faultyExposureWriter) PutBucketPublicAccessBlock(ctx context.Context, b awsremediate.BucketBlock) error {
	if err := w.f.before("PutBucketPublicAccessBlock"); err != nil {
		return err
	}
	return w.f.after("PutBucketPublicAccessBlock", w.x.PutBucketPublicAccessBlock(ctx, b))
}
