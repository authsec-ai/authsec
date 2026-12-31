# AuthSec AWS remediation role: permissions

Template `internal/awsdiscovery/authsec-aws-remediation-role.yaml`, version
**2026-12-18** (`RemediationTemplateVersion`, `internal/awsdiscovery/remediation.go:40`). Its grants are those of 2026-12-01 (SecOps review fix F3); 2026-12-18 adds the optional registration `Custom::AuthSecRemediationRegistration` and `ProtectAuthSecManagedPrincipals`. This page is written for a customer's
security review: every permission the role holds, the AuthSec writer that
uses it, why, and the condition that limits it.

## What the stack is

The remediation stack is separate from the discovery stack (read-only) and
the enforcement stack. You deploy it only if you want AuthSec to *make*
approved fixes. Without it, every fix is a **prepared change** (the exact
API call, document and CLI command for a person to run) or an **IaC pull
request**. Every write needs a person holding `governance:remediate` plus a
second person holding `governance:approve` (or a recorded break-glass with a
review due in 24 h).

The stack creates two things:

- `AuthSecRemediation-<suffix>`: the role, assumable only by AuthSec's
  principal with the remediation ExternalId (separate from the discovery and
  enforcement ExternalIds). Sessions last 900 s and are named
  `authsec-remediate-<id>`, so CloudTrail ties every write to one
  remediation.
- `/authsec/remediation/AuthSecRetireDenyAll-<suffix>`: a managed policy
  that denies every action. CloudFormation writes its document; the role
  cannot create, version or edit any policy.

## Design rule

**The role can only take access away.** It cannot write a policy document,
create a policy, role or user, pass a role, change a trust, a boundary or a
tag, assume another role, or read anything (AuthSec reads through the
discovery role). A fix that would write a policy document is always a
prepared change or a pull request, on every stack.

## Permission table

| Permission | Writer (remediation kind) | Why | Condition / limit |
|---|---|---|---|
| `iam:DetachRolePolicy`, `iam:DetachUserPolicy` | `remove_grant` (a managed policy) | Take a managed policy away from a role or user | Role/user in this account; **never a policy under `/authsec/`** (`ArnNotLike` on `iam:PolicyARN` plus an explicit deny) so AuthSec's containment and retire denies stay attached |
| `iam:DeleteRolePolicy`, `iam:DeleteUserPolicy` | `remove_grant` (an inline policy whose only statement is the grant) | Delete an inline policy | Role/user in this account. Removing one statement of several needs `PutRolePolicy`, which the role does not have: that fix is prepared |
| `iam:AttachRolePolicy`, `iam:AttachUserPolicy` | `retire_agent` | Block a retired agent's identities | `ArnEquals iam:PolicyARN` = this stack's `AuthSecRetireDenyAll-<suffix>` only, and an explicit deny of any other ARN. That policy only denies. The role cannot detach it again |
| `iam:UpdateAccessKey` | `rotate_iam_key` (old key after its grace), `retire_agent` (every active key) | Deactivate a key | User in this account. IAM has no condition key for the new status; AuthSec's writer refuses `Active` before calling AWS, and a key is never reactivated |
| `iam:CreateAccessKey`, `iam:DeleteAccessKey` | `rotate_iam_key` | Create the new key; delete it again if it could not be handed over; delete the old key once it is Inactive and unused (an explicit action a second person approves, F1) | **Only users you tagged `authsec:key-rotation=true`** (`aws:ResourceTag`). Untagged user: the rotation is prepared and the old-key delete is not offered (`key_rotation_not_enabled`) |
| `secretsmanager:PutSecretValue` | `rotate_iam_key` | Hand the new key over (AuthSec never stores or returns it) | Only secrets you tagged `authsec:key-handover=true` |
| `secretsmanager:RotateSecret` | `rotate_secret` | Start the rotation you configured | The request may not name a rotation function (`Null secretsmanager:RotationLambdaARN = true`) |
| `cognito-idp:UpdateUserPool` | `cognito_disable_self_signup` | Admin-only sign-up | User pools in this account. AuthSec re-reads the pool and sends every other setting back unchanged |
| `cognito-identity:UpdateIdentityPool` | `cognito_disable_unauthenticated` | Turn guest identities off | Identity pools in this account; same full-copy rule |
| `s3:PutBucketPublicAccessBlock` | `s3_block_public_access` | Turn every Block Public Access flag on for one bucket | Buckets |

Every row is also refused on anything tagged `authsec:protected=true` and on
AuthSec's own principals (`ManagedBy=AuthSec`).

### Explicit denies

| Statement | Denies | Why |
|---|---|---|
| `NeverReadSecretValues` | `secretsmanager:GetSecretValue`, `BatchGetSecretValue` on `*` | AuthSec never reads a secret value |
| `NeverGrantPermissions` | `iam:Put{Role,User,Group}Policy`, `AttachGroupPolicy`, `CreatePolicy`, `CreatePolicyVersion`, `SetDefaultPolicyVersion`, permissions-boundary put/delete, `CreateRole`, `UpdateAssumeRolePolicy`, `PassRole`, `CreateServiceLinkedRole`, `CreateUser`, `AddUserToGroup`, login profiles, service-specific credentials, SSH keys, signing certificates, OIDC/SAML providers, `DeactivateMFADevice`, `Tag/Untag{Role,User,Policy}`, `sts:AssumeRole`, `cognito-identity:SetIdentityPoolRoles` on `*` | Every way to grant. Explicit, so a policy attached to the role later cannot widen it |
| `NeverAttachOtherPolicies` | `iam:Attach{Role,User}Policy` unless `iam:PolicyARN` is the stack's deny-all | Attach can only take away |
| `DenyDetachingAuthSecPolicies` | `iam:Detach{Role,User}Policy` of `policy/authsec/*` | Detaching a deny would give access back |
| `ProtectAuthSecRolesByName` | `iam:*` on `role/AuthSecRemediation-*` (this role included), `AuthSecCloudDiscovery*`, `AuthSecEnforcement*`, `AuthSecStream*` | Self-protection that holds even if a tag is removed |
| `ProtectServiceRoles` | `iam:*` on `role/aws-service-role/*`, `role/aws-reserved/*` | Service-linked and SSO roles |
| `ProtectAuthSecPrincipals` | every IAM write above, when `aws:ResourceTag/ManagedBy = AuthSec` | A renamed discovery role, and AuthSec's other principals |
| `ProtectAuthSecManagedPrincipals` (2026-12-18) | every IAM write above, when `aws:ResourceTag/authsec:managed-by = authsec`, on every resource except `role/authsec/split/*` | The event stream's invoke, StackSet and region-planner roles; a split role (an agent's own execution role) stays remediable |
| `ProtectTaggedResources` | every write above, when `aws:ResourceTag/authsec:protected = true` | Your crown jewels: roles, users, secrets, pools, buckets |

## Before and after (template 2026-11-27 to 2026-12-01)

| 2026-11-27 permission | 2026-12-01 | Writer now |
|---|---|---|
| `iam:PutRolePolicy`, `iam:PutUserPolicy` on every role/user | **Removed**, explicitly denied | Inline rewrite and snapshot restore are prepared changes / IaC PRs |
| `iam:CreatePolicyVersion`, `SetDefaultPolicyVersion`, `DeletePolicyVersion` on every customer policy | **Removed** (the first two explicitly denied) | Managed-policy rewrite and restore are prepared / IaC PR |
| `iam:CreatePolicy`, `TagPolicy`, `DeletePolicy` on `/authsec/remediation/*` | **Removed** | Retire attaches the stack's deny-all policy |
| `iam:Attach{Role,User}Policy` for any `/authsec/remediation/*` policy | Exact ARN of the stack's deny-all only | `retire_agent` |
| `iam:Detach{Role,User}Policy` of `/authsec/remediation/*` (undo a retire) | **Removed**, explicitly denied | Undoing a retire is a person's change |
| `iam:CreateAccessKey` on every user | Only users tagged `authsec:key-rotation=true` | `rotate_iam_key`; untagged: prepared |
| `iam:DeleteAccessKey` on every user | Only users tagged `authsec:key-rotation=true` | `rotate_iam_key` cleanup and the old key's second-person delete |
| `iam:ListAccessKeys`, `secretsmanager:DescribeSecret` | **Removed** (unused; reads go through the discovery role) | none |
| `iam:TagRole`, `iam:TagUser` (`authsec:remediation*` keys) | **Removed** (unused), explicitly denied | none |
| `cognito-identity:SetIdentityPoolRoles` + `iam:PassRole` to cognito-identity | **Removed**, explicitly denied | `cognito_set_identity_pool_roles` is prepared |
| `secretsmanager:RotateSecret` | Request may not name a rotation function | `rotate_secret` |
| `iam:UpdateAccessKey` | Unchanged (writer refuses `Active`) | `rotate_iam_key`, `retire_agent` |
| Detach (non-AuthSec), DeleteRolePolicy/UserPolicy, PutSecretValue (tagged), UpdateUserPool, UpdateIdentityPool, PutBucketPublicAccessBlock | Unchanged | as before |

## Writers that are prepared-only

On every stack, whatever its version:

- `remove_grant` that keeps other statements of an inline policy (needs `PutRolePolicy`).
- `remove_grant` of a statement of a customer-managed policy (needs `CreatePolicyVersion`, and `DeletePolicyVersion` when it has five versions).
- `revert_snapshot` (writes the snapshot's document).
- `cognito_set_identity_pool_roles` (needs `iam:PassRole`).
- `iam_delete_user` (always; a second person approves the prepared change).
- `rotate_iam_key` for a user not tagged `authsec:key-rotation=true`.

On a stack older than 2026-12-01: `retire_agent` too (the old role would create
the deny policy itself). The prepared change still creates and attaches a deny
for a person to run. Update the stack to let AuthSec retire.

Targets managed as code (CloudFormation stack tag, Terraform hints) still get
an IaC pull request when the account has an IaC source.

A remediation planned as a write before this change, with a step the role
may no longer make, is refused at apply (`remediation_replan_required`):
cancel it and create it again. The engine also refuses such a step
(`prepared_only`) before calling AWS.

## Residual risk, stated

- **`cognito-idp:UpdateUserPool`** replaces the pool's whole configuration,
  so the same permission could turn self sign-up back on or change other
  settings (for example Lambda triggers). Cognito has no condition key for
  these values. AuthSec only ever sends the pool's current settings with
  self sign-up off. It cannot pass a role (no `iam:PassRole`), so it cannot
  set an SMS role. Tag a pool `authsec:protected=true` to keep it out of
  reach.
- **`cognito-identity:UpdateIdentityPool`** likewise could turn guests back
  on or change login providers. It can never hand the pool a different role.
  The same tag protects a pool.
- **`s3:PutBucketPublicAccessBlock`** could also turn the flags off. It
  cannot write a bucket policy or ACL.
- **`iam:UpdateAccessKey`** could reactivate a deactivated key. IAM has no
  condition key for the status. AuthSec's writer refuses before calling AWS,
  and the key's secret is not known to AuthSec.
- **`iam:DeleteRolePolicy` / `iam:DetachRolePolicy`** can remove access a
  workload needs (that is their purpose). A second person approves every
  write, and the plan lists the collateral.

## Why no permissions boundary

A permissions boundary on the remediation role would cap the same set the
explicit denies already cap, and it would be another managed policy to
protect. The role cannot change itself: `ProtectAuthSecRolesByName` denies
`iam:*` on `AuthSecRemediation-*`, and `NeverGrantPermissions` denies
boundary changes everywhere. An explicit deny in the role's own policy wins
over any Allow attached later, which is what a boundary would add. If your
organisation requires a boundary on every role (for example by SCP), attach
your standard one; the role needs nothing outside the table above.

## Not verified against AWS

The policy is checked by AuthSec's IAM simulator (tests in
`internal/awsdiscovery/remediation_template_test.go` and the fake account in
`internal/awsremediate/remediatetest`), not against a live account. In
particular, whether `aws:ResourceTag` is evaluated for
`s3:PutBucketPublicAccessBlock` and Cognito actions, and whether
`RotateSecret` also needs `lambda:InvokeFunction` on the rotation function,
is unverified here.
