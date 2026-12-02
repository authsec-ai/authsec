package awsactions

import (
	"strings"
	"sync"

	"github.com/authsec-ai/authsec/internal/igagov"
)

// Curated lists (SPEC-authsec-iga-backend.md §6.3). The AWS service reference
// has no "credentials" level and no "delete" level, and it files some
// privilege-changing calls under Write (iam:PassRole, iam:CreateRole with its
// trust policy, iam:AddUserToGroup). These lists say what the reference
// cannot. Every entry of a vendored service must exist in the vendored table
// (TestCuratedActionsExist), so a typo cannot classify nothing.

// curatedCredentials create a key, token or password (DECISION C3-2: a call
// that READS a stored secret, secretsmanager:GetSecretValue, is read -- the
// spec's class is for calls that create one).
var curatedCredentials = []string{
	// IAM: access keys, console passwords, service-specific credentials,
	// SSH and signing keys, MFA devices.
	"iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile", "iam:ChangePassword",
	"iam:CreateServiceSpecificCredential", "iam:ResetServiceSpecificCredential",
	"iam:UploadSSHPublicKey", "iam:UploadSigningCertificate", "iam:CreateVirtualMFADevice",
	// STS: every call that returns temporary credentials.
	"sts:AssumeRole", "sts:AssumeRoleWithSAML", "sts:AssumeRoleWithWebIdentity", "sts:AssumeRoot",
	"sts:GetSessionToken", "sts:GetFederationToken",
	// Cognito user pools: sign-up and sign-in issue tokens; admin calls set
	// passwords or create users with one.
	"cognito-idp:SignUp", "cognito-idp:InitiateAuth", "cognito-idp:AdminInitiateAuth",
	"cognito-idp:RespondToAuthChallenge", "cognito-idp:AdminRespondToAuthChallenge",
	"cognito-idp:GetTokensFromRefreshToken", "cognito-idp:AdminSetUserPassword", "cognito-idp:AdminCreateUser",
	"cognito-idp:ChangePassword", "cognito-idp:ConfirmForgotPassword", "cognito-idp:CreateUserPoolClient",
	// Cognito identity pools: AWS credentials and OpenID tokens.
	"cognito-identity:GetCredentialsForIdentity", "cognito-identity:GetOpenIdToken",
	"cognito-identity:GetOpenIdTokenForDeveloperIdentity",
	// EC2: key pairs, and the instance's initial Windows password.
	"ec2:CreateKeyPair", "ec2:ImportKeyPair", "ec2:GetPasswordData",
	// ECR: a registry login token.
	"ecr:GetAuthorizationToken",
}

// curatedPermissions change who may do what: IAM policy, trust and group
// changes, handing a role to a service, and resource-policy or role grants
// in other services. The reference's IsPermissionManagement covers most
// resource policies; these are the ones it files under Write.
var curatedPermissions = []string{
	"iam:PassRole", "iam:CreateRole", "iam:AddUserToGroup", "iam:RemoveUserFromGroup",
	"iam:AddRoleToInstanceProfile", "iam:RemoveRoleFromInstanceProfile",
	"iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:UpdateAssumeRolePolicy",
	"ec2:AssociateIamInstanceProfile", "ec2:ReplaceIamInstanceProfileAssociation",
	"cognito-identity:SetIdentityPoolRoles", "cognito-identity:UpdateIdentityPool",
	"cognito-idp:AdminAddUserToGroup", "cognito-idp:CreateGroup", "cognito-idp:UpdateGroup",
	"lambda:AddPermission", "kms:CreateGrant", "kms:PutKeyPolicy",
	"s3:PutBucketPolicy", "s3:DeleteBucketPolicy", "s3:PutBucketAcl", "s3:PutObjectAcl",
	"s3:PutBucketPublicAccessBlock", "s3:PutAccountPublicAccessBlock",
	"logs:PutResourcePolicy", "secretsmanager:PutResourcePolicy",
}

// curatedDeletes destroy data or a resource without a destructive verb in
// their name (the verb rule in classify.go covers Delete*, Terminate*,
// Purge*, Destroy*, BatchDelete*).
var curatedDeletes = []string{
	"kms:ScheduleKeyDeletion", "kms:DisableKey", "s3:PutLifecycleConfiguration",
	"logs:PutRetentionPolicy",
}

// curatedWrites are writes the reference files as reads, where AuthSec knows
// better: none today. Kept so the shape is obvious when one is needed.
var curatedWrites = []string{}

// curatedReads are reads of services that are not vendored.
var curatedReads = []string{}

type curatedIndex struct {
	class map[string]Class // "service:action" lower-case -> highest curated class
}

var (
	curatedOnce sync.Once
	curated     *curatedIndex
)

func curatedClasses() *curatedIndex {
	curatedOnce.Do(func() {
		idx := &curatedIndex{class: map[string]Class{}}
		put := func(c Class, actions []string) {
			for _, a := range actions {
				k := strings.ToLower(a)
				if rank(c) > rank(idx.class[k]) {
					idx.class[k] = c
				}
			}
		}
		read, write, del := igagov.AccessActionLists()
		put(ClassRead, read)
		put(ClassRead, curatedReads)
		put(ClassWrite, write)
		put(ClassWrite, curatedWrites)
		put(ClassDelete, del)
		put(ClassDelete, curatedDeletes)
		put(ClassPermissions, curatedPermissions)
		put(ClassCredentials, curatedCredentials)
		curated = idx
	})
	return curated
}

// curatedActions is every curated "service:action", for the existence test.
func curatedActions() []string {
	read, write, del := igagov.AccessActionLists()
	var out []string
	for _, l := range [][]string{read, write, del, curatedReads, curatedWrites, curatedDeletes, curatedPermissions, curatedCredentials} {
		out = append(out, l...)
	}
	return out
}
