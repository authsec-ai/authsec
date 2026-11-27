package awsdiscovery

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"
)

// The workload read surface: the compute that runs AS an IAM role.
//
// Tickets [1] and [2] answer "which identities exist and what may they do".
// This file answers the question that makes those answers actionable for an
// agent-governance product: WHAT actually runs as that role. A role with
// dangerous permissions and no compute attached is a different finding from the
// same role backing a production Lambda.
//
// Every service here is REGIONAL. One reader talks to one region; the caller
// loops over the connector's selected regions.
//
// NO SECRET VALUES. Lambda returns environment variable VALUES with the
// function, and AWS offers no action that returns the names alone. This file
// keeps the NAMES and discards the values at the point of parsing -- see
// lambdaEnvVarNames. That is a code obligation because IAM cannot express it,
// and it is the one guarantee in this package not enforced by the role.

// LambdaAPI is the slice of the Lambda client this package uses.
type LambdaAPI interface {
	ListFunctions(ctx context.Context, in *lambda.ListFunctionsInput, opts ...func(*lambda.Options)) (*lambda.ListFunctionsOutput, error)
}

// ECSAPI is the slice of the ECS client this package uses.
type ECSAPI interface {
	ListTaskDefinitions(ctx context.Context, in *ecs.ListTaskDefinitionsInput, opts ...func(*ecs.Options)) (*ecs.ListTaskDefinitionsOutput, error)
	DescribeTaskDefinition(ctx context.Context, in *ecs.DescribeTaskDefinitionInput, opts ...func(*ecs.Options)) (*ecs.DescribeTaskDefinitionOutput, error)
}

// EC2API is the slice of the EC2 client this package uses.
type EC2API interface {
	DescribeInstances(ctx context.Context, in *ec2.DescribeInstancesInput, opts ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error)
}

// InstanceProfileAPI resolves an EC2 instance profile to the role inside it.
// Separate from IAMAPI because it is needed only by this file, and adding it to
// that interface would force every IAM fake to grow a method it never uses.
type InstanceProfileAPI interface {
	GetInstanceProfile(ctx context.Context, in *iam.GetInstanceProfileInput, opts ...func(*iam.Options)) (*iam.GetInstanceProfileOutput, error)
}

// NewLambdaClient builds a real Lambda client.
func NewLambdaClient(cfg aws.Config) LambdaAPI { return lambda.NewFromConfig(cfg) }

// NewECSClient builds a real ECS client.
func NewECSClient(cfg aws.Config) ECSAPI { return ecs.NewFromConfig(cfg) }

// NewEC2Client builds a real EC2 client.
func NewEC2Client(cfg aws.Config) EC2API { return ec2.NewFromConfig(cfg) }

// NewInstanceProfileClient builds a real IAM client for the instance-profile
// hop. IAM is global, so this one is not region-bound even though its caller is.
func NewInstanceProfileClient(cfg aws.Config) InstanceProfileAPI { return iam.NewFromConfig(cfg) }

// Workload is one piece of compute, normalised across the four services.
type Workload struct {
	// RuntimeKind is one of the models.Workload* values. Declared as a string
	// here because this package must not import models.
	RuntimeKind string
	// NativeID is the provider's identifier: a function ARN, a task definition
	// ARN, an instance id.
	NativeID string
	Name     string
	// RoleARN is the role the compute ACTS AS. For ECS this is deliberately the
	// task role, never the execution role.
	RoleARN string
	// ExecutionRoleARN is ECS's executionRoleArn -- what ECS itself uses to pull
	// images and write logs. Recorded for the reader who needs it, never
	// mistaken for RoleARN.
	ExecutionRoleARN string
	// InstanceProfileARN is EC2 only, the wrapper GetInstanceProfile resolved.
	InstanceProfileARN string
	// EnvVarNames are Lambda environment variable NAMES. Never values.
	EnvVarNames []string
	// EnvVarsUnread is true when Lambda returned the environment as an error
	// rather than as variables (lambdaEnvVarsUnread): no names were read, so
	// an empty EnvVarNames is unknown, not "none".
	EnvVarsUnread bool
	// VPCSubnetIDs and VPCSecurityGroupIDs are a Lambda's VPC settings
	// (sorted). Lambda shares one network interface across the functions with
	// the same subnet and security-group combination, so DNS attribution needs
	// them to know which functions an interface can stand for.
	VPCSubnetIDs        []string
	VPCSecurityGroupIDs []string
	// FoundationModel is Bedrock only: the model the agent invokes. Part of the
	// workload's identity in a way a Lambda's runtime version is not -- it is
	// what the agent thinks with.
	FoundationModel string
	Status          string

	// The running version, for agent instances (SPEC-secops W7, P12):
	// ArtifactDigest is what was deployed (a Lambda's CodeSha256, a container
	// image digest or reference), ArtifactVersion the provider's version label
	// (a Lambda version, a task definition revision, an AgentCore runtime
	// version, a Bedrock agent version) and Deployer the principal the
	// provider says registered it (ECS registeredBy). Empty when the provider
	// does not say.
	ArtifactDigest  string
	ArtifactVersion string
	Deployer        string

	// SourceAPI is the call that actually produced this row's data, so its
	// evidence never names a call that did not return it: bedrock:GetAgent
	// when the detail read succeeded, bedrock:ListAgents when only the
	// listing did (T3.5).
	SourceAPI string

	// DetailIncomplete is true when the item was LISTED but its detail call
	// failed (§1.3 "silent detail failures"). The row is real -- AWS listed it
	// -- but its execution role, and whatever else only the detail call
	// returns, is UNKNOWN this run, never "none" (D-53). DetailError names the
	// call and the AWS error code, stably: "bedrock:GetAgent AccessDeniedException".
	DetailIncomplete bool
	DetailError      string

	// Targets are an AgentCore gateway's targets -- attributes of the gateway,
	// not objects (§1.4). TargetsIncomplete is true when ListGatewayTargets
	// failed, so an empty list is unknown rather than "no targets".
	Targets           []GatewayTarget
	TargetsIncomplete bool

	// AgentConfig is a Bedrock agent's configuration and RuntimeConfig an
	// AgentCore runtime's (SecOps C2, bedrock_config.go); nil for every other
	// kind and when the detail call failed.
	AgentConfig   *AgentConfig
	RuntimeConfig *RuntimeConfig
}

// WorkloadARN returns nativeID when it is already an ARN, and otherwise the
// ARN AWS itself would have returned, built in the connector's PARTITION (aws,
// aws-us-gov, aws-cn). The one constructor: the collector calls it for a
// Bedrock agent or gateway whose detail call failed, and igagraph.WorkloadARN
// calls it for an EC2 instance id, so the key a row is written under and the
// key the graph derives from it cannot disagree (§1.3 "construct the ARN
// deterministically").
//
// runtimeKind is a models.Workload* value, spelled as a string because this
// package must not import models. With no account or region the bare id is
// returned unchanged: an ARN built on a guessed account is worse than none.
func WorkloadARN(partition, runtimeKind, region, account, nativeID string) string {
	if strings.HasPrefix(nativeID, "arn:") || nativeID == "" || account == "" || region == "" {
		return nativeID
	}
	if partition == "" {
		partition = "aws"
	}
	switch runtimeKind {
	case "ec2_instance":
		return fmt.Sprintf("arn:%s:ec2:%s:%s:instance/%s", partition, region, account, nativeID)
	case "bedrock_agent":
		return fmt.Sprintf("arn:%s:bedrock:%s:%s:agent/%s", partition, region, account, nativeID)
	case "bedrock_agentcore_gateway":
		return fmt.Sprintf("arn:%s:bedrock-agentcore:%s:%s:gateway/%s", partition, region, account, nativeID)
	case "bedrock_agentcore_runtime":
		return fmt.Sprintf("arn:%s:bedrock-agentcore:%s:%s:runtime/%s", partition, region, account, nativeID)
	}
	return nativeID
}

// WorkloadReader reads one region's compute.
//
// Each client is optional: a nil client means that surface is skipped rather
// than failing the whole read, so a deployment or a role that covers Lambda but
// not EC2 still returns the Lambda functions.
type WorkloadReader struct {
	lambdaAPI   LambdaAPI
	ecsAPI      ECSAPI
	ec2API      EC2API
	profileAPI  InstanceProfileAPI
	profileSeen map[string]profileAnswer
}

// profileAnswer caches one GetInstanceProfile outcome -- the failure too, so
// every instance behind an unreadable profile is reported incomplete, not only
// the first one that asked.
type profileAnswer struct {
	role string
	err  error
}

// NewWorkloadReader constructs a reader over the given clients.
func NewWorkloadReader(l LambdaAPI, e ECSAPI, c EC2API, p InstanceProfileAPI) *WorkloadReader {
	return &WorkloadReader{
		lambdaAPI: l, ecsAPI: e, ec2API: c, profileAPI: p,
		profileSeen: map[string]profileAnswer{},
	}
}

// LambdaFunctions lists every function in the region.
//
// ListFunctions returns the full configuration per function, including the
// execution role, so there is no per-function detail call -- the one place in
// this package where the list response is enough.
func (r *WorkloadReader) LambdaFunctions(ctx context.Context) ([]Workload, error) {
	if r.lambdaAPI == nil {
		return nil, nil
	}
	var out []Workload
	var marker *string
	for page := 0; ; page++ {
		if page >= maxPages {
			return out, fmt.Errorf("%w: lambda functions", errTooManyPages)
		}
		resp, err := r.lambdaAPI.ListFunctions(ctx, &lambda.ListFunctionsInput{Marker: marker})
		if err != nil {
			return out, listErr("lambda:ListFunctions", err)
		}
		for _, fn := range resp.Functions {
			out = append(out, Workload{
				RuntimeKind:         "lambda_function",
				NativeID:            aws.ToString(fn.FunctionArn),
				Name:                aws.ToString(fn.FunctionName),
				RoleARN:             aws.ToString(fn.Role),
				EnvVarNames:         lambdaEnvVarNames(fn.Environment),
				EnvVarsUnread:       lambdaEnvVarsUnread(fn.Environment),
				Status:              string(fn.State),
				VPCSubnetIDs:        lambdaVPCSubnets(fn.VpcConfig),
				VPCSecurityGroupIDs: lambdaVPCSecurityGroups(fn.VpcConfig),
				ArtifactDigest:      lambdaCodeDigest(fn.CodeSha256),
				ArtifactVersion:     aws.ToString(fn.Version),
				SourceAPI:           "lambda:ListFunctions",
			})
		}
		if resp.NextMarker == nil || *resp.NextMarker == "" {
			return out, nil
		}
		marker = resp.NextMarker
	}
}

// lambdaEnvVarNames extracts environment variable NAMES and discards every
// value.
//
// This is the "one thing IAM cannot enforce" from the AWS plan: there is no IAM
// action granting the names without the values, so the guarantee has to live
// here. Only map keys are read -- the values are never copied out of the SDK's
// response, and no struct in this package or in the schema has a field one
// could be written to.
//
// Sorted, so a re-scan of an unchanged function produces an identical attrs
// blob instead of a spurious update from Go's randomised map order.
func lambdaEnvVarNames(env *lambdatypes.EnvironmentResponse) []string {
	if env == nil || len(env.Variables) == 0 || lambdaEnvVarsUnread(env) {
		return nil
	}
	names := make([]string, 0, len(env.Variables))
	for name := range env.Variables {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// lambdaEnvVarsUnread reports whether Lambda returned the function's
// environment as an error instead of its variables. The SDK documents
// EnvironmentResponse as the variables when the operation succeeds and "the
// error details" when it fails -- for example when Lambda cannot decrypt them
// with the function's KMS key. No names were read then, and saying "none"
// would claim more than the scan saw. The error's message is not kept: it is
// AWS prose, and nothing here needs it.
func lambdaEnvVarsUnread(env *lambdatypes.EnvironmentResponse) bool {
	return env != nil && env.Error != nil
}

// ECSTaskDefinitions lists every ACTIVE task definition in the region and
// resolves each one's roles.
//
// The trap this function exists to avoid: a task definition names TWO roles.
// taskRoleArn is what the application in the container acts as -- the agent.
// executionRoleArn is what ECS itself uses to pull the image and write logs.
// Attributing a container's permissions to the execution role would report
// permissions the application never had, so RoleARN is always the task role.
func (r *WorkloadReader) ECSTaskDefinitions(ctx context.Context) ([]Workload, error) {
	if r.ecsAPI == nil {
		return nil, nil
	}
	var out []Workload
	var next *string
	details := NewItemFailures("task definitions could not be read in detail", true)
	for page := 0; ; page++ {
		if page >= maxPages {
			return out, fmt.Errorf("%w: ecs task definitions", errTooManyPages)
		}
		resp, err := r.ecsAPI.ListTaskDefinitions(ctx, &ecs.ListTaskDefinitionsInput{
			Status: "ACTIVE", NextToken: next,
		})
		if err != nil {
			return out, listErr("ecs:ListTaskDefinitions", err)
		}
		for _, arn := range resp.TaskDefinitionArns {
			if arn == "" {
				continue
			}
			details.Attempt()
			out = append(out, r.taskDefinitionDetail(ctx, arn, details))
		}
		if resp.NextToken == nil || *resp.NextToken == "" {
			return out, details.Err(nil)
		}
		next = resp.NextToken
	}
}

// taskDefinitionDetail resolves the two roles, which the list response omits.
//
// A describe that fails KEEPS the task definition, under the ARN the listing
// returned -- ListTaskDefinitions(ACTIVE) is itself proof that it exists --
// marked DetailIncomplete: both roles are unknown this run, never "none"
// (D-53). It used to be dropped, silently, while ecs:<region> reported reached:
// exactly the shape that lets reconciliation delete what it failed to read.
func (r *WorkloadReader) taskDefinitionDetail(ctx context.Context, arn string, details *ItemFailures) Workload {
	detail, err := r.ecsAPI.DescribeTaskDefinition(ctx, &ecs.DescribeTaskDefinitionInput{
		TaskDefinition: aws.String(arn),
	})
	if err == nil && detail.TaskDefinition == nil {
		err = fmt.Errorf("DescribeTaskDefinition returned no task definition for %s", arn)
	}
	if err != nil {
		details.Fail(arn, "ecs:DescribeTaskDefinition", err)
		return Workload{
			RuntimeKind:      "ecs_task_definition",
			NativeID:         arn,
			Name:             taskDefinitionFamily(arn),
			SourceAPI:        "ecs:ListTaskDefinitions",
			DetailIncomplete: true,
			DetailError:      DetailErrorOf("ecs:DescribeTaskDefinition", err),
		}
	}
	td := detail.TaskDefinition
	return Workload{
		RuntimeKind: "ecs_task_definition",
		NativeID:    aws.ToString(td.TaskDefinitionArn),
		Name:        aws.ToString(td.Family),
		// The task role, never the execution role. See this function's comment.
		RoleARN:          aws.ToString(td.TaskRoleArn),
		ExecutionRoleARN: aws.ToString(td.ExecutionRoleArn),
		Status:           string(td.Status),
		ArtifactDigest:   ecsImageDigest(td.ContainerDefinitions),
		ArtifactVersion:  fmt.Sprintf("%d", td.Revision),
		Deployer:         aws.ToString(td.RegisteredBy),
		SourceAPI:        "ecs:DescribeTaskDefinition",
	}
}

// lambdaCodeDigest is a function's deployment package hash as Lambda reports
// it (base64 SHA-256), prefixed so it never reads as a container digest.
func lambdaCodeDigest(sha *string) string {
	if v := aws.ToString(sha); v != "" {
		return "lambda-sha256:" + v
	}
	return ""
}

// ecsImageDigest is the task definition's container images: each image's
// digest when it was pinned by one (repo@sha256:...), else its reference,
// sorted and joined, so the same images always give the same value.
func ecsImageDigest(defs []ecstypes.ContainerDefinition) string {
	var out []string
	for _, d := range defs {
		img := aws.ToString(d.Image)
		if img == "" {
			continue
		}
		if i := strings.Index(img, "@sha256:"); i >= 0 {
			img = img[i+1:]
		}
		out = append(out, img)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// taskDefinitionFamily reads the family out of a task definition ARN
// (".../task-definition/<family>:<revision>"), for a row whose describe failed:
// the same value DescribeTaskDefinition would have returned as Family.
func taskDefinitionFamily(arn string) string {
	name := afterLastSlash(arn)
	if i := strings.LastIndex(name, ":"); i > 0 {
		return name[:i]
	}
	return name
}

// EC2Instances lists every instance in the region and resolves the role behind
// each instance profile.
//
// The trap this function exists to avoid: EC2 does not name a role. It names an
// INSTANCE PROFILE -- a thin wrapper holding exactly one role -- so the role
// requires a second call to iam:GetInstanceProfile. EC2 is the only workload
// with this hop, and results are cached because one profile commonly backs an
// entire fleet.
func (r *WorkloadReader) EC2Instances(ctx context.Context) ([]Workload, error) {
	if r.ec2API == nil {
		return nil, nil
	}
	var out []Workload
	var next *string
	details := NewItemFailures("instances could not be read in detail", true)
	for page := 0; ; page++ {
		if page >= maxPages {
			return out, fmt.Errorf("%w: ec2 instances", errTooManyPages)
		}
		resp, err := r.ec2API.DescribeInstances(ctx, &ec2.DescribeInstancesInput{NextToken: next})
		if err != nil {
			return out, listErr("ec2:DescribeInstances", err)
		}
		for _, reservation := range resp.Reservations {
			for _, inst := range reservation.Instances {
				w := Workload{
					RuntimeKind: "ec2_instance",
					NativeID:    aws.ToString(inst.InstanceId),
					Name:        ec2NameTag(inst.Tags),
					SourceAPI:   "ec2:DescribeInstances",
				}
				if inst.State != nil {
					w.Status = string(inst.State.Name)
				}
				details.Attempt()
				if inst.IamInstanceProfile != nil {
					w.InstanceProfileARN = aws.ToString(inst.IamInstanceProfile.Arn)
					role, perr := r.roleForInstanceProfile(ctx, w.InstanceProfileARN)
					if perr != nil {
						// The instance is real (DescribeInstances returned it); the
						// role behind its profile is UNKNOWN, not absent (D-53).
						details.Fail(w.NativeID, "iam:GetInstanceProfile", perr)
						w.DetailIncomplete = true
						w.DetailError = DetailErrorOf("iam:GetInstanceProfile", perr)
					}
					w.RoleARN = role
				}
				out = append(out, w)
			}
		}
		if resp.NextToken == nil || *resp.NextToken == "" {
			return out, details.Err(nil)
		}
		next = resp.NextToken
	}
}

// errNoProfileClient: an instance names a profile and there is no IAM client
// to resolve it with. Its role was never looked up, which is not "no role".
var errNoProfileClient = fmt.Errorf("no iam client to resolve the instance profile")

// roleForInstanceProfile resolves a profile ARN to the role it holds, caching
// the answer -- failures included. An error means the role is UNKNOWN; the
// caller keeps the instance (it is still a real instance) and reports its
// detail as incomplete. A profile that resolves and holds no role is a
// legitimate "" with no error: that instance really has no role.
func (r *WorkloadReader) roleForInstanceProfile(ctx context.Context, profileARN string) (string, error) {
	if profileARN == "" {
		return "", nil
	}
	if r.profileAPI == nil {
		return "", errNoProfileClient
	}
	if ans, ok := r.profileSeen[profileARN]; ok {
		return ans.role, ans.err
	}
	name := afterLastSlash(profileARN)
	if name == "" {
		return "", nil
	}
	resp, err := r.profileAPI.GetInstanceProfile(ctx, &iam.GetInstanceProfileInput{
		InstanceProfileName: aws.String(name),
	})
	ans := profileAnswer{}
	switch {
	case err != nil:
		ans.err = withCallName("iam:GetInstanceProfile", err)
	// An instance profile holds exactly one role in practice; AWS models it as
	// a list and has never allowed a second.
	case resp.InstanceProfile != nil && len(resp.InstanceProfile.Roles) > 0:
		ans.role = aws.ToString(resp.InstanceProfile.Roles[0].Arn)
	}
	r.profileSeen[profileARN] = ans
	return ans.role, ans.err
}

// ec2NameTag returns the instance's Name tag, which is where operators put the
// human label. EC2 has no name field of its own.
func ec2NameTag(tags []ec2types.Tag) string {
	for _, t := range tags {
		if aws.ToString(t.Key) == "Name" {
			return aws.ToString(t.Value)
		}
	}
	return ""
}

// afterLastSlash returns the trailing segment of an ARN path, which for an
// instance profile ARN is the profile name GetInstanceProfile expects.
func afterLastSlash(s string) string {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == '/' {
			return s[i+1:]
		}
	}
	return s
}

// lambdaVPCSubnets is a function's VPC subnets, sorted; nil when it is not
// attached to a VPC.
func lambdaVPCSubnets(v *lambdatypes.VpcConfigResponse) []string {
	if v == nil || len(v.SubnetIds) == 0 {
		return nil
	}
	out := append([]string(nil), v.SubnetIds...)
	sort.Strings(out)
	return out
}

// lambdaVPCSecurityGroups is a function's VPC security groups, sorted.
func lambdaVPCSecurityGroups(v *lambdatypes.VpcConfigResponse) []string {
	if v == nil || len(v.SecurityGroupIds) == 0 {
		return nil
	}
	out := append([]string(nil), v.SecurityGroupIds...)
	sort.Strings(out)
	return out
}
