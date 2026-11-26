package awsactions

// VendoredServices are the IAM service prefixes whose actions are vendored
// from the AWS service reference into servicereference.tsv (DECISION C3-4):
// the six the spec names for the classifier (iam, s3, logs, ec2, sts,
// cognito-idp / cognito-identity), every service an access-policy type acts
// on (internal/igagov access_*.go: bedrock, bedrock-agentcore, dynamodb, kms,
// lambda, secretsmanager, sns, sqs, ssm), and the services an attacker path
// on AWS commonly crosses (ECR, ECS, EKS, RDS, CloudTrail, Organizations,
// Glue, Athena, SageMaker, Kinesis, CloudWatch, EventBridge, Step Functions,
// API Gateway invoke, CloudFormation, CodeBuild). An action of any other
// service is classified only by the curated lists, else unknown -- never
// guessed from its name.
var VendoredServices = []string{
	"athena", "bedrock", "bedrock-agentcore", "cloudformation", "cloudtrail", "cloudwatch",
	"codebuild", "cognito-identity", "cognito-idp", "dynamodb", "ec2", "ecr", "ecs", "eks",
	"events", "execute-api", "glue", "iam", "kinesis", "kms", "lambda", "logs",
	"organizations", "rds", "s3", "sagemaker", "secretsmanager", "sns", "sqs", "ssm",
	"states", "sts",
}
