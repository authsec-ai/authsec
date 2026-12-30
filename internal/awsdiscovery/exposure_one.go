package awsdiscovery

import (
	"context"
	"errors"
	"strings"
)

// Reading one resource again, for a finding whose fix was just made or that
// someone asks about. The same calls, through the same role, as the account's
// exposure scan (CollectS3Public, CollectCognito), for that resource alone.

// Gone: AWS answered that the resource doesn't exist. A refused or failed read
// is never "gone".
const (
	codeNoSuchBucket     = "NoSuchBucket"
	codeResourceNotFound = "ResourceNotFoundException"
)

var errNoS3Client = errors.New("no S3 client for the region")

// ReadBucketPublic reads one bucket's public posture. region is where the last
// scan saw it ("": ask AWS). gone: AWS says there is no such bucket. The
// verdict, and the calls that failed, are on the posture.
func ReadBucketPublic(ctx context.Context, partition, account, home, name, region string, clients S3PublicClientsFunc) (p BucketPublicPosture, gone bool, err error) {
	if partition == "" {
		partition = "aws"
	}
	p = BucketPublicPosture{Name: name, ARN: "arn:" + partition + ":s3:::" + name, Region: region,
		PublicPolicyActions: []string{}, PublicStatements: []PublicStatement{}, PublicVia: []string{}, ReadErrors: []string{}}
	hc, err := clients(ctx, home)
	if err != nil {
		return p, false, err
	}
	if hc.S3 == nil {
		return p, false, errNoS3Client
	}
	var cov SurfaceCoverage
	p.Account = readAccountBlock(ctx, account, hc.Control, &cov)
	readBucketRegion(ctx, hc.S3, &p)
	c := hc
	if p.Region != "" && p.Region != home {
		if c, err = clients(ctx, p.Region); err != nil {
			return p, false, err
		}
		if c.S3 == nil {
			return p, false, errNoS3Client
		}
	}
	readBucketPosture(ctx, c.S3, &p)
	for _, e := range p.ReadErrors {
		if strings.HasSuffix(e, " "+codeNoSuchBucket) {
			return p, true, nil
		}
	}
	EvaluateBucketPublic(&p)
	return p, false, nil
}

// ReadCognitoUserPool reads one user pool. failed names the call AWS refused
// or failed ("" when it answered).
func ReadCognitoUserPool(ctx context.Context, partition, account, region, id string, api CognitoIDPAPI) (p CognitoUserPool, gone bool, failed string) {
	cov := SurfaceCoverage{State: CoverageComplete}
	p, ok := readUserPool(ctx, api, cognitoPlace{partition, account, region}, id, &cov)
	return p, !ok && cov.Code == codeResourceNotFound, failedRead(ok, cov, "cognito-idp:DescribeUserPool")
}

// ReadCognitoIdentityPool reads one identity pool and its roles. failed names
// the first call AWS refused or failed ("" when both answered).
func ReadCognitoIdentityPool(ctx context.Context, partition, account, region, id string, api CognitoIdentityAPI) (p CognitoIdentityPool, gone bool, failed string) {
	cov := SurfaceCoverage{State: CoverageComplete}
	p, ok := readIdentityPool(ctx, api, cognitoPlace{partition, account, region}, id, &cov)
	return p, !ok && cov.Code == codeResourceNotFound, failedRead(ok, cov, "cognito-identity:DescribeIdentityPool")
}

func failedRead(ok bool, cov SurfaceCoverage, call string) string {
	switch {
	case cov.Call != "":
		return cov.Call + " " + cov.Code
	case !ok:
		return call + " returned nothing"
	}
	return ""
}
