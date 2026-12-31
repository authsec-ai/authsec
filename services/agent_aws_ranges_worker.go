package services

import (
	"context"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/authsec-ai/authsec/internal/agentruntime/awsranges"
)

// RunAWSRangesWorker loads AWS's published IP ranges (ip-ranges.json, a fixed
// AWS URL, not a tenant-chosen one) at start and then daily, for
// R-OFF-AWS-ROLE-CREDS (SecOps C4). Until a load succeeds the rule reads
// "unavailable" on Coverage; a copy older than 7 days reads "degraded".
// AUTHSEC_DISABLE_AWS_RANGES_REFRESH=true turns it off (the rule then stays
// unavailable).
//
// DECISION N1-9 (review §2: a replica whose load failed stayed silent for
// 24 h): a failed load is recorded (awsranges.RecordFailure, so Coverage
// names the failure and the next try) and retried after
// awsranges.RetryDelay -- 1 minute, doubling, at most an hour -- until one
// succeeds; then the daily schedule resumes.
func RunAWSRangesWorker(ctx context.Context) {
	if os.Getenv("AUTHSEC_DISABLE_AWS_RANGES_REFRESH") == "true" {
		log.Printf("[aws-ranges] refresh not started: AUTHSEC_DISABLE_AWS_RANGES_REFRESH=true")
		return
	}
	client := &http.Client{Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	runAWSRangesLoop(ctx, func(ctx context.Context, now time.Time) error {
		set, err := awsranges.Refresh(ctx, client, awsranges.URL, now)
		if err == nil {
			log.Printf("[aws-ranges] loaded %d prefixes (sync token %s)", set.Len(), set.SyncToken)
		}
		return err
	}, time.Now, func(ctx context.Context, d time.Duration) bool {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			return true
		}
	})
}

// awsRangesDaily is the refresh interval after a successful load.
const awsRangesDaily = 24 * time.Hour

// runAWSRangesLoop loads, then waits a day after a success or
// awsranges.RetryDelay after the n-th failure in a row; wait returns false
// when ctx ends.
func runAWSRangesLoop(ctx context.Context, load func(context.Context, time.Time) error, now func() time.Time,
	wait func(context.Context, time.Duration) bool) {
	failures := 0
	for {
		at := now()
		next := awsRangesDaily
		if err := load(ctx, at); err != nil {
			failures++
			next = awsranges.RetryDelay(failures)
			awsranges.RecordFailure(err, at, at.Add(next))
			log.Printf("[aws-ranges] refresh failed (%d in a row), retrying in %s: %v", failures, next, err)
		} else {
			failures = 0
		}
		if !wait(ctx, next) {
			return
		}
	}
}
