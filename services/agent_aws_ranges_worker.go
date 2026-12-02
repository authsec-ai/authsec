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
func RunAWSRangesWorker(ctx context.Context) {
	if os.Getenv("AUTHSEC_DISABLE_AWS_RANGES_REFRESH") == "true" {
		log.Printf("[aws-ranges] refresh not started: AUTHSEC_DISABLE_AWS_RANGES_REFRESH=true")
		return
	}
	client := &http.Client{Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	load := func() {
		set, err := awsranges.Refresh(ctx, client, awsranges.URL, time.Now())
		if err != nil {
			log.Printf("[aws-ranges] refresh failed: %v", err)
			return
		}
		log.Printf("[aws-ranges] loaded %d prefixes (sync token %s)", set.Len(), set.SyncToken)
	}
	load()
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			load()
		}
	}
}
