package services

import (
	"context"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
)

/* aws_onboarding_old_stacks.go: the unified flow's reconnect guard (AWS
   unified onboarding P3; design §10, spec §12; wt/CONTRACT-aws-health.md
   §U.5).

   An account whose AuthSec stacks from an earlier connection (a removed or
   purged connector, or another workspace's) still exist must not get a
   second set: that is duplicate infrastructure (two event streams, two
   trails, roles nobody uses). The account is known only at the discovery
   callback, so the guard runs there, once the role is proven and before the
   connector is written: it lists the stacks of the deployment region and the
   request's regions with the new discovery role and refuses with
   old_stacks_present, naming each stack with a console link.

   Fail-safe: a read that fails (denied, throttled, timeout) lets the
   connection go ahead. The guard prevents duplicates; it is not a security
   boundary, and a missing read permission must not block onboarding. */

// AWSOnbCodeOldStacksPresent: AuthSec stacks of an earlier connection are
// still in the account (contract §U.5).
const AWSOnbCodeOldStacksPresent = "old_stacks_present"

// oldStacksMax bounds the list the request records.
const oldStacksMax = 20

// oldStacksBudget bounds the reads inside the callback's deadline.
const oldStacksBudget = 8 * time.Second

// OldAuthSecStack is one stack the guard names.
type OldAuthSecStack struct {
	Name       string `json:"name"`
	Region     string `json:"region"`
	Status     string `json:"status"`
	StackID    string `json:"stack_id"`
	ConsoleURL string `json:"console_url"`
}

// oldStackLister lists a region's stacks with a session config (tests
// replace it).
var oldStackLister = func(ctx context.Context, cfg aws.Config, region string) ([]awsdiscovery.AuthSecStack, error) {
	return awsdiscovery.DescribeRegionStacks(ctx, cfg, region)
}

// isOldAuthSecStack decides one stack (pure): a root stack outside this
// request's root that AuthSec's links made (name prefix and a TemplateVersion
// output), or any stack naming another connector in ConnectorId (StackSet
// members included). Stacks being deleted never count.
func isOldAuthSecStack(s awsdiscovery.AuthSecStack, rootID, discoveryStackID, connectorID string) bool {
	if s.Deleting() || s.StackID == "" {
		return false
	}
	if rootID != "" && (s.StackID == rootID || s.RootID == rootID) {
		return false
	}
	if s.StackID == discoveryStackID {
		return false
	}
	if s.ConnectorID != "" {
		return !strings.EqualFold(s.ConnectorID, connectorID)
	}
	return !s.Nested() && s.HasAuthSecName() && s.TemplateVersion != ""
}

// findOldAuthSecStacks lists the old stacks in regions (nil on no read).
func findOldAuthSecStacks(ctx context.Context, config func(region string) (aws.Config, error), regions []string,
	rootID, discoveryStackID, connectorID string) []OldAuthSecStack {
	ctx, cancel := context.WithTimeout(ctx, oldStacksBudget)
	defer cancel()
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		out []OldAuthSecStack
		sem = make(chan struct{}, 4)
	)
	for _, region := range regions {
		wg.Add(1)
		go func(region string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			cfg, err := config(region)
			if err == nil {
				var stacks []awsdiscovery.AuthSecStack
				stacks, err = oldStackLister(ctx, cfg, region)
				if err == nil {
					mu.Lock()
					for _, s := range stacks {
						if isOldAuthSecStack(s, rootID, discoveryStackID, connectorID) {
							out = append(out, OldAuthSecStack{Name: s.StackName, Region: region, Status: s.StackStatus, StackID: s.StackID,
								ConsoleURL: stackConsoleURL(region, s.StackName, s.StackID)})
						}
					}
					mu.Unlock()
					return
				}
			}
			// Fail-safe: an unreadable region does not refuse the connection.
			log.Printf("[aws-req] reconnect guard: region %s not read: %v", region, err)
		}(region)
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].Region+out[i].Name < out[j].Region+out[j].Name })
	if len(out) > oldStacksMax {
		out = out[:oldStacksMax]
	}
	return out
}

// oldStacksGuard is the request's BeforeWrite: it refuses an account where
// AuthSec stacks of an earlier connection remain.
func (s *AWSOnboardingRequestService) oldStacksGuard(r *awsOnbRequest, discoveryStackID string) func(ctx context.Context, account string,
	config func(region string) (aws.Config, error)) error {
	rootID := ""
	if r.RootStackID != nil {
		rootID = *r.RootStackID
	}
	regions := []string{r.DeploymentRegion}
	for _, reg := range r.Regions {
		if !containsFold(regions, reg) {
			regions = append(regions, reg)
		}
	}
	connectorID := r.ReservedConnectorID.String()
	return func(ctx context.Context, account string, config func(region string) (aws.Config, error)) error {
		old := findOldAuthSecStacks(ctx, config, regions, rootID, discoveryStackID, connectorID)
		if len(old) == 0 {
			return nil
		}
		names := make([]string, 0, len(old))
		for _, o := range old {
			names = append(names, o.Name+" ("+o.Region+")")
		}
		oe := onbErr(AWSOnbCodeOldStacksPresent, "AuthSec stacks from an earlier connection are still in account %s: %s. "+
			"Delete them first so nothing is duplicated, then start again.", account, strings.Join(names, ", "))
		oe.Detail = map[string]any{"stacks": old}
		return oe
	}
}
