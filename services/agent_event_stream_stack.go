package services

import (
	"context"
	"errors"
	"log"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/internal/vault"
)

/* agent_event_stream_stack.go: "stack launched" read from CloudFormation
   (SPEC-authsec-iga-backend §5.4 item 5; SecOps review fix F4).

   DECISION F4-12: GET .../event-stream's stack_launched stage reads each
   expected region's stack with the connector's discovery role
   (cloudformation:DescribeStacks, awsdiscovery.DescribeEventStreamStack),
   basis "cloudformation:DescribeStacks". A region that delivered events is
   launched whatever the read says (the events prove it). A region whose read
   failed (denied, throttled, unreachable) falls back to the old basis:
   launched once it delivered, else unknown with the reason. Without a probe
   (no Vault, tests) the stage is exactly as before (basis first_delivery).
   Reads are cached for a minute per connector and region and bounded to
   eight seconds per GET, so the page stays fast. */

// EventStreamStackProbe reads a connector's event stream stack in a region.
type EventStreamStackProbe interface {
	Stack(ctx context.Context, ws, connectorID uuid.UUID, region string) (awsdiscovery.StackStatus, error)
}

var stackProbeDeps struct {
	sync.RWMutex
	probe EventStreamStackProbe
}

// SetEventStreamStackProbe installs the probe (nil: none) and returns the undo.
func SetEventStreamStackProbe(p EventStreamStackProbe) (restore func()) {
	stackProbeDeps.Lock()
	prev := stackProbeDeps.probe
	stackProbeDeps.probe = p
	stackProbeDeps.Unlock()
	return func() { SetEventStreamStackProbe(prev) }
}

func eventStreamStackProbe() EventStreamStackProbe {
	stackProbeDeps.RLock()
	defer stackProbeDeps.RUnlock()
	return stackProbeDeps.probe
}

// InstallEventStreamStackProbe wires production: the discovery role through
// the onboarding service (ExternalIds in Vault). cmd/main.go calls it once.
func InstallEventStreamStackProbe(db *gorm.DB) {
	addr, tok := os.Getenv("VAULT_ADDR"), os.Getenv("VAULT_TOKEN")
	if addr == "" || tok == "" {
		log.Printf("[event-stream] VAULT_ADDR/VAULT_TOKEN not set: stack_launched is read from deliveries only")
		return
	}
	vc, err := vault.NewClient(addr, tok)
	if err != nil {
		log.Printf("[event-stream] vault client: %v; stack_launched is read from deliveries only", err)
		return
	}
	onboarding := NewAWSOnboardingService(db, vc)
	if eventStreamStackProbe() == nil {
		SetEventStreamStackProbe(&liveStackProbe{onboarding: onboarding, cache: map[string]cachedStack{}})
	}
	// AS-260: the same discovery role records the provenance of AuthSec's
	// own event-stream resources (aws_managed_resource.go).
	if awsManagedStackReader() == nil {
		SetAWSManagedStackReader(&liveManagedStackReader{onboarding: onboarding})
	}
	// P3 Complete setup: the region's stacks (component stacks, reconnect guard).
	if awsComponentStackReader() == nil {
		SetAWSComponentStackReader(&liveComponentStackReader{onboarding: onboarding})
	}
}

type cachedStack struct {
	st  awsdiscovery.StackStatus
	err error
	at  time.Time
}

type liveStackProbe struct {
	onboarding *AWSOnboardingService
	mu         sync.Mutex
	cache      map[string]cachedStack
}

const stackProbeTTL = time.Minute

func (p *liveStackProbe) Stack(ctx context.Context, ws, connectorID uuid.UUID, region string) (awsdiscovery.StackStatus, error) {
	key := ws.String() + "/" + connectorID.String() + "/" + region
	p.mu.Lock()
	if c, ok := p.cache[key]; ok && time.Since(c.at) < stackProbeTTL {
		p.mu.Unlock()
		return c.st, c.err
	}
	p.mu.Unlock()
	cfg, _, err := p.onboarding.ConfigForConnector(ctx, ws, connectorID, region)
	var st awsdiscovery.StackStatus
	if err == nil {
		st, err = awsdiscovery.DescribeEventStreamStack(ctx, cfg, region, connectorID.String())
	}
	if ctx.Err() == nil { // a request cut short is not remembered
		p.mu.Lock()
		p.cache[key] = cachedStack{st: st, err: err, at: time.Now()}
		p.mu.Unlock()
	}
	return st, err
}

// stackRead is one region's read: the status, or why it could not be read.
type stackRead struct {
	Status awsdiscovery.StackStatus
	Err    error
}

const stackProbeBudget = 8 * time.Second

// readEventStreamStacks reads the expected regions' stacks (nil without a
// probe, without delivery state or without expected regions).
func readEventStreamStacks(ctx context.Context, ws, connectorID uuid.UUID, view AgentEventStreamView, delivery StreamDelivery) map[string]stackRead {
	probe := eventStreamStackProbe()
	if probe == nil || !delivery.Available || view.State != AgentEventStreamActive {
		return nil
	}
	var regions []string
	for _, r := range delivery.Regions {
		if r.Expected {
			regions = append(regions, r.Region)
		}
	}
	if len(regions) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, stackProbeBudget)
	defer cancel()
	out := make(map[string]stackRead, len(regions))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for _, region := range regions {
		wg.Add(1)
		go func(region string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			st, err := probe.Stack(ctx, ws, connectorID, region)
			mu.Lock()
			out[region] = stackRead{Status: st, Err: err}
			mu.Unlock()
		}(region)
	}
	wg.Wait()
	return out
}

// StackBasisDescribeStacks is the stack stage's basis when CloudFormation
// was read.
const StackBasisDescribeStacks = "cloudformation:DescribeStacks"

// withStackReads rewrites the stack_launched stage from the stacks read
// (DECISION F4-12); setup is unchanged when stacks is nil or the stream is
// not on.
func withStackReads(setup EventStreamSetup, view AgentEventStreamView, delivery StreamDelivery, stacks map[string]stackRead) EventStreamSetup {
	if stacks == nil || view.State != AgentEventStreamActive || !delivery.Available {
		return setup
	}
	idx := -1
	for i, st := range setup.Stages {
		if st.Stage == SetupStageStackLaunched {
			idx = i
		}
	}
	if idx < 0 {
		return setup
	}
	stage := EventStreamSetupStage{Stage: SetupStageStackLaunched, Scope: "region", Basis: StackBasisDescribeStacks,
		Regions: []EventStreamSetupRegion{}}
	var expected, done, failed, inProgress, notFound, unknown int
	var failedIn, missingIn, unreadIn, reasons []string
	for _, r := range delivery.Regions {
		sr := EventStreamSetupRegion{Region: r.Region, Expected: r.Expected}
		delivered := r.State == StreamRegionReceiving || r.State == StreamRegionSilent
		read, probed := stacks[r.Region]
		switch {
		case probed && read.Err == nil && read.Status.State == awsdiscovery.StackFound:
			sr.State, sr.At = SetupDone, read.Status.At
		case delivered:
			sr.State, sr.At = SetupDone, r.LastReceivedAt // the events prove it
		case !probed:
			sr.State = SetupUnknown
		case read.Err != nil:
			sr.State = SetupUnknown
			msg := read.Err.Error()
			if errors.Is(read.Err, awsdiscovery.ErrStackReadDenied) {
				msg = awsdiscovery.ErrStackReadDenied.Error()
			}
			reasons = append(reasons, msg)
		case read.Status.State == awsdiscovery.StackInProgress:
			sr.State, sr.At = SetupInProgress, read.Status.At
		case read.Status.State == awsdiscovery.StackFailed:
			sr.State, sr.At = SetupFailed, read.Status.At
		default:
			sr.State = SetupPending // no stack of this connector in the region
		}
		if r.Expected {
			expected++
			switch sr.State {
			case SetupDone:
				done++
			case SetupFailed:
				failed++
				failedIn = append(failedIn, r.Region+" ("+read.Status.StackStatus+")")
			case SetupInProgress:
				inProgress++
			case SetupPending:
				notFound++
				missingIn = append(missingIn, r.Region)
			default:
				unknown++
				unreadIn = append(unreadIn, r.Region)
			}
		}
		stage.Regions = append(stage.Regions, sr)
	}
	switch {
	case expected > 0 && done == expected:
		stage.State = SetupDone
	case failed > 0:
		stage.State, stage.Reason = SetupFailed, setupStr("the stack failed in "+strings.Join(failedIn, ", "))
	case inProgress > 0:
		stage.State = SetupInProgress
	case done > 0:
		stage.State = SetupPartial
	case notFound > 0 && unknown == 0:
		stage.State, stage.Reason = SetupPending, setupStr("no event stream stack of this connector in "+strings.Join(missingIn, ", "))
	default:
		stage.State = SetupUnknown
	}
	if stage.Reason == nil && unknown > 0 {
		sort.Strings(unreadIn)
		r := "the stack could not be read in " + strings.Join(unreadIn, ", ")
		if len(reasons) > 0 {
			r += ": " + reasons[0]
		}
		stage.Reason = setupStr(r)
	}
	setup.Stages = append([]EventStreamSetupStage(nil), setup.Stages...) // never the caller's array
	setup.Stages[idx] = stage
	setup.Next = ""
	for _, st := range setup.Stages {
		if st.State != SetupDone {
			setup.Next = st.Stage
			break
		}
	}
	return setup
}
