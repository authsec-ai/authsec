package services

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/time/rate"

	"github.com/authsec-ai/authsec/internal/awsdiscovery"
	"github.com/authsec-ai/authsec/monitoring"
)

// Event stream delivery flow control (AS-271, UberX 2026-12-16: 589
// deliveries needed 862 retries). EventBridge's API destination waits 5
// seconds for an answer and retries a timeout, a 429 and a 5xx. What the
// ingest did that made it retry, from the code before this change:
//
//   - its time budget was the dispatch's alone: the sinks had 4 seconds, but
//     the secret check, the seen/stream transaction and region heartbeats
//     ran before them, and after them MarkResourcesFromEvents (request
//     context, unbounded), markDispatched (its own 5 seconds) and, once an
//     hour, the seen-event purge (request context, unbounded) all ran before
//     the answer. A delivery could take well over 5 seconds while its
//     dispatch kept within 4: EventBridge counted it as failed and retried.
//   - a retry arriving while the first attempt was still dispatching found
//     its event not yet marked dispatched and dispatched it again, in
//     parallel. The alert sink serializes an identity's events on an
//     advisory lock, so the duplicate queued behind the original and the
//     next delivery behind both: each timeout made the next one likelier.
//   - the per-connector limit (100/s, burst 200, per process) was shared by
//     every region of a StackSet stream, whose regions each send up to the
//     template's InvocationRateLimit (50/s by default): three busy regions
//     were enough for 429s. A single-region stream such as UberX's (50/s)
//     stays under it, so 429s are not the cause there.
//
// What it does now: every synchronous step shares one budget
// (AgentEventRequestBudget, under EventBridge's 5 seconds); the dispatch
// ends early enough for the dispatched mark; the resource-deletion marks and
// the purge run after the answer, bounded; a retry of an event still being
// dispatched waits for that dispatch and answers by its outcome instead of
// dispatching it again; the limit is per connector AND region. Each answer
// is counted per connector (agent_event_ingest_requests_total, by status,
// and agent_event_ingest_duration_seconds) and summarized in one log line
// per connector and minute. Whether the UberX retries were timeouts or 503s
// cannot be told from the code: the counters above answer it on the next
// delivery burst.

const (
	// AgentEventRequestBudget bounds everything an ingest request does before
	// it answers: EventBridge waits 5 seconds.
	AgentEventRequestBudget = 4 * time.Second
	// agentEventMarkReserve is kept at the end of the budget for the
	// dispatched mark; the dispatch ends before it.
	agentEventMarkReserve = 750 * time.Millisecond
	// agentEventAfterTimeout bounds the work run after the answer.
	agentEventAfterTimeout = 30 * time.Second
	// agentEventAfterSlots bounds how many deliveries' after-work runs at
	// once; above it the resource-deletion marks are left to the rescan.
	agentEventAfterSlots = 8
	// agentEventStatsEvery is the per-connector summary log interval.
	agentEventStatsEvery = time.Minute
	// agentEventSlow is the answer time counted as slow in the summary.
	agentEventSlow = 3 * time.Second
)

/* --------------------------------- limits --------------------------------- */

type agentEventLimitKey struct {
	connector uuid.UUID
	region    string
}

// AllowRegion takes one request from the connector's limit for region (the
// EventBridge envelope's region: the bus, hence the stack, that sent it).
// Each region of a connector has its own bucket (AGENT_EVENT_INGEST_RPS and
// _BURST, default 100/s and 200: twice the template's default
// InvocationRateLimit). A connector's regions beyond streamMaxRegions, and a
// body whose region is unreadable, share one bucket, so a forged region
// cannot multiply the budget without bound. false means 429.
func (s *AgentRuntimeIngestService) AllowRegion(connectorID uuid.UUID, region string) bool {
	s.limitMu.Lock()
	if s.regionLimiters == nil {
		s.regionLimiters = map[agentEventLimitKey]*rate.Limiter{}
		s.regionCount = map[uuid.UUID]int{}
	}
	if awsdiscovery.ValidateRegion(region) != nil {
		region = ""
	}
	k := agentEventLimitKey{connectorID, region}
	l, ok := s.regionLimiters[k]
	if !ok && region != "" && s.regionCount[connectorID] >= streamMaxRegions {
		k.region = ""
		l, ok = s.regionLimiters[k]
	}
	if !ok {
		l = rate.NewLimiter(s.rps, s.burst)
		s.regionLimiters[k] = l
		if k.region != "" {
			s.regionCount[connectorID]++
		}
	}
	s.limitMu.Unlock()
	return l.Allow()
}

// AgentEventRegionOf is the EventBridge envelope region of a request body
// (of its first event, for an array): the limiter's key. "" when it cannot
// be read; the body is checked properly by Ingest.
func AgentEventRegionOf(body []byte) string {
	var one struct {
		Region string `json:"region"`
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return ""
	}
	switch trimmed[0] {
	case '{':
		if json.Unmarshal(trimmed, &one) != nil {
			return ""
		}
	case '[':
		var arr []struct {
			Region string `json:"region"`
		}
		if json.Unmarshal(trimmed, &arr) != nil || len(arr) == 0 {
			return ""
		}
		one.Region = arr[0].Region
	default:
		return ""
	}
	if awsdiscovery.ValidateRegion(one.Region) != nil {
		return ""
	}
	return one.Region
}

/* ------------------------------- deadlines -------------------------------- */

// dispatchContext bounds the sinks: s.dispatchTimeout, and never past the
// request's deadline less the dispatched mark's reserve.
func (s *AgentRuntimeIngestService) dispatchContext(ctx context.Context) (context.Context, context.CancelFunc) {
	d := s.dispatchTimeout
	if dl, ok := ctx.Deadline(); ok {
		if left := time.Until(dl) - agentEventMarkReserve; left < d {
			d = left
		}
	}
	if d <= 0 {
		d = time.Millisecond // already out of budget: fail fast, EventBridge retries
	}
	return context.WithTimeout(ctx, d)
}

// afterAnswer runs fn after the delivery is answered, detached from the
// request, bounded in time and in how many run at once. false: no slot (fn
// was not run).
func (s *AgentRuntimeIngestService) afterAnswer(fn func(ctx context.Context)) bool {
	s.afterOnce.Do(func() { s.afterSlots = make(chan struct{}, agentEventAfterSlots) })
	select {
	case s.afterSlots <- struct{}{}:
	default:
		return false
	}
	go func() {
		defer func() { <-s.afterSlots }()
		ctx, cancel := context.WithTimeout(context.Background(), agentEventAfterTimeout)
		defer cancel()
		fn(ctx)
	}()
	return true
}

/* -------------------------------- in flight -------------------------------- */

// agentEventInflight is one event id being dispatched by this process.
type agentEventInflight struct {
	done chan struct{}
	err  error
}

// claimInflight claims ids of ws for this delivery. mine are the ids this
// delivery dispatches; theirs are dispatches of the other ids already
// running in this process (an EventBridge retry of a delivery still being
// processed). release(err) ends this delivery's claims with its outcome; it
// must be called exactly once.
func (s *AgentRuntimeIngestService) claimInflight(ws uuid.UUID, ids []string) (mine map[string]bool,
	theirs []*agentEventInflight, release func(error)) {
	mine = map[string]bool{}
	own := &agentEventInflight{done: make(chan struct{})}
	var keys []string
	s.inflightMu.Lock()
	if s.inflight == nil {
		s.inflight = map[string]*agentEventInflight{}
	}
	seen := map[*agentEventInflight]bool{}
	for _, id := range ids {
		k := ws.String() + "/" + id
		if other, ok := s.inflight[k]; ok {
			if !seen[other] {
				seen[other] = true
				theirs = append(theirs, other)
			}
			continue
		}
		s.inflight[k] = own
		keys = append(keys, k)
		mine[id] = true
	}
	s.inflightMu.Unlock()
	var once sync.Once
	release = func(err error) {
		once.Do(func() {
			s.inflightMu.Lock()
			for _, k := range keys {
				if s.inflight[k] == own {
					delete(s.inflight, k)
				}
			}
			s.inflightMu.Unlock()
			own.err = err
			close(own.done)
		})
	}
	return mine, theirs, release
}

// waitInflight waits for other deliveries' dispatches of this delivery's
// events: nil when all of them succeeded, ErrAgentEventDispatch when one
// failed or did not finish within ctx (EventBridge retries).
func waitInflight(ctx context.Context, theirs []*agentEventInflight) error {
	for _, t := range theirs {
		select {
		case <-t.done:
			if t.err != nil {
				return ErrAgentEventDispatch
			}
		case <-ctx.Done():
			return ErrAgentEventDispatch
		}
	}
	return nil
}

/* ---------------------------------- stats ---------------------------------- */

type agentEventStatsWindow struct {
	start                                   time.Time
	n, c202, c401, c429, c503, cOther, slow int
	total, max                              time.Duration
}

// RecordIngest counts one answer: the per-connector metrics, and a summary
// log line per connector and minute (counts by answer, mean and max time;
// never a payload). connector is "" before the secret is checked.
func (s *AgentRuntimeIngestService) RecordIngest(connector string, status int, took time.Duration) {
	if connector == "" {
		connector = "unauthenticated"
	}
	monitoring.RecordAgentEventIngest(connector, status, took)
	now := s.now()
	s.statsMu.Lock()
	if s.stats == nil {
		s.stats = map[string]*agentEventStatsWindow{}
	}
	w := s.stats[connector]
	if w == nil {
		w = &agentEventStatsWindow{start: now}
		s.stats[connector] = w
	}
	if s.lastAttempt == nil {
		s.lastAttempt = map[string]IngestAttempt{}
	}
	s.lastAttempt[connector] = IngestAttempt{At: now.UTC(), Status: status}
	w.n++
	switch status {
	case http.StatusAccepted:
		w.c202++
	case http.StatusUnauthorized:
		w.c401++
	case http.StatusTooManyRequests:
		w.c429++
	case http.StatusServiceUnavailable:
		w.c503++
	default:
		w.cOther++
	}
	if took >= agentEventSlow {
		w.slow++
	}
	w.total += took
	if took > w.max {
		w.max = took
	}
	var flush *agentEventStatsWindow
	if now.Sub(w.start) >= agentEventStatsEvery {
		flush = w
		delete(s.stats, connector)
	}
	s.statsMu.Unlock()
	if flush != nil {
		log.Printf("[agent-event-ingest] stage=summary connector=%s window=%s requests=%d accepted=%d unauthorized=%d rate_limited=%d unavailable=%d other=%d slow=%d mean_ms=%d max_ms=%d",
			connector, now.Sub(flush.start).Round(time.Second), flush.n, flush.c202, flush.c401, flush.c429, flush.c503,
			flush.cOther, flush.slow, (flush.total / time.Duration(flush.n)).Milliseconds(), flush.max.Milliseconds())
	}
}

// IngestAttempt is the last ingest answer a connector got on this replica.
type IngestAttempt struct {
	At     time.Time `json:"at"`
	Status int       `json:"status"`
}

// LastIngestAttempt is the connector's last ingest answer on this replica
// (nil when this replica has answered none).
func (s *AgentRuntimeIngestService) LastIngestAttempt(connectorID string) *IngestAttempt {
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	if a, ok := s.lastAttempt[connectorID]; ok {
		return &a
	}
	return nil
}
