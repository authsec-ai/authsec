package monitoring

import (
	"errors"
	"log"
	"strconv"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// The AWS event stream ingest (POST /authsec/ingest/aws/events), per
// connector (AS-271). EventBridge's API destination waits 5 seconds for an
// answer and retries a timeout, a 429 and a 5xx, so these say why a stream
// retries: agent_event_ingest_requests_total by answer, and how long each
// answer took. The connector label is the connector id ("unauthenticated"
// before the secret is checked); no payload, account or secret is recorded.
var (
	agentEventIngestRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "agent_event_ingest_requests_total",
		Help: "AWS event stream ingest answers, by connector and HTTP status (429: over the per-region limit; 503: could not record, retried).",
	}, []string{"connector", "code"})
	agentEventIngestSeconds = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "agent_event_ingest_duration_seconds",
		Help:    "Time to answer an AWS event stream delivery, by connector. EventBridge retries a delivery not answered within 5 seconds.",
		Buckets: []float64{0.05, 0.1, 0.25, 0.5, 1, 2, 3, 4, 5, 10},
	}, []string{"connector"})
	agentEventIngestRegister sync.Once
)

// RecordAgentEventIngest records one ingest answer. It registers the
// collectors with the default registry (what /authsec/metrics serves) on
// first use.
func RecordAgentEventIngest(connector string, code int, took time.Duration) {
	agentEventIngestRegister.Do(func() {
		for _, c := range []prometheus.Collector{agentEventIngestRequests, agentEventIngestSeconds} {
			if err := prometheus.Register(c); err != nil {
				var are prometheus.AlreadyRegisteredError
				if !errors.As(err, &are) {
					log.Printf("could not register the agent event ingest metrics: %v", err)
				}
			}
		}
	})
	agentEventIngestRequests.WithLabelValues(connector, strconv.Itoa(code)).Inc()
	agentEventIngestSeconds.WithLabelValues(connector).Observe(took.Seconds())
}
