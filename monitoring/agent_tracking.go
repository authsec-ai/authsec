package monitoring

import (
	"errors"
	"log"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// Shadow tracking decisions (tracking/1, migration 475): how many events the
// decision writer recorded ("written"), found already decided the same way
// ("unchanged"), could not record ("failed"; alerting is never affected),
// settled later from their captured inputs ("recovered"), or could not even
// capture ("capture_failed": that decision is lost). The backlog gauges say
// how many wait and for how long. No workspace, account or event label.
var (
	agentTrackingDecisions = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "agent_tracking_decisions_total",
		Help: "Shadow tracking decisions by result: written, unchanged, failed, recovered, capture_failed (a failure never affects alerting).",
	}, []string{"result"})
	agentTrackingBacklog = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "agent_tracking_decision_backlog",
		Help: "Events whose tracking decision is not written yet, by state: pending, failed.",
	}, []string{"state"})
	agentTrackingLag = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "agent_tracking_decision_oldest_seconds",
		Help: "Age of the oldest event still waiting for its tracking decision (0 when none waits).",
	})
	agentTrackingRegister sync.Once
)

// RecordTrackingDecisions adds n events of one result.
func RecordTrackingDecisions(result string, n int) {
	if n <= 0 {
		return
	}
	registerTrackingMetrics()
	agentTrackingDecisions.WithLabelValues(result).Add(float64(n))
}

// SetTrackingBacklog publishes what waits for a decision, over every workspace.
func SetTrackingBacklog(pending, failed int64, oldest time.Duration) {
	registerTrackingMetrics()
	agentTrackingBacklog.WithLabelValues("pending").Set(float64(pending))
	agentTrackingBacklog.WithLabelValues("failed").Set(float64(failed))
	agentTrackingLag.Set(oldest.Seconds())
}

func registerTrackingMetrics() {
	agentTrackingRegister.Do(func() {
		for _, c := range []prometheus.Collector{agentTrackingDecisions, agentTrackingBacklog, agentTrackingLag} {
			if err := prometheus.Register(c); err != nil {
				var are prometheus.AlreadyRegisteredError
				if !errors.As(err, &are) {
					log.Printf("could not register the tracking decision metrics: %v", err)
				}
			}
		}
	})
}
