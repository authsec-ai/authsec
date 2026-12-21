package monitoring

import (
	"errors"
	"log"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
)

// Shadow tracking decisions (tracking/1, migration 475): how many events the
// decision writer recorded ("written"), found already decided the same way
// ("unchanged"), or could not record ("failed"; alerting is never affected).
// No workspace, account or event label.
var (
	agentTrackingDecisions = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "agent_tracking_decisions_total",
		Help: "Shadow tracking decisions by result: written, unchanged, failed (a failure never affects alerting).",
	}, []string{"result"})
	agentTrackingRegister sync.Once
)

// RecordTrackingDecisions adds n events of one result.
func RecordTrackingDecisions(result string, n int) {
	if n <= 0 {
		return
	}
	agentTrackingRegister.Do(func() {
		if err := prometheus.Register(agentTrackingDecisions); err != nil {
			var are prometheus.AlreadyRegisteredError
			if !errors.As(err, &are) {
				log.Printf("could not register the tracking decision metrics: %v", err)
			}
		}
	})
	agentTrackingDecisions.WithLabelValues(result).Add(float64(n))
}
