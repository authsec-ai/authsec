package monitoring

import (
	"errors"
	"log"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
)

// agent_poll_excluded_total: events the scheduled CloudTrail poll left out
// before the agent-runtime sinks, by reason (AS-370). The only reason is
// own_eventbridge_invocation: EventBridge's own AssumeRole of the
// connector's recorded event stream invoke role. Counted once per event (an
// event re-read in the poll's overlap is not counted again). No connector,
// account, ARN or payload is a label.
var (
	agentPollExcluded = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "agent_poll_excluded_total",
		Help: "CloudTrail poll events left out before evaluation and storage, by reason (only EventBridge's own invoke-role AssumeRole).",
	}, []string{"reason"})
	agentPollExcludedRegister sync.Once
)

// RecordAgentPollExcluded adds n left-out events of reason. It registers the
// collector with the default registry on first use.
func RecordAgentPollExcluded(reason string, n int) {
	agentPollExcludedRegister.Do(func() {
		if err := prometheus.Register(agentPollExcluded); err != nil {
			var are prometheus.AlreadyRegisteredError
			if !errors.As(err, &are) {
				log.Printf("could not register the agent poll exclusion metric: %v", err)
			}
		}
	})
	if n > 0 {
		agentPollExcluded.WithLabelValues(reason).Add(float64(n))
	}
}
