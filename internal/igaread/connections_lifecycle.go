package igaread

import (
	"context"

	"github.com/google/uuid"
)

// AWSAccessLost is the set of the workspace's live AWS connectors whose
// access is lost by the /connections rule (connections_access.go), for the
// AWS connector routes' lifecycle (internal/integrationlifecycle): the same
// rule the connections list applies, read the same way.
func (r *Reader) AWSAccessLost(ctx context.Context) (map[uuid.UUID]bool, error) {
	out := map[uuid.UUID]bool{}
	err := r.Read(ctx, Pin{}, func(q *Query) error {
		lost, err := connAccessLost(q)
		if err != nil {
			return err
		}
		for id := range lost {
			out[id] = true
		}
		return nil
	})
	return out, err
}
