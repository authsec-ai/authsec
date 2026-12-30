package services

import (
	"context"
	"strings"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/authsec-ai/authsec/internal/tenancy"
)

// Findings by queue (GET /exposures?queue=, AS-510): the stage decides the
// queue, so the counts and the rows come from the same evaluation.

// The classes of finding. A configuration is something in AWS that is open now
// and that a fix closes; an activity is something an identity did, which no
// setting undoes.
const (
	ExposureClassConfiguration = "configuration"
	ExposureClassActivity      = "activity"
)

var exposureClassKinds = map[string][]string{
	ExposureClassConfiguration: {ExposureCognitoUnauth, ExposureCognitoSelfSign, ExposurePublicS3, ExposureOldAccessKey},
	ExposureClassActivity:      {ExposureLogSearched},
}

// exposureQueueMax is how many current findings a page evaluates; more is said.
const exposureQueueMax = 1000

// ExposurePage is one queue's findings and every queue's count.
type ExposurePage struct {
	Rows []ExposureView
	Meta ExposurePageMeta
}

// ExposurePageMeta counts findings. Complete false: the workspace has more
// current findings than one page evaluates, so the counts are of those read.
type ExposurePageMeta struct {
	Queues   map[string]int `json:"queues"`
	Total    int            `json:"total"` // in the asked queue
	Complete bool           `json:"complete"`
}

// ListExposureQueue lists the findings of one queue, most severe and most
// recent first (the resolved queue: the last resolved first).
func ListExposureQueue(ctx context.Context, db *gorm.DB, ws uuid.UUID, f ExposureFilter) (*ExposurePage, error) {
	if err := RequireExposures(db); err != nil {
		return nil, err
	}
	if !oneOf(f.Queue, ExposureQueues) {
		return nil, GovBadParam("queue", "queue must be one of "+strings.Join(ExposureQueues, ", ")+".")
	}
	if f.Status != "" {
		return nil, GovBadParam("status", "status can't be combined with queue.")
	}
	where, args, err := f.where(ws)
	if err != nil {
		return nil, err
	}
	out := &ExposurePage{Rows: []ExposureView{}, Meta: ExposurePageMeta{Queues: map[string]int{}, Complete: true}}
	for _, q := range ExposureQueues {
		out.Meta.Queues[q] = 0
	}
	err = tenancy.InWorkspaceRead(ctx, db, ws, func(tx *gorm.DB) error {
		where += ` AND ` + notRemovedConnectorSQL("exposure", "connector_id")
		current, err := scanExposures(tx, `SELECT `+exposureCols+` FROM exposure WHERE `+where+` AND status IN ('open', 'accepted')`+exposureOrder+` LIMIT ?`,
			append(append([]any{}, args...), exposureQueueMax+1)...)
		if err != nil {
			return err
		}
		if len(current) > exposureQueueMax {
			current, out.Meta.Complete = current[:exposureQueueMax], false
		}
		if err := setExposureResolutions(tx, ws, current); err != nil {
			return err
		}
		for _, e := range current {
			out.Meta.Queues[e.Resolution.Queue]++
			if e.Resolution.Queue == f.Queue && len(out.Rows) < f.Limit {
				out.Rows = append(out.Rows, e)
			}
		}
		var resolved int64
		if err := tx.Raw(`SELECT count(*) FROM exposure WHERE `+where+` AND status IN ('fixed', 'closed')`, args...).Scan(&resolved).Error; err != nil {
			return err
		}
		out.Meta.Queues[QueueResolved] = int(resolved)
		out.Meta.Total = out.Meta.Queues[f.Queue]
		if f.Queue != QueueResolved {
			return nil
		}
		if out.Rows, err = scanExposures(tx, `SELECT `+exposureCols+` FROM exposure WHERE `+where+` AND status IN ('fixed', 'closed')
		    ORDER BY COALESCE(fixed_at, updated_at) DESC, id LIMIT ?`, append(append([]any{}, args...), f.Limit)...); err != nil {
			return err
		}
		return setExposureResolutions(tx, ws, out.Rows)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
