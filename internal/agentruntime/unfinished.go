package agentruntime

import "errors"

// UnfinishedError is a failure that names the events it left unprocessed. A
// sink that finished part of a batch returns one; any other error of a sink
// means the whole batch.
type UnfinishedError struct {
	EventIDs []string
	Err      error // the first failure
}

func (e *UnfinishedError) Error() string { return e.Err.Error() }

func (e *UnfinishedError) Unwrap() error { return e.Err }

// Add records that events were left by err. The first error is kept.
func (e *UnfinishedError) Add(err error, events []Event) {
	if err == nil {
		return
	}
	if e.Err == nil {
		e.Err = err
	}
	have := make(map[string]bool, len(e.EventIDs))
	for _, id := range e.EventIDs {
		have[id] = true
	}
	for _, id := range unfinishedIDs(err, events) {
		if !have[id] {
			have[id] = true
			e.EventIDs = append(e.EventIDs, id)
		}
	}
}

// OrNil is e as an error, nil when nothing failed.
func (e *UnfinishedError) OrNil() error {
	if e.Err == nil {
		return nil
	}
	return e
}

// Unfinished returns the events that err, from dispatching them, leaves
// unprocessed: the ones it names, else all of them. None when err is nil.
func Unfinished(err error, events []Event) []Event {
	if err == nil {
		return nil
	}
	left := map[string]bool{}
	for _, id := range unfinishedIDs(err, events) {
		left[id] = true
	}
	var out []Event
	for _, e := range events {
		if left[e.EventID] {
			out = append(out, e)
		}
	}
	return out
}

func unfinishedIDs(err error, events []Event) []string {
	var named *UnfinishedError
	if errors.As(err, &named) {
		return named.EventIDs
	}
	ids := make([]string, 0, len(events))
	for _, e := range events {
		if e.EventID != "" {
			ids = append(ids, e.EventID)
		}
	}
	return ids
}
