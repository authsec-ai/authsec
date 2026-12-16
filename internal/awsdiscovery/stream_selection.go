package awsdiscovery

import (
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// What the agent event stream forwards when ForwardAllManagementEvents is
// 'false' (SecOps N2, PR #114 review §2): the branches of AuthSecEventRule's
// EventPattern that do not depend on ForwardAllCond, read from the embedded
// template itself (AgentEventStreamTemplate), so coverage can never disagree
// with what a customer's stack actually forwards. With 'true' the extra
// branch forwards every management event (eventCategory Management).
//
// A branch forwards an event when its source is listed and, where the branch
// says so, the event is a write (readOnly false), its name is listed, or its
// error code is listed. Every busy-source branch also requires the caller to
// have made the call itself (no userIdentity.invokedBy); coverage only asks
// about calls a principal makes, so that condition is kept but not tested.
// Since 2026-12-17 (AS-270) the other branches come in pairs: one for calls
// without invokedBy, one for every invokedBy but the API destination
// service's (ExcludeInvokers), so EventBridge's own reads of the
// connection's secret are never forwarded.

// StreamBranch is one non-conditional branch of the forwarding pattern.
type StreamBranch struct {
	Sources    map[string]bool
	Names      map[string]bool // nil: any name
	WritesOnly bool            // readOnly: [false]
	ErrorCodes map[string]bool // nil: any outcome
	CallerOnly bool            // userIdentity.invokedBy must be absent
	// ExcludeInvokers: userIdentity.invokedBy must be present and none of
	// these (an anything-but filter; nil: no such filter).
	ExcludeInvokers map[string]bool
}

// APIDestinationsInvoker is the userIdentity.invokedBy of the calls
// EventBridge's API destination service makes itself (its reads of the
// connection's secret on every delivery). The stream never forwards them
// (AS-270).
const APIDestinationsInvoker = "apidestinations.events.amazonaws.com"

var (
	streamSelectionOnce sync.Once
	streamSelection     []StreamBranch
	streamSelectionErr  error
)

// StreamSelection is the selection the event stream forwards with
// ForwardAllManagementEvents 'false' (and, with 'true', on top of every
// management event). An error means the embedded template did not parse:
// coverage then treats nothing as forwarded by the selection.
func StreamSelection() ([]StreamBranch, error) {
	streamSelectionOnce.Do(func() {
		streamSelection, streamSelectionErr = parseStreamSelection(AgentEventStreamTemplate)
	})
	return streamSelection, streamSelectionErr
}

// StreamSelectionSources is every event source the selection names (an
// event from any other source reached AuthSec through the stream only
// because the stack forwards every management event).
func StreamSelectionSources() []string {
	sel, _ := StreamSelection()
	seen := map[string]bool{}
	var out []string
	for _, b := range sel {
		for s := range b.Sources {
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

// StreamSelectedForwards reports whether the selection forwards, for every
// name in names, a successful call to source made by the caller itself;
// write says the calls are writes (readOnly false). names empty: any call of
// source (only a branch forwarding every call of it answers true).
func StreamSelectedForwards(source string, names []string, write bool) bool {
	sel, err := StreamSelection()
	if err != nil {
		return false
	}
	one := func(name string) bool {
		for _, b := range sel {
			if !b.Sources[source] || b.ErrorCodes != nil {
				continue
			}
			if b.WritesOnly && !write {
				continue
			}
			if b.Names != nil && (name == "" || !b.Names[name]) {
				continue
			}
			return true
		}
		return false
	}
	if len(names) == 0 {
		return one("")
	}
	for _, n := range names {
		if !one(n) {
			return false
		}
	}
	return true
}

// StreamSelectedForwardsRefusal reports whether the selection forwards an
// authorization refusal (errorCode) of source.
func StreamSelectedForwardsRefusal(source, errorCode string) bool {
	sel, err := StreamSelection()
	if err != nil {
		return false
	}
	for _, b := range sel {
		if b.Sources[source] && b.Names == nil && !b.WritesOnly && (b.ErrorCodes == nil || b.ErrorCodes[errorCode]) {
			return true
		}
	}
	return false
}

// parseStreamSelection reads AuthSecEventRule's detail.$or branches that are
// plain mappings (a !If branch is the ForwardAllCond one). A `!Ref
// MantleEventSource` source reads as that parameter's default.
func parseStreamSelection(src string) ([]StreamBranch, error) {
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(src), &root); err != nil {
		return nil, err
	}
	doc := &root
	if doc.Kind == yaml.DocumentNode && len(doc.Content) == 1 {
		doc = doc.Content[0]
	}
	mantle := scalarAt(doc, "Parameters", "MantleEventSource", "Default")
	or := nodeAt(doc, "Resources", "AuthSecEventRule", "Properties", "EventPattern", "detail", "$or")
	if or == nil || or.Kind != yaml.SequenceNode {
		return nil, errStreamPattern
	}
	var out []StreamBranch
	for _, b := range or.Content {
		if b.Kind != yaml.MappingNode || (b.Tag != "" && b.Tag != "!!map") {
			continue
		}
		br := StreamBranch{Sources: map[string]bool{}}
		for i := 0; i+1 < len(b.Content); i += 2 {
			key, val := b.Content[i].Value, b.Content[i+1]
			switch key {
			case "eventSource":
				for _, s := range val.Content {
					v := s.Value
					if s.Tag == "!Ref" && v == "MantleEventSource" {
						v = mantle
					}
					if v != "" {
						br.Sources[v] = true
					}
				}
			case "eventName":
				br.Names = scalarSet(val)
			case "errorCode":
				br.ErrorCodes = scalarSet(val)
			case "readOnly":
				for _, s := range val.Content {
					if strings.EqualFold(s.Value, "false") {
						br.WritesOnly = true
					}
				}
			case "userIdentity":
				parseInvokedBy(&br, nodeAt(val, "invokedBy"))
			}
		}
		if len(br.Sources) > 0 {
			out = append(out, br)
		}
	}
	if len(out) == 0 {
		return nil, errStreamPattern
	}
	return out, nil
}

// parseInvokedBy reads a branch's userIdentity.invokedBy filter: [{exists:
// false}] (the caller itself) or [{anything-but: [...]}] (any AWS service
// but those). Anything else is read as the caller-only filter, the narrower
// reading.
func parseInvokedBy(br *StreamBranch, n *yaml.Node) {
	if n == nil {
		return
	}
	if n.Kind == yaml.SequenceNode {
		for _, m := range n.Content {
			if ab := nodeAt(m, "anything-but"); ab != nil {
				br.ExcludeInvokers = map[string]bool{}
				if ab.Kind == yaml.ScalarNode {
					br.ExcludeInvokers[ab.Value] = true
				} else {
					for k := range scalarSet(ab) {
						br.ExcludeInvokers[k] = true
					}
				}
				return
			}
		}
	}
	br.CallerOnly = true
}

type streamPatternError struct{}

func (streamPatternError) Error() string {
	return "awsdiscovery: the event stream template has no AuthSecEventRule detail.$or selection"
}

var errStreamPattern error = streamPatternError{}

func nodeAt(n *yaml.Node, path ...string) *yaml.Node {
	for _, p := range path {
		if n == nil || n.Kind != yaml.MappingNode {
			return nil
		}
		var next *yaml.Node
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == p {
				next = n.Content[i+1]
				break
			}
		}
		n = next
	}
	return n
}

func scalarAt(n *yaml.Node, path ...string) string {
	if v := nodeAt(n, path...); v != nil && v.Kind == yaml.ScalarNode {
		return v.Value
	}
	return ""
}

func scalarSet(n *yaml.Node) map[string]bool {
	out := map[string]bool{}
	for _, s := range n.Content {
		if s.Kind == yaml.ScalarNode && s.Value != "" {
			out[s.Value] = true
		}
	}
	return out
}
