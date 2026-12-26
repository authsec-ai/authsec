package gbm

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
)

// lgbNode is a node of LightGBM's JSON dump (Booster.dump_model).
type lgbNode struct {
	SplitFeature *int     `json:"split_feature"`
	Threshold    float64  `json:"threshold"`
	DecisionType string   `json:"decision_type"`
	DefaultLeft  bool     `json:"default_left"`
	MissingType  string   `json:"missing_type"`
	LeftChild    *lgbNode `json:"left_child"`
	RightChild   *lgbNode `json:"right_child"`
	LeafValue    *float64 `json:"leaf_value"`
}

type lgbModel struct {
	NumClass     int      `json:"num_class"`
	FeatureNames []string `json:"feature_names"`
	TreeInfo     []struct {
		TreeIndex     int     `json:"tree_index"`
		TreeStructure lgbNode `json:"tree_structure"`
	} `json:"tree_info"`
}

// FromLightGBM quantises a LightGBM multiclass model (its JSON dump). names
// are the feature names the vectors use, which must be the model's;
// agentClasses name the classes whose probabilities add up to P(agent).
func FromLightGBM(dump []byte, featuresVersion string, names, classes, agentClasses []string) (*Model, error) {
	var lm lgbModel
	if err := json.Unmarshal(dump, &lm); err != nil {
		return nil, fmt.Errorf("reading LightGBM model: %w", err)
	}
	if lm.NumClass != len(classes) {
		return nil, fmt.Errorf("model has %d classes, %d named", lm.NumClass, len(classes))
	}
	if len(lm.FeatureNames) != len(names) {
		return nil, fmt.Errorf("model has %d features, vectors have %d (features version mismatch?)", len(lm.FeatureNames), len(names))
	}
	for i := range names {
		if lm.FeatureNames[i] != sanitize(names[i]) {
			return nil, fmt.Errorf("feature %d is %q in the model, %q in the vectors", i, lm.FeatureNames[i], names[i])
		}
	}
	m := &Model{FeaturesVersion: featuresVersion, Names: names, Classes: classes, Agent: make([]bool, len(classes))}
	for i, c := range classes {
		for _, a := range agentClasses {
			if a == c {
				m.Agent[i] = true
			}
		}
	}
	// Bin edges: every threshold each feature is split at.
	edgeSet := make([]map[float64]bool, len(names))
	var walk func(n *lgbNode) error
	walk = func(n *lgbNode) error {
		if n.LeafValue != nil {
			return nil
		}
		if n.SplitFeature == nil || *n.SplitFeature >= len(names) || n.DecisionType != "<=" {
			return fmt.Errorf("unsupported split (feature %v, decision %q)", n.SplitFeature, n.DecisionType)
		}
		f := *n.SplitFeature
		if edgeSet[f] == nil {
			edgeSet[f] = map[float64]bool{}
		}
		edgeSet[f][n.Threshold] = true
		if err := walk(n.LeftChild); err != nil {
			return err
		}
		return walk(n.RightChild)
	}
	for i := range lm.TreeInfo {
		if err := walk(&lm.TreeInfo[i].TreeStructure); err != nil {
			return nil, err
		}
	}
	m.Edges = make([][]float64, len(names))
	edgeIndex := make([]map[float64]int, len(names))
	for f := range names {
		for e := range edgeSet[f] {
			m.Edges[f] = append(m.Edges[f], e)
		}
		sort.Float64s(m.Edges[f])
		if len(m.Edges[f]) > 254 {
			return nil, fmt.Errorf("feature %s has %d thresholds (at most 254)", names[f], len(m.Edges[f]))
		}
		edgeIndex[f] = map[float64]int{}
		for i, e := range m.Edges[f] {
			edgeIndex[f][e] = i
		}
	}
	// Trees: nodes in pre-order, leaves quantised with the tree's own scale.
	for i, ti := range lm.TreeInfo {
		t := Tree{Class: uint8(i % lm.NumClass)}
		var leaves []float64
		var build func(n *lgbNode) int16
		build = func(n *lgbNode) int16 {
			if n.LeafValue != nil {
				leaves = append(leaves, *n.LeafValue)
				return ^int16(len(leaves) - 1)
			}
			idx := len(t.Nodes)
			f := *n.SplitFeature
			nd := Node{Feature: uint16(f), Threshold: uint8(edgeIndex[f][n.Threshold])}
			if n.DefaultLeft {
				nd.Flags |= flagDefaultLeft
			}
			if n.MissingType == "NaN" {
				nd.Flags |= flagNaNMissing
			}
			t.Nodes = append(t.Nodes, nd)
			l := build(n.LeftChild)
			r := build(n.RightChild)
			t.Nodes[idx].Left, t.Nodes[idx].Right = l, r
			return int16(idx)
		}
		root := ti.TreeStructure
		if root.LeafValue != nil {
			// A tree that is one leaf: a node that always goes left, to it.
			leaves = append(leaves, *root.LeafValue)
			t.Nodes = []Node{{Feature: 0, Threshold: 254, Flags: flagNaNMissing | flagDefaultLeft, Left: ^int16(0), Right: ^int16(0)}}
		} else {
			build(&root)
		}
		maxAbs := 0.0
		for _, v := range leaves {
			maxAbs = math.Max(maxAbs, math.Abs(v))
		}
		t.Scale = float32(maxAbs / 127)
		if t.Scale == 0 {
			t.Scale = 1
		}
		for _, v := range leaves {
			t.Leaves = append(t.Leaves, int8(math.Round(v/float64(t.Scale))))
		}
		m.Trees = append(m.Trees, t)
	}
	if err := m.check(); err != nil {
		return nil, err
	}
	m.prepare()
	return m, nil
}

// sanitize is LightGBM's rewriting of feature names (it replaces characters
// JSON and its own format cannot hold).
func sanitize(s string) string {
	b := []byte(s)
	for i, c := range b {
		switch c {
		case '"', ',', ':', '[', ']', '{', '}':
			b[i] = '_'
		}
	}
	return string(b)
}
