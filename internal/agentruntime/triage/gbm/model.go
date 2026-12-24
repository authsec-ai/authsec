// Package gbm is a verbatim copy of agent-detector's quantised gradient-boosted trees (internal/model at v0.8.1, 0460494; unchanged at 4632036). Do not edit: re-copy from a tagged agent-detector release.
//
// Features are compared as 8-bit bins: each feature's split thresholds are
// its bin edges (at most 254, LightGBM's max_bin), and a value's bin is the
// number of edges below it, so "x <= threshold k" is "bin <= k". Leaf values
// are 8-bit integers with a scale per tree. Scoring a process walks the trees
// with byte comparisons and adds up the leaves of each class; a softmax at
// the end gives the class probabilities.
package gbm

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
)

const (
	magic           = "ADM1"
	nanBin          = 255
	flagDefaultLeft = 1 << 0 // missing goes left
	flagNaNMissing  = 1 << 1 // NaN is missing (else NaN is read as 0)
)

// Model is a quantised tree ensemble.
type Model struct {
	FeaturesVersion string
	Names           []string    // feature names, in vector order
	Edges           [][]float64 // per feature, ascending
	zeroBin         []uint8     // per feature, the bin of 0.0
	Classes         []string
	Agent           []bool // per class: an agent class
	Trees           []Tree
}

// Tree is one tree of one class.
type Tree struct {
	Class  uint8
	Scale  float32 // leaf value = Scale * Leaves[i]
	Nodes  []Node
	Leaves []int8
}

// Node is a split: bin(feature) <= Threshold goes Left. A child >= 0 is a
// node index; < 0 is ^leaf index.
type Node struct {
	Feature   uint16
	Threshold uint8
	Flags     uint8
	Left      int16
	Right     int16
}

// Bins quantises a feature vector: one byte per feature, nanBin for NaN.
func (m *Model) Bins(x []float32) []uint8 {
	b := make([]uint8, len(m.Edges))
	for f, edges := range m.Edges {
		v := float64(x[f])
		if math.IsNaN(v) {
			b[f] = nanBin
			continue
		}
		b[f] = uint8(sort.SearchFloat64s(edges, v)) // edges below v (an edge equal to v is not below)
	}
	return b
}

// Scores returns the raw score of each class (before softmax).
func (m *Model) Scores(bins []uint8) []float64 {
	s := make([]float64, len(m.Classes))
	for i := range m.Trees {
		t := &m.Trees[i]
		n := int16(0)
		for n >= 0 {
			nd := &t.Nodes[n]
			b := bins[nd.Feature]
			var left bool
			switch {
			case b != nanBin:
				left = b <= nd.Threshold
			case nd.Flags&flagNaNMissing != 0:
				left = nd.Flags&flagDefaultLeft != 0
			default:
				left = m.zeroBin[nd.Feature] <= nd.Threshold // NaN read as 0
			}
			if left {
				n = nd.Left
			} else {
				n = nd.Right
			}
		}
		s[t.Class] += float64(t.Scale) * float64(t.Leaves[^n])
	}
	return s
}

// Predict returns the probability of each class.
func (m *Model) Predict(x []float32) []float64 {
	s := m.Scores(m.Bins(x))
	max := math.Inf(-1)
	for _, v := range s {
		max = math.Max(max, v)
	}
	var sum float64
	for i, v := range s {
		s[i] = math.Exp(v - max)
		sum += s[i]
	}
	for i := range s {
		s[i] /= sum
	}
	return s
}

// PAgent is the probability that the process is an agent: the sum over the
// agent classes.
func (m *Model) PAgent(p []float64) float64 {
	var a float64
	for i, v := range p {
		if m.Agent[i] {
			a += v
		}
	}
	return a
}

// --- binary format ---

// MarshalBinary writes the model.
func (m *Model) MarshalBinary() ([]byte, error) {
	var b bytes.Buffer
	w := func(v any) { binary.Write(&b, binary.LittleEndian, v) }
	str := func(s string) { w(uint16(len(s))); b.WriteString(s) }
	b.WriteString(magic)
	str(m.FeaturesVersion)
	w(uint16(len(m.Names)))
	for f, name := range m.Names {
		str(name)
		w(uint16(len(m.Edges[f])))
		for _, e := range m.Edges[f] {
			w(e)
		}
	}
	w(uint8(len(m.Classes)))
	for c, name := range m.Classes {
		str(name)
		w(m.Agent[c])
	}
	w(uint32(len(m.Trees)))
	for _, t := range m.Trees {
		w(t.Class)
		w(t.Scale)
		w(uint16(len(t.Nodes)))
		for _, n := range t.Nodes {
			w(n)
		}
		w(uint16(len(t.Leaves)))
		w(t.Leaves)
	}
	return b.Bytes(), nil
}

// Load reads a model written by MarshalBinary.
func Load(data []byte) (*Model, error) {
	r := bytes.NewReader(data)
	var err error
	read := func(v any) {
		if err == nil {
			err = binary.Read(r, binary.LittleEndian, v)
		}
	}
	str := func() string {
		var n uint16
		read(&n)
		if err != nil {
			return ""
		}
		s := make([]byte, n)
		if _, e := io.ReadFull(r, s); e != nil && err == nil {
			err = e
		}
		return string(s)
	}
	head := make([]byte, len(magic))
	if _, e := io.ReadFull(r, head); e != nil || string(head) != magic {
		return nil, errors.New("not an agent-detector model")
	}
	m := &Model{FeaturesVersion: str()}
	var nf uint16
	read(&nf)
	for f := 0; f < int(nf) && err == nil; f++ {
		m.Names = append(m.Names, str())
		var ne uint16
		read(&ne)
		if ne > 254 {
			return nil, fmt.Errorf("feature %d: %d edges", f, ne)
		}
		edges := make([]float64, ne)
		read(edges)
		m.Edges = append(m.Edges, edges)
	}
	var nc uint8
	read(&nc)
	for c := 0; c < int(nc) && err == nil; c++ {
		m.Classes = append(m.Classes, str())
		var a bool
		read(&a)
		m.Agent = append(m.Agent, a)
	}
	var nt uint32
	read(&nt)
	for i := 0; i < int(nt) && err == nil; i++ {
		var t Tree
		read(&t.Class)
		read(&t.Scale)
		var nn uint16
		read(&nn)
		t.Nodes = make([]Node, nn)
		read(t.Nodes)
		var nl uint16
		read(&nl)
		t.Leaves = make([]int8, nl)
		read(t.Leaves)
		m.Trees = append(m.Trees, t)
	}
	if err != nil {
		return nil, fmt.Errorf("reading model: %w", err)
	}
	if err := m.check(); err != nil {
		return nil, err
	}
	m.prepare()
	return m, nil
}

// check refuses a model whose references point outside it.
func (m *Model) check() error {
	for i, t := range m.Trees {
		if int(t.Class) >= len(m.Classes) {
			return fmt.Errorf("tree %d: class %d", i, t.Class)
		}
		if len(t.Nodes) == 0 && len(t.Leaves) != 1 {
			return fmt.Errorf("tree %d: no nodes and %d leaves", i, len(t.Leaves))
		}
		for j, n := range t.Nodes {
			if int(n.Feature) >= len(m.Edges) {
				return fmt.Errorf("tree %d node %d: feature %d", i, j, n.Feature)
			}
			for _, c := range []int16{n.Left, n.Right} {
				if (c >= 0 && (int(c) >= len(t.Nodes) || int(c) <= j)) || (c < 0 && int(^c) >= len(t.Leaves)) {
					return fmt.Errorf("tree %d node %d: child %d", i, j, c)
				}
			}
		}
	}
	return nil
}

func (m *Model) prepare() {
	m.zeroBin = make([]uint8, len(m.Edges))
	for f, edges := range m.Edges {
		m.zeroBin[f] = uint8(sort.SearchFloat64s(edges, 0))
	}
}
