package cli

import (
	"strconv"
	"strings"
)

const (
	drainWildcard    = "<*>"
	drainMaxDepth    = 2 // Leading verb/component tokens used to partition before similarity matching
	drainMaxChildren = 64
	drainSimThresh   = 0.5
)

type drainCluster struct {
	tokens    []string
	count     int
	bytes     int64
	isNoise   bool
	reason    string
}

func (c *drainCluster) templateString() string {
	t := strings.Join(c.tokens, " ")
	if len(t) > 72 {
		return t[:69] + "..."
	}
	return t
}

type drainNode struct {
	children map[string]*drainNode
	clusters []*drainCluster
}

func newDrainNode() *drainNode {
	return &drainNode{
		children: make(map[string]*drainNode),
	}
}

// drainTree implements a fixed-depth log template clustering prefix tree (Drain algorithm).
// Distinct noise classes (keep vs health_check vs debug_log, etc.) are isolated at the root
// so noise events never merge with retained events.
type drainTree struct {
	roots    map[string]*drainNode // key: noiseBucket + "|" + strconv(tokenLen)
	clusters []*drainCluster
}

func newDrainTree() *drainTree {
	return &drainTree{
		roots: make(map[string]*drainNode),
	}
}

func (dt *drainTree) add(normalizedMsg string, evBytes int64, isNoise bool, noiseReason string) {
	tokens := strings.Fields(normalizedMsg)
	if len(tokens) == 0 {
		tokens = []string{"<EMPTY>"}
	}

	bucket := "keep"
	if isNoise {
		bucket = "noise:" + noiseReason
	}
	rootKey := bucket + "|" + strconv.Itoa(len(tokens))
	curr, ok := dt.roots[rootKey]
	if !ok {
		curr = newDrainNode()
		dt.roots[rootKey] = curr
	}

	// Step 1: Traverse fixed-depth token prefix tree
	depth := min(len(tokens), drainMaxDepth)
	for i := 0; i < depth; i++ {
		tok := tokens[i]
		key := tok
		if isVariableToken(tok) {
			key = drainWildcard
		}
		next, exists := curr.children[key]
		if !exists {
			if len(curr.children) >= drainMaxChildren {
				next, exists = curr.children[drainWildcard]
				if !exists {
					next = newDrainNode()
					curr.children[drainWildcard] = next
				}
			} else {
				next = newDrainNode()
				curr.children[key] = next
			}
		}
		curr = next
	}

	// Step 2: Find best-matching cluster in leaf node
	var bestCluster *drainCluster
	bestSim := -1.0
	for _, cl := range curr.clusters {
		sim := tokenSimilarity(cl.tokens, tokens)
		if sim > bestSim {
			bestSim = sim
			bestCluster = cl
		}
	}

	// Exact single-token messages require 1.0 similarity; multi-token messages use drainSimThresh.
	thresh := drainSimThresh
	if len(tokens) == 1 {
		thresh = 1.0
	}

	if bestCluster != nil && bestSim >= thresh {
		// Merge differing token positions into <*>
		for i := range bestCluster.tokens {
			if bestCluster.tokens[i] != tokens[i] {
				bestCluster.tokens[i] = drainWildcard
			}
		}
		bestCluster.count++
		bestCluster.bytes += evBytes
		return
	}

	// Create new cluster
	copied := make([]string, len(tokens))
	copy(copied, tokens)
	cl := &drainCluster{
		tokens:  copied,
		count:   1,
		bytes:   evBytes,
		isNoise: isNoise,
		reason:  noiseReason,
	}
	curr.clusters = append(curr.clusters, cl)
	dt.clusters = append(dt.clusters, cl)
}

func tokenSimilarity(seq1, seq2 []string) float64 {
	if len(seq1) != len(seq2) || len(seq1) == 0 {
		return 0
	}
	matches := 0
	for i := range seq1 {
		if seq1[i] == seq2[i] {
			matches++
		}
	}
	return float64(matches) / float64(len(seq1))
}

func isVariableToken(tok string) bool {
	if strings.HasPrefix(tok, "<") && strings.HasSuffix(tok, ">") {
		return true
	}
	if strings.ContainsRune(tok, '=') {
		return true
	}
	for i := 0; i < len(tok); i++ {
		if tok[i] >= '0' && tok[i] <= '9' {
			return true
		}
	}
	return false
}
