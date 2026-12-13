// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// ingress.go — who may speak consensus on a chain.
//
// Proposing a block and voting on one are validator acts. A peer outside the
// chain's current validator set has no stake in the outcome, so a block, query or
// vote from it is refused at the door of the chain handler, before anything is
// parsed, executed, tracked or answered. Serving is different: a non-validator
// (an archive node, a node that is syncing) still asks for blocks and still hands
// them over, so the requests that only READ this node are admitted, but through a
// per-peer token bucket that a proposal or vote attempt drains.
//
// The same predicate gates this node's own egress (networkGossiper) and its Chits
// replies, so a node with no stake neither proposes nor votes, whatever its engine
// did.
//
// MEMBERSHIP SOURCE. The validator.Manager the engine samples and weighs stake
// from (NetworkConfig.Validators), read under the chain's networkID.
//
// EMPTY SET. A set with no validators is "not loaded yet" or a single-node dev
// network, never "everyone is excluded": roster.admits is true for every node
// while Count(networkID)==0, so bootstrap and dev networks are unaffected. The
// moment a validator exists the set is enforced.

package chains

import (
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/luxfi/consensus/networking/handler"
	"github.com/luxfi/ids"
	"github.com/luxfi/log"
	"github.com/luxfi/validators"
)

// roster is the current validator set of one network, as the engine reads it.
// The zero value (no manager) admits everyone.
type roster struct {
	set       validators.Manager
	networkID ids.ID
}

// admits reports whether nodeID may take part in consensus on this network. True
// when no set is wired or the set is still empty (see the file comment).
func (r roster) admits(nodeID ids.NodeID) bool {
	if r.set == nil || r.set.Count(r.networkID) == 0 {
		return true
	}
	return r.set.GetLight(r.networkID, nodeID) > 0
}

const (
	// strikeBurst is the bucket a non-validator peer starts with and refills toward.
	strikeBurst = 32
	// strikeRefill is tokens per second returned to a non-validator peer's bucket.
	strikeRefill = 4
	// strikeCost is what one refused proposal or vote costs the peer. Eight in a
	// burst empties the bucket; sync requests then wait on the refill.
	strikeCost = 8
	// maxStrikePeers bounds the book. A non-validator past it is refused sync
	// service rather than remembered: the book must not become the memory a flood
	// of fresh ids can spend.
	maxStrikePeers = 1024
)

// strikeBook holds one token bucket per non-validator peer. Validators never
// appear in it. golang.org/x/time/rate is the limiter mesh/throttling uses for
// bandwidth and connections.
type strikeBook struct {
	mu    sync.Mutex
	peers map[ids.NodeID]*rate.Limiter
	now   func() time.Time // nil: time.Now
}

func (s *strikeBook) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// limiter returns nodeID's bucket, or nil when the book is full. Caller holds mu.
func (s *strikeBook) limiter(nodeID ids.NodeID) *rate.Limiter {
	if l, ok := s.peers[nodeID]; ok {
		return l
	}
	if s.peers == nil {
		s.peers = make(map[ids.NodeID]*rate.Limiter)
	}
	if len(s.peers) >= maxStrikePeers {
		return nil
	}
	l := rate.NewLimiter(rate.Limit(strikeRefill), strikeBurst)
	s.peers[nodeID] = l
	return l
}

// strike charges nodeID for one refused proposal or vote. The debt is capped at
// one burst so a peer that stops is back in service within burst/refill seconds.
func (s *strikeBook) strike(nodeID ids.NodeID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.limiter(nodeID)
	if l == nil {
		return
	}
	now := s.clock()
	if l.TokensAt(now) > -strikeBurst {
		l.ReserveN(now, strikeCost)
	}
}

// allow spends one token of nodeID's bucket on a sync request.
func (s *strikeBook) allow(nodeID ids.NodeID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.limiter(nodeID)
	return l != nil && l.AllowN(s.clock(), 1)
}

func (s *strikeBook) forget(nodeID ids.NodeID) {
	s.mu.Lock()
	delete(s.peers, nodeID)
	s.mu.Unlock()
}

// part is what an inbound message asks of this node.
type part uint8

const (
	// partOther is a reply to something this node asked, or anything outside
	// consensus. Never gated here: replies are correlated by request id downstream.
	partOther part = iota
	// partSpeak is a proposal, a query or a vote: a validator act.
	partSpeak
	// partRead only reads this node (serves blocks, summaries, certs).
	partRead
)

// partOf classifies an inbound message. payload is consulted only for Gossip,
// whose envelope says whether it carries a vote, a cert or a plain block.
func partOf(op handler.Op, payload []byte) part {
	switch op {
	case handler.Put, handler.PushQuery, handler.PullQuery, handler.Vote:
		return partSpeak
	case handler.Gossip:
		// A cert proves itself against stake and is how a follower finalizes, so an
		// archive may relay one. A vote or a plain block is a validator act.
		if kind, _, _, err := decodeQuorumGossip(payload); err == nil && kind == quorumKindCert {
			return partRead
		}
		return partSpeak
	case handler.GetAcceptedFrontier, handler.GetAccepted, handler.GetContext,
		handler.GetStateSummaryFrontier, handler.GetAcceptedStateSummary:
		return partRead
	}
	return partOther
}

// admit decides, at the cheapest point that knows the sender and the op, whether
// a message from nodeID is processed. A refused message has cost: one proto
// decode and chain lookup in the router, one set lookup and one bucket operation
// here. It is never parsed as a block, never VM-verified, never tracked, never
// handed to the engine, never answered.
func (b *blockHandler) admit(nodeID ids.NodeID, op handler.Op, payload []byte) bool {
	p := partOf(op, payload)
	if p == partOther || b.members.admits(nodeID) {
		return true
	}
	if p == partRead {
		return b.strikes.allow(nodeID)
	}
	b.strikes.strike(nodeID)
	if n, loud := catchupSample(&b.diag.speakRefused); loud {
		b.logger.Warn("refused a consensus message from a peer outside the validator set",
			log.Stringer("from", nodeID),
			log.Int("op", int(op)),
			log.Uint64("count", n))
	}
	return false
}

// isValidator reports whether this node is in its chain's current validator set.
func (b *blockHandler) isValidator() bool {
	return b.members.admits(b.selfNodeID)
}
