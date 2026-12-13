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
	gatomic "sync/atomic"
	"time"

	"golang.org/x/time/rate"

	consensuschain "github.com/luxfi/consensus/engine/chain"

	"github.com/luxfi/consensus/networking/handler"
	"github.com/luxfi/constants"
	"github.com/luxfi/ids"
	"github.com/luxfi/log"
	"github.com/luxfi/math/set"
	"github.com/luxfi/validators"
)

// roster is the current validator set of one chain's network, as the engine reads it.
// The zero value (no manager) admits everyone.
//
// networkID is the EFFECTIVE network id buildChain resolves once and hands to the
// engine, the proposer windower, the BLS verifier and the stake source: this gate
// reads the very same set, so it can never refuse a node the engine counts, nor
// admit one the engine does not.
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
	// maxStrikePeers bounds the book. At the bound the least recently seen peer is
	// evicted to make room, so the book is a cache of recent offenders and never a
	// reason to refuse a newcomer.
	maxStrikePeers = 1024
	// askTTL is how long a request this node sent stays answerable.
	askTTL = time.Minute
	// maxAsks bounds the ask book.
	maxAsks = 4096
)

type strikeEntry struct {
	lim  *rate.Limiter
	seen time.Time
}

// strikeBook holds one token bucket per non-validator peer. Validators never
// appear in it. golang.org/x/time/rate is the limiter mesh/throttling uses for
// bandwidth and connections.
type strikeBook struct {
	mu    sync.Mutex
	peers map[ids.NodeID]*strikeEntry
	now   func() time.Time // nil: time.Now
}

func (s *strikeBook) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// limiter returns nodeID's bucket, evicting the least recently seen peer when the
// book is full. Caller holds mu. A message handled after forget re-creates its
// entry; eviction, not forget, is what bounds the book.
func (s *strikeBook) limiter(nodeID ids.NodeID, now time.Time) *rate.Limiter {
	if e, ok := s.peers[nodeID]; ok {
		e.seen = now
		return e.lim
	}
	if s.peers == nil {
		s.peers = make(map[ids.NodeID]*strikeEntry)
	}
	if len(s.peers) >= maxStrikePeers {
		// Evict the peer owing the least: a full bucket costs nothing to forget,
		// a struck peer's debt is kept. Ties go to the least recently seen.
		var oldest ids.NodeID
		var at time.Time
		var most float64
		first := true
		for id, e := range s.peers {
			tok := e.lim.TokensAt(now)
			if first || tok > most || (tok == most && e.seen.Before(at)) {
				oldest, at, most, first = id, e.seen, tok, false
			}
		}
		delete(s.peers, oldest)
	}
	e := &strikeEntry{lim: rate.NewLimiter(rate.Limit(strikeRefill), strikeBurst), seen: now}
	s.peers[nodeID] = e
	return e.lim
}

// strike charges nodeID for one refused proposal or vote. The debt is capped at
// one burst so a peer that stops is back in service within burst/refill seconds.
func (s *strikeBook) strike(nodeID ids.NodeID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	l := s.limiter(nodeID, now)
	if l.TokensAt(now) > -strikeBurst {
		l.ReserveN(now, strikeCost)
	}
}

// allow spends one token of nodeID's bucket on a sync request.
func (s *strikeBook) allow(nodeID ids.NodeID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	return s.limiter(nodeID, now).AllowN(now, 1)
}

func (s *strikeBook) forget(nodeID ids.NodeID) {
	s.mu.Lock()
	delete(s.peers, nodeID)
	s.mu.Unlock()
}

// askKey names one request this node sent to one peer.
type askKey struct {
	peer ids.NodeID
	req  uint32
}

// askBook remembers the requests this node sent, so a REPLY (Ancestors, frontier)
// from a peer outside the validator set is processed only if this node asked that
// peer under that request id. Validators' replies never consult it.
type askBook struct {
	mu   sync.Mutex
	sent map[askKey]time.Time
	now  func() time.Time // nil: time.Now
	// evicted counts unexpired asks displaced at the bound.
	evicted gatomic.Uint64
}

func (a *askBook) clock() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

// note records that requestID went to every peer in peers. At the bound the oldest
// entries are evicted to make room (counted in evicted), so a newly sent request is
// always answerable.
func (a *askBook) note(peers set.Set[ids.NodeID], requestID uint32) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.clock()
	if a.sent == nil {
		a.sent = make(map[askKey]time.Time)
	}
	for _, p := range peers.List() {
		if len(a.sent) >= maxAsks {
			var oldest askKey
			var at time.Time
			first := true
			for k, t := range a.sent {
				if first || t.Before(at) {
					oldest, at, first = k, t, false
				}
			}
			delete(a.sent, oldest)
			if now.Sub(at) <= askTTL {
				a.evicted.Add(1) // a live ask displaced; expired ones leave normally
			}
		}
		a.sent[askKey{p, requestID}] = now
	}
}

// consume reports whether requestID was sent to peer within askTTL, and forgets it:
// a request id answers once, so a peer cannot replay one reply.
func (a *askBook) consume(peer ids.NodeID, requestID uint32) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	k := askKey{peer, requestID}
	at, ok := a.sent[k]
	if !ok {
		return false
	}
	delete(a.sent, k)
	return a.clock().Sub(at) <= askTTL
}

// part is what an inbound message asks of this node.
type part uint8

const (
	// partOther is anything outside consensus, or a reply already correlated
	// downstream (Accepted, state-summary rounds). Never gated here.
	partOther part = iota
	// partSpeak is a proposal, a query or a vote: a validator act.
	partSpeak
	// partRead only reads this node (serves blocks, summaries, certs).
	partRead
	// partReply answers a request this node sent. A non-validator's is processed
	// only if this node asked it, under that id.
	partReply
)

// partOf classifies an inbound message. payload and quorum are consulted only for
// Gossip, whose envelope says whether it carries a vote, a cert or a plain block:
// a cert is a read only when the engine is in quorum-finality mode, the one mode
// that routes it to certificate verification instead of block parsing.
func partOf(op handler.Op, payload []byte, quorum bool) part {
	switch op {
	case handler.Put, handler.PushQuery, handler.PullQuery, handler.Vote:
		return partSpeak
	case handler.Gossip:
		if kind, _, _, err := decodeQuorumGossip(payload); quorum && err == nil && kind == quorumKindCert {
			return partRead
		}
		return partSpeak
	case handler.GetAcceptedFrontier, handler.GetAccepted, handler.GetContext,
		handler.GetStateSummaryFrontier, handler.GetAcceptedStateSummary:
		return partRead
	case handler.Context, handler.AcceptedFrontier:
		return partReply
	}
	return partOther
}

// quorumMode reports whether this chain's engine routes gossiped votes and certs.
func (b *blockHandler) quorumMode() bool {
	return b.engine != nil && b.engine.Mode() == consensuschain.ModeQuorumFinality
}

// admit decides, at the cheapest point that knows the sender and the op, whether
// a message from nodeID is processed. A refused message has cost: one proto
// decode and chain lookup in the router, one set lookup and one bucket operation
// here. It is never parsed as a block, never VM-verified, never tracked, never
// handed to the engine, never answered.
func (b *blockHandler) admit(nodeID ids.NodeID, requestID uint32, op handler.Op, payload []byte) bool {
	p := partOf(op, payload, b.quorumMode())
	if p == partOther || b.members.admits(nodeID) {
		return true
	}
	switch p {
	case partRead:
		return b.strikes.allow(nodeID)
	case partReply:
		if b.asks.consume(nodeID, requestID) {
			return true
		}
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

// chainNetworkIDs names the validator set a chain is read under. own is the chain's
// own set (the primary network for native chains, its validator-set id for a
// sovereign L1); effective is own, or the primary network when an L1's set is empty
// at build time.
func chainNetworkIDs(vdrs validators.Manager, chainParams ChainParameters) (own, effective ids.ID) {
	own = chainParams.ChainID
	if ids.IsNativeChain(chainParams.ID) {
		own = constants.PrimaryNetworkID
	}
	effective = own
	if vdrs != nil && own != constants.PrimaryNetworkID && vdrs.Count(own) == 0 {
		effective = constants.PrimaryNetworkID
	}
	return own, effective
}
