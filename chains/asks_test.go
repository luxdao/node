// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package chains

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/consensus/networking/handler"
	"github.com/luxfi/ids"
	"github.com/luxfi/math/set"
	"github.com/luxfi/node/mesh/peer"
)

// asksFixture is the bootstrap harness with four beacons connected and serving.
func asksFixture(t *testing.T) (*blockHandler, []ids.NodeID, []*bsTestBlock) {
	t.Helper()
	const N, M = 40, 20
	chain, byID := buildBSChain(N, -1)
	vm := newBSVMAt(chain, M)
	beacons := nodeIDs(4)
	weights := map[ids.NodeID]uint64{}
	for _, id := range beacons {
		weights[id] = 100
	}
	bh, chainID := newBSHandlerWeighted(t, vm, weights)
	bh.msgCreator = bsMsgBuilder{}
	bh.net = &bsBeaconNet{bh: bh, chainID: chainID, connected: beacons, byID: byID, tip: chain[N], serveAncestors: true}
	return bh, beacons, chain
}

// requestsTo counts the distinct beacons holding an unanswered ask.
func requestsTo(bh *blockHandler, beacons []ids.NodeID) int {
	bh.asks.mu.Lock()
	defer bh.asks.mu.Unlock()
	n := 0
	for _, b := range beacons {
		for k := range bh.asks.sent {
			if k.peer == b {
				n++
				break
			}
		}
	}
	return n
}

// The bootstrap frontier question is remembered, so a non-validator beacon's answer
// to it is processed (A5).
func TestBootstrapFrontierAskIsRecorded(t *testing.T) {
	bh, beacons, _ := asksFixture(t)
	weights, _, ok := bh.beaconWeights()
	require.True(t, ok)
	bh.bsActive.Store(true)
	_ = bh.collectFrontierReplies(context.Background(), beacons, weights)
	bh.bsActive.Store(false)
	require.Equal(t, len(beacons), requestsTo(bh, beacons), "every beacon asked for its frontier must be answerable")
}

// The bootstrap ancestors fetch is remembered (A6).
func TestBootstrapAncestorsAskIsRecorded(t *testing.T) {
	bh, beacons, chain := asksFixture(t)
	bh.bsActive.Store(true)
	_, _ = bh.fetchBootstrapAncestors(context.Background(), chain[30].id, 10)
	bh.bsActive.Store(false)
	require.NotZero(t, requestsTo(bh, beacons), "a sampled beacon asked for ancestors must be answerable")
}

type pollNet struct {
	*bsBeaconNet
	peers []ids.NodeID
	net   ids.ID
}

func (p pollNet) PeerInfo([]ids.NodeID) []peer.Info {
	out := make([]peer.Info, 0, len(p.peers))
	for _, id := range p.peers {
		out = append(out, peer.Info{ID: id, TrackedChains: set.Of(p.net)})
	}
	return out
}

// The live frontier poll is remembered, so an archive's AcceptedFrontier reply to it
// is processed and an unasked one is not (A4).
func TestFrontierPollAskIsRecorded(t *testing.T) {
	bh, beacons, _ := asksFixture(t)
	bh.net = pollNet{bsBeaconNet: bh.net.(*bsBeaconNet), peers: beacons, net: bh.networkID}
	bh.pollFrontierOnce(context.Background())
	require.Equal(t, len(beacons), requestsTo(bh, beacons), "every peer polled for its frontier must be answerable")
}

// A request id answers once: replaying the same reply is refused (L1).
func TestAnAskIsConsumedByItsFirstReply(t *testing.T) {
	f := newIngressFixture(t, true)
	archive := ids.GenerateTestNodeID()
	f.bh.asks.note(set.Of(archive), 5)
	payload := []byte{0, 0, 0, 1, 0}
	require.True(t, f.bh.admit(archive, 5, handler.Context, payload), "the first reply to our request")
	for i := 0; i < 200; i++ {
		require.False(t, f.bh.admit(archive, 5, handler.Context, payload), "a replayed request id must not be admitted")
	}
}

// The ask book never refuses a new ask: at its bound it evicts the oldest and counts
// it (M2). Red's saturation PoC.
func TestAskBookEvictsOldestAtTheBound(t *testing.T) {
	var a askBook
	now := time.Unix(1_700_000_000, 0)
	a.now = func() time.Time { return now }
	first := ids.GenerateTestNodeID()
	a.note(set.Of(first), 1)
	for i := 0; i < maxAsks; i++ {
		now = now.Add(time.Millisecond)
		a.note(set.Of(ids.GenerateTestNodeID()), uint32(i+2))
	}
	newest := ids.GenerateTestNodeID()
	now = now.Add(time.Millisecond)
	a.note(set.Of(newest), 99999)
	require.LessOrEqual(t, len(a.sent), maxAsks)
	require.True(t, a.consume(newest, 99999), "a newly sent request must be answerable even when the book is full")
	require.False(t, a.consume(first, 1), "the oldest entry is the one evicted")
	require.NotZero(t, a.evicted.Load(), "eviction must be counted")
}

// A full book evicts the peer owing least, never a struck one: eviction must not
// forgive (red R3).
func TestStrikeEvictionDoesNotForgiveAStruckPeer(t *testing.T) {
	var s strikeBook
	now := time.Unix(1_700_000_000, 0)
	s.now = func() time.Time { return now }
	struck := ids.GenerateTestNodeID()
	for i := 0; i < 8; i++ {
		s.strike(struck)
	}
	require.False(t, s.allow(struck), "the struck peer is in debt")
	// The struck peer is the OLDEST entry; fill the book and overflow it.
	for i := 0; i < maxStrikePeers+10; i++ {
		now = now.Add(time.Millisecond)
		s.allow(ids.GenerateTestNodeID())
	}
	require.LessOrEqual(t, len(s.peers), maxStrikePeers)
	require.Contains(t, s.peers, struck, "a struck peer must survive eviction")
	require.False(t, s.allow(struck), "and still owes its debt")
}

// The strike book never exceeds its cap under distinct strikers (N13).
func TestStrikeBookNeverExceedsItsCap(t *testing.T) {
	var s strikeBook
	now := time.Unix(1_700_000_000, 0)
	s.now = func() time.Time { return now }
	for i := 0; i < 3*maxStrikePeers; i++ {
		now = now.Add(time.Millisecond)
		s.strike(ids.GenerateTestNodeID())
		require.LessOrEqual(t, len(s.peers), maxStrikePeers)
	}
	require.Len(t, s.peers, maxStrikePeers)
}

// Disconnecting a peer drops its entry (N15).
func TestDisconnectedForgetsTheStrikes(t *testing.T) {
	f := newIngressFixture(t, true)
	out := ids.GenerateTestNodeID()
	f.bh.strikes.strike(out)
	require.Contains(t, f.bh.strikes.peers, out)
	require.NoError(t, f.bh.Disconnected(context.Background(), out))
	require.NotContains(t, f.bh.strikes.peers, out)
}

// Only live asks count as evicted: an expired one leaves normally.
func TestAsksEvictedCountsOnlyLiveAsks(t *testing.T) {
	var a askBook
	now := time.Unix(1_700_000_000, 0)
	a.now = func() time.Time { return now }
	for i := 0; i < maxAsks; i++ {
		a.note(set.Of(ids.GenerateTestNodeID()), uint32(i))
	}
	now = now.Add(2 * askTTL)
	a.note(set.Of(ids.GenerateTestNodeID()), 1<<30)
	require.Zero(t, a.evicted.Load(), "an expired entry displaced is not an eviction")
	a.note(set.Of(ids.GenerateTestNodeID()), 1<<30+1) // oldest is expired still
	for i := 0; i < maxAsks; i++ {
		a.note(set.Of(ids.GenerateTestNodeID()), uint32(i))
	}
	require.NotZero(t, a.evicted.Load(), "a live ask displaced is counted")
}
