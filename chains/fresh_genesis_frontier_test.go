// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// fresh_genesis_frontier_test.go — the AcceptedFrontier predicate must never
// call a block "behind on the cert" when no cert can exist for it.
//
// A frontier reply names a peer's tip. A seat that holds that block but has not
// finalized it is behind on the CERT, and fetches the certified gap. That is
// right for a block above its applied head. It is wrong for the applied head
// itself: the genesis block (height 0) never has a cert, and after a restart the
// consensus ledger is unset until the first fold, so a seat's own applied head
// reads as "held but unfinalized" for as long as nothing has been folded. The
// seat then asks its peers, forever, for a block it already executed.

package chains

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	consensusconfig "github.com/luxfi/consensus/config"
	consensuschain "github.com/luxfi/consensus/engine/chain"
	"github.com/luxfi/ids"
	"github.com/luxfi/log"
	"github.com/luxfi/node/message"
	"github.com/luxfi/node/proto/p2p"
)

// fetchCounter is a message builder that counts catch-up fetches. Every other
// builder method is inherited from the nil embedded interface and never called
// by the frontier path.
type fetchCounter struct {
	message.OutboundMsgBuilder
	fetches atomic.Int64
}

func (f *fetchCounter) GetAncestors(ids.ID, uint32, time.Duration, ids.ID, p2p.EngineType) (message.OutboundMessage, error) {
	f.fetches.Add(1)
	return nil, nil
}

// frontierSeat is a handler over a real engine whose VM has applied a head and
// whose consensus ledger has only the recovery hint SyncStateFromVM records.
type frontierSeat struct {
	bh    *blockHandler
	rt    *consensuschain.Runtime
	vm    *fakeInnerVM
	fetch *fetchCounter
}

func newFrontierSeat(t *testing.T, head *fakeInnerBlock, held ...*fakeInnerBlock) *frontierSeat {
	t.Helper()
	ctx := context.Background()
	vm := newFakeInnerVM()
	vm.register(head)
	for _, b := range held {
		vm.register(b)
	}
	vm.lastAcc = head.ID()

	p := consensusconfig.Parameters{K: 1, AlphaPreference: 1, AlphaConfidence: 1, Beta: 1}
	rt := consensuschain.NewRuntime(consensuschain.NetworkConfig{
		ChainID: ids.GenerateTestID(), NetworkID: ids.GenerateTestID(), NodeID: ids.GenerateTestNodeID(),
		Logger: log.NewNoOpLogger(), VM: vm, Params: &p,
	})
	if err := rt.Start(ctx, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rt.Stop(ctx) })
	if _, _, err := consensuschain.SyncStateFromVM(ctx, vm, rt.Transitive); err != nil {
		t.Fatal(err)
	}
	if _, _, set := rt.FinalizedLedger(); set {
		t.Fatal("precondition: a hint must not seed the certified ledger")
	}

	fetch := &fetchCounter{}
	bh := &blockHandler{
		logger: log.NewNoOpLogger(), vm: vm, engine: rt, net: &pollStubNet{}, msgCreator: fetch,
		chainID: ids.GenerateTestID(), networkID: ids.GenerateTestID(),
		pendingPollResponses: make(map[ids.ID][]NovaPollResponse),
		pendingContext:       make(map[ids.ID]contextRequest),
	}
	return &frontierSeat{bh: bh, rt: rt, vm: vm, fetch: fetch}
}

func (s *frontierSeat) hear(t *testing.T, tip ids.ID) int64 {
	t.Helper()
	before := s.fetch.fetches.Load()
	if err := s.bh.AcceptedFrontier(context.Background(), ids.GenerateTestNodeID(), 1, tip); err != nil {
		t.Fatal(err)
	}
	return s.fetch.fetches.Load() - before
}

// OPEN BUG (fails on main).
//
// Proves: on a fresh genesis, a peer's frontier reply naming the genesis block
// makes no seat fetch it.
//
// Engineering reason it fails today: AcceptedFrontier treats "block held, not
// finalized in the ledger" as "behind on the cert". The genesis block (height
// 0) is held by every seat and never has a cert, and consensus does not seed it
// as the finalized root, so the predicate holds for the genesis tip forever and
// every frontier reply triggers a context request for it.
func TestOpenBug_FrontierReplyNamingGenesisIsNeverBehindOnTheCert(t *testing.T) {
	genesis := newFakeInner(0, ids.Empty, "genesis")
	s := newFrontierSeat(t, genesis)
	if n := s.hear(t, genesis.ID()); n != 0 {
		t.Fatalf("a frontier reply naming the genesis block caused %d context request(s) for a block with no cert", n)
	}
}

// OPEN BUG (fails on main).
//
// Proves: a seat restarted with history, whose consensus ledger is unset until
// the first fold, does not fetch its own applied head when a peer advertises it.
//
// Engineering reason it fails today: same predicate as above. After a restart
// the ledger is a recovery hint only, so FinalizedBlockAtHeight is empty for
// the applied head and the head reads as "held but not finalized".
func TestOpenBug_RestartedSeatDoesNotFetchItsOwnAppliedHead(t *testing.T) {
	genesis := newFakeInner(0, ids.Empty, "genesis")
	head := newFakeInner(40, genesis.ID(), "applied-head")
	s := newFrontierSeat(t, head, genesis)
	if n := s.hear(t, head.ID()); n != 0 {
		t.Fatalf("a restarted seat requested %d context fetch(es) for the head it has already applied", n)
	}
}

// Control, passes on main and must keep passing after the fix: a block ABOVE the
// applied head that the seat holds but has not finalized IS behind on the cert,
// and the seat must still fetch the certified gap. The fix removes a false
// positive; it must not silence the predicate.
func TestFrontierReplyForHeldUnfinalizedBlockAboveHeadStillFetches(t *testing.T) {
	genesis := newFakeInner(0, ids.Empty, "genesis")
	above := newFakeInner(1, genesis.ID(), "above")
	s := newFrontierSeat(t, genesis, above)
	if n := s.hear(t, above.ID()); n != 1 {
		t.Fatalf("a held but unfinalized block above the head caused %d fetch(es), want 1", n)
	}
}

// Control, passes on main: a peer tip the seat does not hold is fetched.
func TestFrontierReplyForUnknownBlockFetches(t *testing.T) {
	genesis := newFakeInner(0, ids.Empty, "genesis")
	s := newFrontierSeat(t, genesis)
	if n := s.hear(t, ids.GenerateTestID()); n != 1 {
		t.Fatalf("an unknown tip caused %d fetch(es), want 1", n)
	}
}
