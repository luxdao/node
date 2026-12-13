// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// multiseat_nonvalidator_test.go — five seats and one non-validator, in process.
//
// Each seat is a real engine behind a real handler, over a VM that holds the
// same genesis. A sixth node, outside the validator set, builds a block on a
// valid parent (genesis) and delivers it every way a proposal can arrive. The
// seats must end exactly where they started: nothing parsed, verified, tracked,
// voted on, answered, accepted, and no change to last accepted or the
// finalized ledger.

package chains

import (
	"context"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"
	"unsafe"

	consensusconfig "github.com/luxfi/consensus/config"
	consensuschain "github.com/luxfi/consensus/engine/chain"
	"github.com/luxfi/consensus/engine/chain/block"
	"github.com/luxfi/consensus/networking/handler"
	"github.com/luxfi/ids"
	"github.com/luxfi/log"
	"github.com/luxfi/node/message"
	"github.com/luxfi/node/proto/p2p"
	validators "github.com/luxfi/validators"
)

// installRoster gives bh the validator set it must enforce at ingress. The
// handler holds it in an unexported field that only a tree carrying the ingress
// gate (node #26) has; on a tree without it the handler admits every peer, and
// the tests below fail for exactly that reason. Once the gate is on main this
// collapses to `bh.members = roster{set: set, networkID: networkID}`.
func installRoster(bh *blockHandler, set validators.Manager, networkID ids.ID) {
	f := reflect.ValueOf(bh).Elem().FieldByName("members")
	if !f.IsValid() {
		return
	}
	open := func(v reflect.Value) reflect.Value {
		return reflect.NewAt(v.Type(), unsafe.Pointer(v.UnsafeAddr())).Elem()
	}
	r := reflect.New(f.Type()).Elem()
	open(r.FieldByName("set")).Set(reflect.ValueOf(set))
	open(r.FieldByName("networkID")).Set(reflect.ValueOf(networkID))
	open(f).Set(r)
}

// seatVM counts what the handler asks of the VM and keeps the VM's last
// accepted exactly where a test sets it (the base fake would move it on
// SetPreference).
type seatVM struct {
	*fakeInnerVM
	mu       sync.Mutex
	parsed   int
	verified int
}

type seatBlock struct {
	*fakeInnerBlock
	vm *seatVM
}

func (b seatBlock) Verify(ctx context.Context) error {
	b.vm.mu.Lock()
	b.vm.verified++
	b.vm.mu.Unlock()
	return b.fakeInnerBlock.Verify(ctx)
}

func (v *seatVM) ParseBlock(ctx context.Context, bytes []byte) (block.Block, error) {
	v.mu.Lock()
	v.parsed++
	v.mu.Unlock()
	blk, err := v.fakeInnerVM.ParseBlock(ctx, bytes)
	if err != nil {
		return nil, err
	}
	return seatBlock{blk.(*fakeInnerBlock), v}, nil
}

func (v *seatVM) SetPreference(context.Context, ids.ID) error { return nil }

func (v *seatVM) setLastAccepted(id ids.ID) {
	v.fakeInnerVM.mu.Lock()
	v.fakeInnerVM.lastAcc = id
	v.fakeInnerVM.mu.Unlock()
}

// seatMsg records every reply a seat builds.
type seatMsg struct {
	message.OutboundMsgBuilder
	mu       sync.Mutex
	chits    []chitsRecord
	frontier []ids.ID
	other    int
}

func (m *seatMsg) Chits(_ ids.ID, id uint32, pref, prefAt, acc ids.ID, _ uint64) (message.OutboundMessage, error) {
	m.mu.Lock()
	m.chits = append(m.chits, chitsRecord{id, pref, prefAt, acc})
	m.mu.Unlock()
	return nil, nil
}

func (m *seatMsg) AcceptedFrontier(_ ids.ID, _ uint32, id ids.ID) (message.OutboundMessage, error) {
	m.mu.Lock()
	m.frontier = append(m.frontier, id)
	m.mu.Unlock()
	return nil, nil
}

func (m *seatMsg) count() { m.mu.Lock(); m.other++; m.mu.Unlock() }
func (m *seatMsg) GetAncestors(ids.ID, uint32, time.Duration, ids.ID, p2p.EngineType) (message.OutboundMessage, error) {
	m.count()
	return nil, nil
}
func (m *seatMsg) Put(ids.ID, uint32, []byte) (message.OutboundMessage, error) {
	m.count()
	return nil, nil
}
func (m *seatMsg) PushQuery(ids.ID, uint32, time.Duration, []byte, uint64) (message.OutboundMessage, error) {
	m.count()
	return nil, nil
}
func (m *seatMsg) PullQuery(ids.ID, uint32, time.Duration, ids.ID, uint64) (message.OutboundMessage, error) {
	m.count()
	return nil, nil
}
func (m *seatMsg) Gossip(ids.ID, []byte) (message.OutboundMessage, error) {
	m.count()
	return nil, nil
}

type seat struct {
	id  ids.NodeID
	bh  *blockHandler
	rt  *consensuschain.Runtime
	vm  *seatVM
	net *pollStubNet
	msg *seatMsg
}

// seatSnapshot is every observable a non-validator's block must leave alone.
type seatSnapshot struct {
	lastAccepted ids.ID
	ledgerID     ids.ID
	ledgerHeight uint64
	ledgerSet    bool
	pending      bool
	parsed       int
	verified     int
	accepted     int
	chits        int
	sent         int
	other        int
}

func (s seatSnapshot) String() string {
	return fmt.Sprintf("lastAccepted=%s ledger=(%s,%d,%v) pending=%v parsed=%d verified=%d accepted=%d chits=%d sent=%d other=%d",
		s.lastAccepted, s.ledgerID, s.ledgerHeight, s.ledgerSet, s.pending, s.parsed, s.verified, s.accepted, s.chits, s.sent, s.other)
}

type multiSeat struct {
	seats     []*seat // five validators
	observer  *seat   // sixth node, outside the set
	set       validators.Manager
	networkID ids.ID
	genesis   *fakeInnerBlock
}

// newMultiSeat builds 5 seats plus one node outside the validator set, all over
// the same genesis. Every handler enforces the same roster.
func newMultiSeat(t *testing.T) *multiSeat {
	t.Helper()
	ctx := context.Background()
	netID := ids.GenerateTestID()
	chainID := ids.GenerateTestID()
	vals := make([]blsValidator, 6)
	for i := range vals {
		vals[i] = newBLSValidator(t, 100)
	}
	byHeight := map[uint64][]blsValidator{0: vals[:5], 1: vals[:5]}
	state := stateByHeight(netID, 1, byHeight)

	set := validators.NewManager()
	for _, v := range vals[:5] {
		if err := set.AddStaker(netID, v.nodeID, nil, ids.GenerateTestID(), 100); err != nil {
			t.Fatal(err)
		}
	}
	genesis := newFakeInner(0, ids.Empty, "genesis")
	ms := &multiSeat{set: set, networkID: netID, genesis: genesis}

	for i, v := range vals {
		vm := &seatVM{fakeInnerVM: newFakeInnerVM()}
		vm.register(genesis)
		vm.setLastAccepted(genesis.ID())
		p := params5()
		rt := consensuschain.NewRuntime(consensuschain.NetworkConfig{
			ChainID: chainID, NetworkID: netID, NodeID: v.nodeID,
			Logger: log.NewNoOpLogger(), VM: vm, Params: &p,
			VoteVerifier: newBLSVoteVerifier(state, netID),
		})
		if err := rt.Start(ctx, true); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rt.Stop(ctx) })
		if _, _, err := consensuschain.SyncStateFromVM(ctx, vm, rt.Transitive); err != nil {
			t.Fatal(err)
		}
		s := &seat{id: v.nodeID, rt: rt, vm: vm, net: &pollStubNet{}, msg: &seatMsg{}}
		s.bh = &blockHandler{
			logger: log.NewNoOpLogger(), vm: vm, engine: rt, net: s.net, msgCreator: s.msg,
			chainID: chainID, networkID: netID, selfNodeID: v.nodeID, signedVotesRequired: true,
			pendingPollResponses: make(map[ids.ID][]NovaPollResponse),
			pendingContext:       make(map[ids.ID]contextRequest),
		}
		installRoster(s.bh, set, netID)
		if i < 5 {
			ms.seats = append(ms.seats, s)
		} else {
			ms.observer = s
		}
	}
	return ms
}

func (s *seat) snapshot(blk ids.ID) seatSnapshot {
	id, h, set := s.rt.FinalizedLedger()
	s.vm.mu.Lock()
	parsed, verified := s.vm.parsed, s.vm.verified
	s.vm.mu.Unlock()
	s.vm.fakeInnerVM.mu.Lock()
	last := s.vm.lastAcc
	acc := 0
	for _, b := range s.vm.byID {
		acc += b.accepted()
	}
	s.vm.fakeInnerVM.mu.Unlock()
	s.msg.mu.Lock()
	chits, other := len(s.msg.chits), s.msg.other
	s.msg.mu.Unlock()
	return seatSnapshot{
		lastAccepted: last, ledgerID: id, ledgerHeight: h, ledgerSet: set,
		pending: s.rt.HasPendingBlock(blk), parsed: parsed, verified: verified, accepted: acc,
		chits: chits, sent: len(s.net.sent) + len(s.net.gossiped), other: other,
	}
}

// proposal is a valid block on a valid parent, in every form it can arrive.
func (ms *multiSeat) proposal(seatVMs ...*seatVM) (*fakeInnerBlock, []handler.Message) {
	blk := newFakeInner(1, ms.genesis.ID(), "built-by-the-non-validator")
	for _, vm := range seatVMs {
		vm.register(blk)
	}
	id := blk.ID()
	vote := encodeQuorumGossip(quorumKindVote, id, []byte("vote"))
	return blk, []handler.Message{
		{Op: handler.Put, Message: blk.Bytes()},
		{Op: handler.PushQuery, Message: blk.Bytes()},
		{Op: handler.PullQuery, Message: id[:]},
		{Op: handler.Vote, Message: id[:]},
		{Op: handler.Gossip, Message: vote},
		{Op: handler.Gossip, Message: blk.Bytes()},
	}
}

func (ms *multiSeat) allVMs() []*seatVM {
	out := make([]*seatVM, 0, 6)
	for _, s := range ms.seats {
		out = append(out, s.vm)
	}
	return append(out, ms.observer.vm)
}

// Proves: a block built by a node outside the validator set, on a valid parent,
// delivered to every seat every way a proposal arrives, changes nothing on any
// seat: not committed state, not last accepted, not the finalized ledger, not
// the VM (no parse, no verify, no accept), not the engine (not tracked), and
// draws no Chits and no other reply.
//
// Engineering reason it fails on a tree without the ingress gate: a handler
// that never checks the sender against the validator set parses and verifies
// the block, tracks it, and answers with Chits that carry the seat's tip.
func TestBlockBuiltByNonValidatorOnValidParentChangesNoSeat(t *testing.T) {
	ms := newMultiSeat(t)
	blk, msgs := ms.proposal(ms.allVMs()...)
	ctx := context.Background()

	before := make([]seatSnapshot, len(ms.seats))
	for i, s := range ms.seats {
		before[i] = s.snapshot(blk.ID())
	}
	for _, s := range ms.seats {
		for n, m := range msgs {
			m.NodeID = ms.observer.id
			m.RequestID = uint32(n + 1)
			if err := s.bh.HandleInbound(ctx, m); err != nil {
				t.Fatalf("HandleInbound: %v", err)
			}
		}
	}
	for i, s := range ms.seats {
		if after := s.snapshot(blk.ID()); after != before[i] {
			t.Errorf("seat %d changed after a non-validator's block:\n before %s\n after  %s", i, before[i], after)
		}
	}
}

// Control, passes everywhere: the same block from a validator IS processed, so
// the test above is not passing because the block is unparseable.
func TestSameBlockFromAValidatorIsProcessedBySeats(t *testing.T) {
	ms := newMultiSeat(t)
	blk, msgs := ms.proposal(ms.allVMs()...)
	ctx := context.Background()
	m := msgs[1] // PushQuery
	m.NodeID = ms.seats[0].id
	m.RequestID = 1
	for _, s := range ms.seats[1:] {
		if err := s.bh.HandleInbound(ctx, m); err != nil {
			t.Fatal(err)
		}
		snap := s.snapshot(blk.ID())
		if snap.parsed == 0 || snap.chits != 1 {
			t.Fatalf("a validator's proposal was not processed (parsed=%d chits=%d)", snap.parsed, snap.chits)
		}
	}
}

// finalizedSeat is a seat whose engine has really finalized one block (a sole
// validator finalizes its own block inline), so its ledger names the tip rather
// than the test asserting one. The VM's in-memory last accepted is then moved
// one block past it.
func finalizedSeat(t *testing.T, genesis *fakeInnerBlock) (bh *blockHandler, msg *seatMsg, finalized, ahead *fakeInnerBlock) {
	t.Helper()
	ctx := context.Background()
	vm := &seatVM{fakeInnerVM: newFakeInnerVM()}
	vm.register(genesis)
	vm.setLastAccepted(genesis.ID())
	finalized = newFakeInner(1, genesis.ID(), "finalized-"+t.Name())
	vm.stage(finalized)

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
	toEngine := make(chan block.Message, 1)
	go rt.ForwardVMNotifications(toEngine)
	toEngine <- block.Message{Type: block.PendingTxs}
	if !waitForCond(5*time.Second, func() bool {
		id, h, set := rt.FinalizedLedger()
		return set && h == 1 && id == finalized.ID()
	}) {
		t.Fatal("the engine never finalized the staged block; the test would prove nothing")
	}
	ahead = newFakeInner(2, finalized.ID(), "vm-ahead-of-finality")
	vm.register(ahead)
	vm.setLastAccepted(ahead.ID())

	msg = &seatMsg{}
	bh = &blockHandler{
		logger: log.NewNoOpLogger(), vm: vm, engine: rt, net: &pollStubNet{}, msgCreator: msg,
		chainID: ids.GenerateTestID(), networkID: ids.GenerateTestID(),
		pendingPollResponses: make(map[ids.ID][]NovaPollResponse),
		pendingContext:       make(map[ids.ID]contextRequest),
	}
	return bh, msg, finalized, ahead
}

// Proves: on each of five seats, Chits and the frontier reply name the finalized
// tip even when the VM's in-memory last accepted has run ahead of finalization
// (the platformvm shape: backend.lastAccepted moves at Accept, before the
// commit). Cross-checks node #26's single-seat test across five seats.
//
// Engineering reason it fails on main: both replies read vm.LastAccepted.
func TestSeatsAdvertiseTheFinalizedTipNotTheVMTip(t *testing.T) {
	genesis := newFakeInner(0, ids.Empty, "genesis")
	for i := 0; i < 5; i++ {
		bh, msg, finalized, ahead := finalizedSeat(t, genesis)
		peer := ids.GenerateTestNodeID()
		ctx := context.Background()
		if err := bh.HandleInbound(ctx, handler.Message{Op: handler.GetAcceptedFrontier, NodeID: peer, RequestID: 1}); err != nil {
			t.Fatal(err)
		}
		if err := bh.HandleInbound(ctx, handler.Message{Op: handler.PushQuery, NodeID: peer, RequestID: 2, Message: finalized.Bytes()}); err != nil {
			t.Fatal(err)
		}
		if len(msg.frontier) != 1 || len(msg.chits) != 1 {
			t.Fatalf("seat %d: want one frontier reply and one Chits, got %d and %d", i, len(msg.frontier), len(msg.chits))
		}
		if msg.frontier[0] == ahead.ID() || msg.chits[0].acceptedID == ahead.ID() {
			t.Fatalf("seat %d advertised the VM's unfinalized tip (frontier=%s chits=%s)", i, msg.frontier[0], msg.chits[0].acceptedID)
		}
		if msg.frontier[0] != finalized.ID() || msg.chits[0].acceptedID != finalized.ID() {
			t.Fatalf("seat %d: want the finalized tip %s, got frontier=%s chits=%s", i, finalized.ID(), msg.frontier[0], msg.chits[0].acceptedID)
		}
	}
}

// Proves: a node outside the validator set follows a validator's proposal (it
// parses it) but answers nothing: no Chits, no poll reply, no vote.
func TestNonValidatorNodeFollowsButNeverAnswersAValidatorProposal(t *testing.T) {
	ms := newMultiSeat(t)
	blk, msgs := ms.proposal(ms.allVMs()...)
	ctx := context.Background()
	obs := ms.observer
	for n, m := range msgs[:2] { // Put, PushQuery
		m.NodeID = ms.seats[0].id
		m.RequestID = uint32(n + 1)
		if err := obs.bh.HandleInbound(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	snap := obs.snapshot(blk.ID())
	if snap.parsed == 0 {
		t.Fatal("the non-validator did not follow the proposal")
	}
	if snap.chits != 0 {
		t.Fatalf("a non-validator answered %d poll(s) with Chits", snap.chits)
	}
}
