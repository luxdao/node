// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// ingress_test.go — a peer with no stake neither proposes to this node nor votes
// on it, and this node, if it has no stake, neither proposes nor votes.

package chains

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	consensusconfig "github.com/luxfi/consensus/config"
	consensuschain "github.com/luxfi/consensus/engine/chain"
	"github.com/luxfi/consensus/engine/chain/block"
	"github.com/luxfi/consensus/networking/handler"
	"github.com/luxfi/constants"
	"github.com/luxfi/ids"
	"github.com/luxfi/log"
	"github.com/luxfi/math/set"
	"github.com/luxfi/node/message"
	"github.com/luxfi/node/proto/p2p"
	validators "github.com/luxfi/validators"
)

// countedBlock counts Verify, the VM execution a refused message must never reach.
type countedBlock struct {
	block.Block
	verified *atomic.Int64
}

func (b countedBlock) Verify(ctx context.Context) error {
	b.verified.Add(1)
	return b.Block.Verify(ctx)
}

// countingVM counts what the handler asks of the VM on behalf of a peer.
type countingVM struct {
	*fakeInnerVM
	parsed   atomic.Int64
	verified atomic.Int64
}

func (v *countingVM) ParseBlock(ctx context.Context, b []byte) (block.Block, error) {
	v.parsed.Add(1)
	blk, err := v.fakeInnerVM.ParseBlock(ctx, b)
	if err != nil {
		return nil, err
	}
	return countedBlock{Block: blk, verified: &v.verified}, nil
}

// ingressMsg adds the proposal and poll builders to the Chits/Gossip recorder.
type ingressMsg struct {
	pollStubMsg
	frontier []ids.ID
}

func (m *ingressMsg) AcceptedFrontier(_ ids.ID, _ uint32, id ids.ID) (message.OutboundMessage, error) {
	m.frontier = append(m.frontier, id)
	return nil, nil
}

func (*ingressMsg) GetAncestors(ids.ID, uint32, time.Duration, ids.ID, p2p.EngineType) (message.OutboundMessage, error) {
	return nil, nil
}
func (*ingressMsg) Put(ids.ID, uint32, []byte) (message.OutboundMessage, error) { return nil, nil }
func (*ingressMsg) PushQuery(ids.ID, uint32, time.Duration, []byte, uint64) (message.OutboundMessage, error) {
	return nil, nil
}
func (*ingressMsg) PullQuery(ids.ID, uint32, time.Duration, ids.ID, uint64) (message.OutboundMessage, error) {
	return nil, nil
}

// SetPreference is a no-op: the fake would otherwise overwrite its in-memory
// last-accepted, which TestChitsAndFrontierReportTheFinalizedTip sets on purpose.
func (v *countingVM) SetPreference(context.Context, ids.ID) error { return nil }

type ingressFixture struct {
	rt      *consensuschain.Runtime
	bh      *blockHandler
	vm      *countingVM
	net     *pollStubNet
	blk     *fakeInnerBlock
	members []ids.NodeID
	clock   *time.Time
}

// newIngressFixture builds a REAL engine and handler on a chain with three
// validators. selfValidator says whether the node under test is one of them.
func newIngressFixture(t *testing.T, selfValidator bool) *ingressFixture {
	t.Helper()
	netID := ids.GenerateTestID()
	self := newBLSValidator(t, 100)
	state := stateByHeight(netID, 1, map[uint64][]blsValidator{0: {self}, 1: {self}})

	vdrs := validators.NewManager()
	f := &ingressFixture{}
	for i := 0; i < 3; i++ {
		id := ids.GenerateTestNodeID()
		f.members = append(f.members, id)
		if err := vdrs.AddStaker(netID, id, nil, ids.GenerateTestID(), 100); err != nil {
			t.Fatal(err)
		}
	}
	selfID := self.nodeID
	if selfValidator {
		if err := vdrs.AddStaker(netID, selfID, nil, ids.GenerateTestID(), 100); err != nil {
			t.Fatal(err)
		}
	}

	f.vm = &countingVM{fakeInnerVM: newFakeInnerVM()}
	f.blk = newFakeInner(1, ids.GenerateTestID(), "proposal")
	f.vm.register(f.blk)

	p := consensusconfig.Parameters{K: 5, AlphaPreference: 4, AlphaConfidence: 4, Beta: 2}
	cfg := consensuschain.NetworkConfig{
		ChainID:      ids.GenerateTestID(),
		NetworkID:    netID,
		NodeID:       selfID,
		Logger:       log.NewNoOpLogger(),
		VM:           f.vm,
		Params:       &p,
		VoteVerifier: newBLSVoteVerifier(state, netID),
		StakeSource:  newValidatorStakeSource(state, netID),
		Gossiper:     newNetworkGossiper(&pollStubNet{}, &ingressMsg{}, netID, log.NewNoOpLogger(), roster{}, selfID),
	}
	f.rt = consensuschain.NewRuntime(cfg)
	if err := f.rt.Start(context.Background(), true); err != nil {
		t.Fatalf("engine.Start: %v", err)
	}
	t.Cleanup(func() { _ = f.rt.Stop(context.Background()) })

	f.net = &pollStubNet{}
	f.bh = &blockHandler{
		logger:               log.NewNoOpLogger(),
		vm:                   f.vm,
		engine:               f.rt,
		net:                  f.net,
		msgCreator:           &ingressMsg{},
		chainID:              cfg.ChainID,
		networkID:            netID,
		selfNodeID:           selfID,
		signedVotesRequired:  true,
		pendingPollResponses: make(map[ids.ID][]NovaPollResponse),
		members:              roster{set: vdrs, networkID: netID},
	}
	now := time.Unix(1_700_000_000, 0)
	f.clock = &now
	f.bh.strikes.now = func() time.Time { return *f.clock }
	return f
}

// speakOps is every inbound shape that proposes a block or casts a vote, each
// naming the fixture's block.
func (f *ingressFixture) speakOps() map[string]handler.Message {
	id := f.blk.ID()
	vote := encodeQuorumGossip(quorumKindVote, id, []byte("vote"))
	return map[string]handler.Message{
		"Put":            {Op: handler.Put, Message: f.blk.Bytes()},
		"PushQuery":      {Op: handler.PushQuery, Message: f.blk.Bytes()},
		"PullQuery":      {Op: handler.PullQuery, Message: id[:]},
		"Chits":          {Op: handler.Vote, Message: id[:]},
		"GossipVote":     {Op: handler.Gossip, Message: vote},
		"GossipProposal": {Op: handler.Gossip, Message: f.blk.Bytes()},
	}
}

// work is everything a refused message must not have caused.
func (f *ingressFixture) work() (parsed, verified int64, pending bool, votes uint64, sent int) {
	n, _ := f.rt.Stats()["votes_received"].(uint64)
	return f.vm.parsed.Load(), f.vm.verified.Load(), f.rt.HasPendingBlock(f.blk.ID()), n,
		len(f.net.sent) + len(f.net.gossiped)
}

// TestSeatDropsNonValidatorProposalsAndVotesUnprocessed: every proposal-shaped and
// vote-shaped message from a peer outside the validator set is dropped without a
// block parse, a VM Verify, a pending entry, or any engine work, and the peer is
// charged for it.
func TestSeatDropsNonValidatorProposalsAndVotesUnprocessed(t *testing.T) {
	f := newIngressFixture(t, true)
	outsider := ids.GenerateTestNodeID()

	for name, m := range f.speakOps() {
		m.NodeID, m.RequestID = outsider, 1
		if err := f.bh.HandleInbound(context.Background(), m); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	time.Sleep(100 * time.Millisecond) // the engine tallies on its own goroutine
	parsed, verified, pending, votes, sent := f.work()
	if parsed != 0 || verified != 0 || pending || votes != 0 || sent != 0 {
		t.Fatalf("outsider traffic did work: parsed=%d verified=%d pending=%v votes=%d sent=%d",
			parsed, verified, pending, votes, sent)
	}
	if n := f.bh.diag.speakRefused.Load(); n != uint64(len(f.speakOps())) {
		t.Fatalf("refusals counted = %d, want %d", n, len(f.speakOps()))
	}
	// The peer is rate-limited: the bucket those attempts drained no longer serves it.
	if f.bh.admit(outsider, 0, handler.GetAcceptedFrontier, nil) {
		t.Fatal("a peer that spammed proposals and votes is still served at full rate")
	}
}

// TestSeatStillProcessesValidatorProposals is the positive control: the same
// messages from a validator reach the VM and the engine, so the test above sees
// work when there is work.
func TestSeatStillProcessesValidatorProposals(t *testing.T) {
	f := newIngressFixture(t, true)
	m := f.speakOps()["Put"]
	m.NodeID = f.members[0]
	if err := f.bh.HandleInbound(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	parsed, verified, pending, _, _ := f.work()
	if parsed == 0 || verified == 0 || !pending {
		t.Fatalf("a validator's block was not processed: parsed=%d verified=%d pending=%v", parsed, verified, pending)
	}
	if f.bh.diag.speakRefused.Load() != 0 {
		t.Fatal("a validator was refused")
	}
}

// TestNonValidatorServingIsRateLimitedNotRefused: an archive that only asks to
// sync is served, up to its bucket, and the bucket refills with time. A validator
// is never limited.
func TestNonValidatorServingIsRateLimitedNotRefused(t *testing.T) {
	f := newIngressFixture(t, true)
	archive := ids.GenerateTestNodeID()

	served := 0
	for i := 0; i < 10*strikeBurst; i++ {
		if f.bh.admit(archive, 0, handler.GetContext, nil) {
			served++
		}
	}
	if served != strikeBurst {
		t.Fatalf("a non-validator was served %d requests in one instant, want its bucket of %d", served, strikeBurst)
	}
	*f.clock = f.clock.Add(2 * time.Second)
	if !f.bh.admit(archive, 0, handler.GetContext, nil) {
		t.Fatal("the bucket did not refill")
	}
	for i := 0; i < 10*strikeBurst; i++ {
		if !f.bh.admit(f.members[0], 0, handler.GetContext, nil) {
			t.Fatal("a validator was rate-limited")
		}
	}
	// A cert may be relayed by an archive; a vote may not.
	cert := encodeQuorumGossip(quorumKindCert, ids.GenerateTestID(), []byte("cert"))
	if f.rt.Mode() != consensuschain.ModeQuorumFinality {
		t.Fatalf("the fixture is not in quorum mode (%d); the cert cases would prove nothing", f.rt.Mode())
	}
	if !f.bh.admit(ids.GenerateTestNodeID(), 0, handler.Gossip, cert) {
		t.Fatal("a cert relayed by a non-validator was refused in quorum mode")
	}
	// Outside quorum mode Gossip hands a cert-shaped payload to Put as a block, so it is
	// a proposal-shaped message and a non-validator may not send it.
	k1 := &blockHandler{logger: log.NewNoOpLogger(), members: f.bh.members}
	if k1.admit(ids.GenerateTestNodeID(), 0, handler.Gossip, cert) {
		t.Fatal("a non-validator's cert-shaped gossip reached Put outside quorum mode")
	}
	// Accepted is correlated downstream by its round and is not gated here.
	if !f.bh.admit(archive, 0, handler.Accepted, nil) {
		t.Fatal("an Accepted reply was gated")
	}
}

// TestUnsolicitedRepliesFromOutsidersAreRefused: a reply (Ancestors, frontier) from a
// peer outside the validator set is processed only if this node asked that peer under
// that request id. Anything else is refused unparsed and charged to the peer.
func TestUnsolicitedRepliesFromOutsidersAreRefused(t *testing.T) {
	f := newIngressFixture(t, true)
	ctx := context.Background()
	outsider := ids.GenerateTestNodeID()

	var u32 [4]byte
	raw := f.blk.Bytes()
	u32[3] = byte(len(raw))
	payload := append(u32[:], raw...)
	fake := ids.GenerateTestID()
	for i := 0; i < 200; i++ {
		_ = f.bh.HandleInbound(ctx, handler.Message{NodeID: outsider, RequestID: 777, Op: handler.Context, Message: payload})
	}
	for i := 0; i < 50; i++ {
		_ = f.bh.HandleInbound(ctx, handler.Message{NodeID: outsider, RequestID: 9, Op: handler.AcceptedFrontier, Message: fake[:]})
	}
	time.Sleep(100 * time.Millisecond)
	parsed, verified, pending, _, sent := f.work()
	if parsed != 0 || verified != 0 || pending || sent != 0 {
		t.Fatalf("unsolicited replies did work: parsed=%d verified=%d pending=%v sent=%d", parsed, verified, pending, sent)
	}
	if n := f.bh.diag.speakRefused.Load(); n != 250 {
		t.Fatalf("refusals = %d, want 250", n)
	}

	// The same reply to a request this node sent that very peer is processed.
	asked := ids.GenerateTestNodeID()
	peers := set.NewSet[ids.NodeID](1)
	peers.Add(asked)
	f.bh.asks.note(peers, 41)
	f.bh.asks.note(peers, 43)
	if !f.bh.admit(asked, 41, handler.Context, payload) || !f.bh.admit(asked, 43, handler.AcceptedFrontier, fake[:]) {
		t.Fatal("a requested reply from a non-validator was refused")
	}
	f.bh.asks.note(peers, 44)
	if f.bh.admit(asked, 42, handler.Context, payload) || f.bh.admit(ids.GenerateTestNodeID(), 41, handler.Context, payload) {
		t.Fatal("a reply under another request id or from another peer was admitted")
	}
	// Validators are never asked to prove it.
	if !f.bh.admit(f.members[0], 0, handler.Context, payload) || !f.bh.admit(f.members[0], 0, handler.AcceptedFrontier, fake[:]) {
		t.Fatal("a validator's reply was refused")
	}
	// An ask expires.
	later := time.Now().Add(2 * askTTL)
	f.bh.asks.now = func() time.Time { return later }
	if f.bh.admit(asked, 44, handler.Context, payload) {
		t.Fatal("an expired ask still admits a reply")
	}
}

// TestStrikeBookIsBoundedAndNeverRefusesANewcomer: the book evicts its least recently
// seen peer at the cap instead of refusing a fresh one, and an entry recreated after
// forget (a message handled after Disconnected) cannot grow it past the cap.
func TestStrikeBookIsBoundedAndNeverRefusesANewcomer(t *testing.T) {
	var s strikeBook
	now := time.Unix(1_700_000_000, 0)
	s.now = func() time.Time { return now }
	for i := 0; i < 3*maxStrikePeers; i++ {
		id := ids.GenerateTestNodeID()
		s.strike(id)
		s.forget(id)
		s.strike(id) // the late message re-creating the entry
		now = now.Add(time.Millisecond)
	}
	if len(s.peers) > maxStrikePeers {
		t.Fatalf("book holds %d peers, cap is %d", len(s.peers), maxStrikePeers)
	}
	if !s.allow(ids.GenerateTestNodeID()) {
		t.Fatal("a fresh non-validator was refused service because the book was full")
	}
	if len(s.peers) > maxStrikePeers {
		t.Fatal("admitting a newcomer grew the book past its cap")
	}
}

// TestRosterReadsExactlyTheNetworkItIsGiven: the gate reads the one set buildChain
// hands the engine, windower, verifier and stake source — no second resolution.
func TestRosterReadsExactlyTheNetworkItIsGiven(t *testing.T) {
	l1 := ids.GenerateTestID()
	vdrs := validators.NewManager()
	primaryVdr, l1Vdr := ids.GenerateTestNodeID(), ids.GenerateTestNodeID()
	if err := vdrs.AddStaker(constants.PrimaryNetworkID, primaryVdr, nil, ids.GenerateTestID(), 1); err != nil {
		t.Fatal(err)
	}
	if err := vdrs.AddStaker(l1, l1Vdr, nil, ids.GenerateTestID(), 1); err != nil {
		t.Fatal(err)
	}
	onPrimary := roster{set: vdrs, networkID: constants.PrimaryNetworkID}
	onL1 := roster{set: vdrs, networkID: l1}
	if !onPrimary.admits(primaryVdr) || onPrimary.admits(l1Vdr) {
		t.Fatal("a roster on the primary network must read only the primary set")
	}
	if !onL1.admits(l1Vdr) || onL1.admits(primaryVdr) {
		t.Fatal("a roster on an L1 must read only that L1's set, never fall back to the primary set")
	}
}

// TestChainNetworkIDs pins which set a chain is read under, native and L1.
func TestChainNetworkIDs(t *testing.T) {
	l1 := ids.GenerateTestID()
	vdrs := validators.NewManager()
	own, eff := chainNetworkIDs(vdrs, ChainParameters{ID: ids.GenerateTestID(), ChainID: l1})
	if own != l1 || eff != constants.PrimaryNetworkID {
		t.Fatalf("empty L1: own=%s effective=%s", own, eff)
	}
	if err := vdrs.AddStaker(l1, ids.GenerateTestNodeID(), nil, ids.GenerateTestID(), 1); err != nil {
		t.Fatal(err)
	}
	own, eff = chainNetworkIDs(vdrs, ChainParameters{ID: ids.GenerateTestID(), ChainID: l1})
	if own != l1 || eff != l1 {
		t.Fatalf("loaded L1: own=%s effective=%s", own, eff)
	}
	own, eff = chainNetworkIDs(vdrs, ChainParameters{ID: constants.PlatformChainID, ChainID: constants.PrimaryNetworkID})
	if own != constants.PrimaryNetworkID || eff != constants.PrimaryNetworkID {
		t.Fatalf("native chain: own=%s effective=%s", own, eff)
	}
}

// TestGossiperIsBoundToTheRoster: the one constructor ties egress to the same roster
// the ingress gate reads; a roster that excludes this node silences it, one that
// includes it does not.
func TestGossiperIsBoundToTheRoster(t *testing.T) {
	netID, self := ids.GenerateTestID(), ids.GenerateTestNodeID()
	vdrs := validators.NewManager()
	_ = vdrs.AddStaker(netID, ids.GenerateTestNodeID(), nil, ids.GenerateTestID(), 1)
	out := &pollStubNet{peers: set.Of(ids.GenerateTestNodeID())}
	g := newNetworkGossiper(out, &ingressMsg{}, netID, log.NewNoOpLogger(), roster{set: vdrs, networkID: netID}, self)
	if n := g.BroadcastVote(ids.GenerateTestID(), netID, ids.GenerateTestID(), []byte("v")); n != 0 || len(out.gossiped) != 0 {
		t.Fatal("a gossiper built over a roster that excludes the node still voted")
	}
	if g.silent.Load() == 0 {
		t.Fatal("the silenced vote left no trace")
	}
	_ = vdrs.AddStaker(netID, self, nil, ids.GenerateTestID(), 1)
	if n := g.BroadcastVote(ids.GenerateTestID(), netID, ids.GenerateTestID(), []byte("v")); n == 0 {
		t.Fatal("the node was silenced after it joined the set")
	}
}

// TestEmptyValidatorSetAdmitsEveryone: no validators yet (bootstrap) or a
// single-node dev network with no manager must not lock anyone out.
func TestEmptyValidatorSetAdmitsEveryone(t *testing.T) {
	stranger := ids.GenerateTestNodeID()
	netID := ids.GenerateTestID()
	for name, r := range map[string]roster{
		"no manager": {},
		"empty set":  {set: validators.NewManager(), networkID: netID},
		"other net":  {set: populated(t, ids.GenerateTestID()), networkID: netID},
	} {
		b := &blockHandler{logger: log.NewNoOpLogger(), members: r, selfNodeID: stranger}
		for _, op := range []handler.Op{handler.Put, handler.PushQuery, handler.PullQuery, handler.Vote, handler.Gossip} {
			if !b.admit(stranger, 0, op, nil) {
				t.Fatalf("%s: op %d refused", name, op)
			}
		}
		if !b.isValidator() {
			t.Fatalf("%s: a node on an empty set must act as a validator", name)
		}
	}
	// One validator is enough to enforce.
	b := &blockHandler{logger: log.NewNoOpLogger(), members: roster{set: populated(t, netID), networkID: netID}}
	if b.admit(stranger, 0, handler.Put, nil) {
		t.Fatal("a populated set admitted a stranger's block")
	}
}

func populated(t *testing.T, netID ids.ID) validators.Manager {
	t.Helper()
	m := validators.NewManager()
	if err := m.AddStaker(netID, ids.GenerateTestNodeID(), nil, ids.GenerateTestID(), 1); err != nil {
		t.Fatal(err)
	}
	return m
}

// TestNonValidatorNodeNeverProposesNorVotes: a node outside the set sends no
// proposal, no poll, no signed vote and no Chits through any egress, including
// after the engine tried; a validator node sends them.
func TestNonValidatorNodeNeverProposesNorVotes(t *testing.T) {
	for _, tc := range []struct {
		name      string
		validator bool
	}{{"non-validator", false}, {"validator", true}} {
		t.Run(tc.name, func(t *testing.T) {
			peers := set.NewSet[ids.NodeID](1)
			peers.Add(ids.GenerateTestNodeID())
			net := &pollStubNet{peers: peers}
			g := &networkGossiper{net: net, msgCreator: &ingressMsg{}, networkID: ids.GenerateTestID(), log: log.NewNoOpLogger()}
			g.mayPropose = func() bool { return tc.validator }
			chain, blockID := ids.GenerateTestID(), ids.GenerateTestID()
			peer := ids.GenerateTestNodeID()

			g.GossipPut(chain, g.networkID, []byte("blk"))
			g.SendPushQuery(chain, g.networkID, []byte("blk"), []ids.NodeID{peer})
			g.SendPullQuery(chain, g.networkID, blockID, []ids.NodeID{peer})
			g.BroadcastVote(chain, g.networkID, blockID, []byte("vote"))
			_ = g.SendPollResponse(chain, peer, 1, blockID)

			out := len(net.sent) + len(net.gossiped)
			if tc.validator && out != 5 {
				t.Fatalf("a validator sent %d of 5 messages", out)
			}
			if !tc.validator && out != 0 {
				t.Fatalf("a node with no stake sent %d messages", out)
			}
		})
	}
}

// TestNonValidatorAnswersNoPollAndVotesNoChits: a PushQuery/PullQuery reaching a
// node with no stake yields no Chits; the same query reaching a validator does.
func TestNonValidatorAnswersNoPollAndVotesNoChits(t *testing.T) {
	for _, validator := range []bool{false, true} {
		f := newIngressFixture(t, validator)
		for _, op := range []string{"PushQuery", "PullQuery"} {
			m := f.speakOps()[op]
			m.NodeID = f.members[0] // an honest validator polls this node
			if err := f.bh.HandleInbound(context.Background(), m); err != nil {
				t.Fatal(err)
			}
		}
		chits := len(f.bh.msgCreator.(*ingressMsg).chits)
		if validator && chits == 0 {
			t.Fatal("a validator did not answer its polls")
		}
		if !validator && chits != 0 {
			t.Fatalf("a node with no stake answered %d polls", chits)
		}
	}
}

// TestArchiveFollowsWithoutVoting: a node with no stake still receives a
// validator's block, verifies and tracks it, and serves a peer's sync request.
func TestArchiveFollowsWithoutVoting(t *testing.T) {
	f := newIngressFixture(t, false)
	m := f.speakOps()["Put"]
	m.NodeID = f.members[0]
	if err := f.bh.HandleInbound(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	_, verified, pending, _, sent := f.work()
	if verified == 0 || !pending {
		t.Fatalf("an archive did not follow a validator's block: verified=%d pending=%v", verified, pending)
	}
	if sent != 0 {
		t.Fatalf("an archive sent %d messages while following", sent)
	}
	if !f.bh.admit(f.members[0], 0, handler.GetAcceptedFrontier, nil) {
		t.Fatal("an archive refused a validator's sync request")
	}
}

// TestChitsAndFrontierReportTheFinalizedTip: a VM may advance its in-memory last
// accepted ahead of finalization (platformvm sets backend.lastAccepted before the
// commit). Chits and the frontier reply must name the finalized tip, never that block.
func TestChitsAndFrontierReportTheFinalizedTip(t *testing.T) {
	ctx := context.Background()
	vm := &countingVM{fakeInnerVM: newFakeInnerVM()}
	genesis := newFakeInner(0, ids.Empty, "genesis")
	vm.register(genesis)
	vm.lastAcc = genesis.ID()
	finalized := newFakeInner(1, genesis.ID(), "finalized")
	vm.stage(finalized)

	// A sole validator finalizes its own block inline: a real finalization, so the
	// engine's ledger names the tip rather than the test asserting one.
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
	deadline := time.Now().Add(5 * time.Second)
	for {
		if id, h, set := rt.FinalizedLedger(); set && h == 1 && id == finalized.ID() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the engine never finalized the staged block; the test would prove nothing")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// The VM's in-memory tip runs ahead of what was finalized.
	ahead := newFakeInner(2, finalized.ID(), "unfinalized")
	vm.register(ahead)
	vm.fakeInnerVM.mu.Lock()
	vm.lastAcc = ahead.ID()
	vm.fakeInnerVM.mu.Unlock()

	mc := &ingressMsg{}
	bh := &blockHandler{
		logger: log.NewNoOpLogger(), vm: vm, engine: rt, net: &pollStubNet{}, msgCreator: mc,
		chainID: ids.GenerateTestID(), networkID: ids.GenerateTestID(),
		pendingPollResponses: make(map[ids.ID][]NovaPollResponse),
	}
	peer, want := ids.GenerateTestNodeID(), finalized.ID()
	for _, m := range []handler.Message{
		{Op: handler.PushQuery, Message: finalized.Bytes()},
		{Op: handler.PullQuery, Message: want[:]},
		{Op: handler.GetAcceptedFrontier},
	} {
		m.NodeID = peer
		if err := bh.HandleInbound(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	if len(mc.chits) != 2 || len(mc.frontier) != 1 {
		t.Fatalf("expected 2 Chits and 1 frontier reply, got %d and %d", len(mc.chits), len(mc.frontier))
	}
	for _, c := range mc.chits {
		if c.acceptedID != finalized.ID() {
			t.Fatalf("Chits advertised %s as accepted, want the finalized tip %s", c.acceptedID, finalized.ID())
		}
	}
	if mc.frontier[0] != finalized.ID() {
		t.Fatalf("frontier reply named %s, want the finalized tip %s", mc.frontier[0], finalized.ID())
	}
}

// TestRequestedReplyFromANonValidatorIsAdmitted: a catch-up request this node sends
// (requestContext) is remembered, so the Ancestors reply from a non-validator archive
// that was asked is processed, and the same reply from one that was not is refused.
func TestRequestedReplyFromANonValidatorIsAdmitted(t *testing.T) {
	f := newIngressFixture(t, true)
	f.bh.pendingContext = make(map[ids.ID]contextRequest)
	archive := ids.GenerateTestNodeID()
	want := ids.GenerateTestID()
	f.bh.requestContext(context.Background(), archive, want)

	f.bh.contextRequestMu.Lock()
	req, ok := f.bh.pendingContext[want]
	f.bh.contextRequestMu.Unlock()
	if !ok {
		t.Fatal("requestContext recorded no pending request")
	}
	if !f.bh.admit(archive, req.requestID, handler.Context, []byte{0, 0, 0, 1, 0}) {
		t.Fatal("the archive's reply to our own request was refused")
	}
	if f.bh.admit(ids.GenerateTestNodeID(), req.requestID, handler.Context, []byte{0, 0, 0, 1, 0}) {
		t.Fatal("a reply to our request from a peer we never asked was admitted")
	}
}
