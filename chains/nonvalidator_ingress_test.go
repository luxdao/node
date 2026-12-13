// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// Belongs at node/chains/nonvalidator_ingress_test.go (package chains), beside
// blockhandler_connected_version_test.go. Not pushed.
package chains

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	cblock "github.com/luxfi/consensus/engine/chain/block"
	"github.com/luxfi/consensus/networking/handler"
	"github.com/luxfi/ids"
	"github.com/luxfi/log"
	"github.com/luxfi/math/set"
	"github.com/luxfi/node/mesh"
	"github.com/luxfi/node/message"
	"github.com/luxfi/node/proto/p2p"
	"github.com/luxfi/validators"
)

// tipVM is a BlockBuilder whose in-memory "last accepted" has run ahead of anything
// committed — the platformvm shape: executor backend.lastAccepted set by a proposal
// block's Accept (vms/platformvm/block/executor/acceptor.go:150) while the state's
// last accepted stays at genesis. It records every parse and every verify.
type tipVM struct {
	mu       sync.Mutex
	tip      ids.ID
	parsed   int
	verified int
}

var errNoBlock = errors.New("no block")

func (v *tipVM) BuildBlock(context.Context) (cblock.Block, error) { return nil, errNoBlock }
func (v *tipVM) GetBlock(context.Context, ids.ID) (cblock.Block, error) {
	return nil, errNoBlock
}
func (v *tipVM) ParseBlock(context.Context, []byte) (cblock.Block, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.parsed++
	return nil, errNoBlock
}
func (v *tipVM) LastAccepted(context.Context) (ids.ID, error) { return v.tip, nil }
func (v *tipVM) SetPreference(context.Context, ids.ID) error  { return nil }

// sendRecorder records every outbound message and its audience.
type sendRecorder struct {
	mesh.Network
	mu   sync.Mutex
	sent []set.Set[ids.NodeID]
}

func (s *sendRecorder) Send(_ mesh.Message, to set.Set[ids.NodeID], _ ids.ID, _ uint32) set.Set[ids.NodeID] {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, to)
	return to
}

// chitsBuilder satisfies the one builder method PushQuery uses.
type chitsBuilder struct {
	message.OutboundMsgBuilder
	chits int
	other int
}

// AcceptedFrontier is the reply to a frontier poll: it names this seat's tip.
func (c *chitsBuilder) AcceptedFrontier(ids.ID, uint32, ids.ID) (message.OutboundMessage, error) {
	c.other++
	return nil, nil
}

// GetAncestors is what PullQuery sends to ask the pusher for a block it lacks.
func (c *chitsBuilder) GetAncestors(ids.ID, uint32, time.Duration, ids.ID, p2p.EngineType) (message.OutboundMessage, error) {
	c.other++
	return nil, nil
}

func (c *chitsBuilder) Chits(ids.ID, uint32, ids.ID, ids.ID, ids.ID, uint64) (message.OutboundMessage, error) {
	c.chits++
	return nil, nil
}

// TestSeatsIgnoreNonValidatorBlocks pins: a seat never parses, verifies, votes on,
// answers with Chits for, or advertises its tip to a peer that is not in the
// validator set. Incident: the archive node (a non-validator) pushed a P-chain
// block; every seat verified it, answered Chits(acceptedID=<its block>), and kept
// the block in executor memory.
//
// Expected on v1.37.18 and v1.37.19: FAIL — PushQuery (chains/manager.go PushQuery,
// ~4778) never checks the sender against b.beacons, calls vm.ParseBlock on its
// bytes and sends Chits to it (chits==1, a message in sendRecorder.sent).
// Expected after the fix: parsed==0, chits==0, nothing sent.
func TestSeatsIgnoreNonValidatorBlocks(t *testing.T) {
	require := require.New(t)

	networkID := ids.GenerateTestID()
	seats := []ids.NodeID{ids.GenerateTestNodeID(), ids.GenerateTestNodeID(), ids.GenerateTestNodeID()}
	mgr := validators.NewManager()
	for _, id := range seats {
		require.NoError(mgr.AddStaker(networkID, id, nil, ids.GenerateTestID(), 1))
	}
	archive := ids.GenerateTestNodeID() // connected, staked nowhere

	vm := &tipVM{tip: ids.GenerateTestID()}
	net := &sendRecorder{}
	mb := &chitsBuilder{}
	bh := newBlockHandler(vm, nil, log.Noop(), nil, net, mb, ids.Empty, networkID, mgr, seats[0], true, true)

	bh.members = roster{set: mgr, networkID: networkID}
	ctx := context.Background()
	deadline := time.Now().Add(time.Second)
	_ = deadline

	block := append([]byte("ZAP\x00"), make([]byte, 64)...)
	missing := ids.GenerateTestID()
	for _, m := range []handler.Message{
		{Op: handler.PushQuery, RequestID: 1, Message: block},
		{Op: handler.Put, RequestID: 2, Message: block},
		{Op: handler.PullQuery, RequestID: 3, Message: missing[:]},
		{Op: handler.Vote, RequestID: 4, Message: missing[:]},
	} {
		m.NodeID = archive
		require.NoError(bh.HandleInbound(ctx, m))
	}

	vm.mu.Lock()
	parsed := vm.parsed
	vm.mu.Unlock()
	require.Zero(parsed, "a non-validator's block must not be parsed (and so never verified)")
	require.Zero(mb.other, "no catch-up request may be sent to a non-validator")
	require.Zero(mb.chits, "a non-validator must get no Chits: they carry this seat's accepted tip")
	net.mu.Lock()
	sent := len(net.sent)
	net.mu.Unlock()
	require.Zero(sent, "nothing may be sent to a non-validator in answer to a proposal, query or vote")

	// Serving is not voting: the archive may still ask for the frontier, but only at
	// the rate its bucket allows, and it spent that bucket on the messages above.
	require.NoError(bh.HandleInbound(ctx, handler.Message{Op: handler.GetAcceptedFrontier, NodeID: archive, RequestID: 5}))
	require.Zero(mb.other, "a peer that just spammed proposals is not served")
	require.NoError(bh.HandleInbound(ctx, handler.Message{Op: handler.GetAcceptedFrontier, NodeID: ids.GenerateTestNodeID(), RequestID: 6}))
	require.Equal(1, mb.other, "a fresh non-validator asking only to sync is served")

	// Control: a staked seat is still served.
	require.NoError(bh.HandleInbound(ctx, handler.Message{Op: handler.PushQuery, NodeID: seats[1], RequestID: 7, Message: block}))
	require.Equal(1, mb.chits, "validators must still get Chits")
}
