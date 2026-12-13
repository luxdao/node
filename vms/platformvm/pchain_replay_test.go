// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package platformvm

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/ids"
)

// recordedStep is one block of a recorded sequence. A proposal and its decided
// option change state together, so the digest is recorded on the option.
type recordedStep struct {
	bytes  []byte
	id     ids.ID
	digest ids.ID
}

// record builds the sequence node A applies: each expired staker's proposal
// block followed by its decided option, until nothing is left to build.
func record(t *testing.T, vm *VM) []recordedStep {
	t.Helper()
	ctx := context.Background()
	var steps []recordedStep
	for round := 0; round < 8; round++ {
		blk, err := vm.BuildBlock(ctx)
		if err != nil {
			break
		}
		require.True(t, isProposal(blk), "round %d: expected a proposal block", round)
		proposalBytes, proposalID := blk.Bytes(), blk.ID()
		opt := oracleDriver(t, vm, blk)
		steps = append(steps,
			recordedStep{bytes: proposalBytes, id: proposalID, digest: ids.Empty},
			recordedStep{bytes: opt.Bytes(), id: opt.ID(), digest: stateDigest(t, vm)},
		)
	}
	return steps
}

// Proves: a block sequence recorded on one node, replayed block by block on
// an independent node from the same genesis, reproduces the same block IDs
// and the same state digest after every accepted pair, and ends with the
// same staker set and chain time.
func TestReplayOfRecordedSequenceReproducesStateRoots(t *testing.T) {
	ctx := context.Background()
	gen, _, now := expiredGenesis(t)

	a := newPVM(t, gen, now)
	steps := record(t, a)
	require.GreaterOrEqual(t, len(steps), 4, "the recording must cover several oracle rounds")

	b := newPVM(t, gen, now)
	require.Equal(t, stateDigest(t, newPVM(t, gen, now)), stateDigest(t, b), "two fresh nodes disagree on the genesis state")
	for i := 0; i < len(steps); i += 2 {
		prop, opt := steps[i], steps[i+1]
		pb, err := b.ParseBlock(ctx, prop.bytes)
		require.NoError(t, err)
		require.Equal(t, prop.id, pb.ID(), "step %d: proposal ID changed on replay", i)
		require.NoError(t, pb.Verify(ctx))
		ob, err := b.ParseBlock(ctx, opt.bytes)
		require.NoError(t, err)
		require.Equal(t, opt.id, ob.ID(), "step %d: option ID changed on replay", i+1)
		require.NoError(t, ob.Verify(ctx))
		require.NoError(t, pb.Accept(ctx))
		require.NoError(t, ob.Accept(ctx))
		require.NoError(t, b.SetPreference(ctx, ob.ID()))
		require.Equal(t, opt.digest, stateDigest(t, b), "step %d: state root diverged on replay", i+1)
	}
	require.Equal(t, currentStakers(t, a), currentStakers(t, b))
	require.Equal(t, a.state.GetTimestamp(), b.state.GetTimestamp())
}

// Proves: the encoding of the height-1 block and the state root after the
// recorded sequence do not drift between versions. Any change to the block
// wire, the reward selection, the fee state or the staker set encoding
// changes these constants; update them only with a documented migration.
func TestRecordedSequenceMatchesPinnedRoots(t *testing.T) {
	gen, _, now := expiredGenesis(t)
	vm := newPVM(t, gen, now)
	steps := record(t, vm)
	require.Equal(t, pinnedHeight1ID, steps[0].id.String(), "height-1 block ID drifted")
	require.Equal(t, pinnedFinalDigest, steps[len(steps)-1].digest.String(), "state root after the recorded sequence drifted")
}

const (
	pinnedHeight1ID   = "2QRDavWDcsZpLdWTpyTEDGZS4y7Z8vtGx3c2JsUUAsvNnQ4gt1"
	pinnedFinalDigest = "2GKwHKLorVUHohzmLmHSXrp6uXDTBo5ju836LwrXVmDnC5gmCw"
)
