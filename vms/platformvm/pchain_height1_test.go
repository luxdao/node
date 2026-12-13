// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package platformvm

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/database/memdb"
	"github.com/luxfi/ids"

	cconfig "github.com/luxfi/consensus/config"
	chainengine "github.com/luxfi/consensus/engine/chain"
	platformblock "github.com/luxfi/node/vms/platformvm/block"
	txs "github.com/luxfi/node/vms/platformvm/txs"
)

func rewardedStaker(t testing.TB, b interface{ Bytes() []byte }) ids.ID {
	t.Helper()
	blk, err := platformblock.Parse(b.Bytes())
	require.NoError(t, err)
	pb, ok := blk.(*platformblock.ProposalBlock)
	require.True(t, ok, "height 1 must be a proposal block, got %T", blk)
	rv, ok := pb.Tx().Unsigned.(*txs.RewardValidatorTx)
	require.True(t, ok, "proposal must carry a RewardValidatorTx, got %T", pb.Tx().Unsigned)
	return rv.TxID()
}

// Proves: the height-1 block built from a genesis with expired stakers is a
// ProposalBlock carrying RewardValidatorTx, and every node builds the same
// bytes and the same block ID: twice on one state, on independent fresh
// states, with different wall clocks past the expiry (the timestamp is the
// staker's end, not the clock), and after a restart over the same database.
func TestHeight1ProposalBlockIsByteIdenticalOnEveryNode(t *testing.T) {
	ctx := context.Background()
	gen, genesisTime, now := expiredGenesis(t)

	ref := newPVM(t, gen, now)
	refBlk, err := ref.BuildBlock(ctx)
	require.NoError(t, err)
	require.True(t, isProposal(refBlk), "height 1 must be a ProposalBlock, got %T", refBlk)
	require.Equal(t, uint64(1), refBlk.Height())
	parsed, err := platformblock.Parse(refBlk.Bytes())
	require.NoError(t, err)
	require.Equal(t, genesisTime.Add(24*time.Hour).Unix(), parsed.(*platformblock.ProposalBlock).Timestamp().Unix(),
		"the block timestamp is the staker end time, never the local clock")
	want := refBlk.Bytes()
	wantID := refBlk.ID()
	wantStaker := rewardedStaker(t, refBlk)

	// Twice on the same state.
	again, err := ref.BuildBlock(ctx)
	require.NoError(t, err)
	require.Equal(t, want, again.Bytes())
	require.Equal(t, wantID, again.ID())

	// Independent fresh states, different wall clocks, all past the expiry.
	for i, skew := range []time.Duration{0, time.Second, 90 * time.Hour, 24 * 365 * time.Hour} {
		vm := newPVM(t, gen, now.Add(skew))
		b, err := vm.BuildBlock(ctx)
		require.NoError(t, err, "node %d", i)
		require.Equal(t, want, b.Bytes(), "node %d built different bytes", i)
		require.Equal(t, wantID, b.ID(), "node %d built a different block ID", i)
	}

	// Restart over the same database yields the same block.
	db := memdb.New()
	first := newPVMOn(t, db, gen, now)
	require.NoError(t, first.Shutdown(ctx))
	second := newPVMOn(t, db, gen, now)
	b, err := second.BuildBlock(ctx)
	require.NoError(t, err)
	require.Equal(t, want, b.Bytes(), "restart changed the block")

	// The staker chosen does not depend on the order the genesis lists them.
	// Block bytes differ with the genesis (the parent ID), so compare the choice.
	g := genesisFromBytes(t, gen)
	for i, j := 0, len(g.Validators)-1; i < j; i, j = i+1, j-1 {
		g.Validators[i], g.Validators[j] = g.Validators[j], g.Validators[i]
	}
	rev, err := g.Bytes()
	require.NoError(t, err)
	vmRev := newPVM(t, rev, now)
	bRev, err := vmRev.BuildBlock(ctx)
	require.NoError(t, err)
	require.Equal(t, wantStaker, rewardedStaker(t, bRev), "genesis listing order changed the staker rewarded first")
}

// Proves: the VM side of the oracle contract is complete. A proposal block
// verifies, exposes two options, both verify, one decides, and the chain
// then builds past it with its time advanced to the staker end. This passes
// today; it isolates the gap to the driver.
func TestProposalBlockOptionsVerifyAndDecideWhenDriven(t *testing.T) {
	ctx := context.Background()
	gen, genesisTime, now := expiredGenesis(t)
	vm := newPVM(t, gen, now)

	blk, err := vm.BuildBlock(ctx)
	require.NoError(t, err)
	require.True(t, isProposal(blk))
	before := currentStakers(t, vm)
	oracleDriver(t, vm, blk)

	require.GreaterOrEqual(t, lastAcceptedHeight(t, vm), uint64(2))
	require.False(t, vm.state.GetTimestamp().Before(genesisTime.Add(24*time.Hour)), "chain time did not advance to the staker end")
	require.Less(t, len(currentStakers(t, vm)), len(before), "the expired staker must leave the current set under either outcome")
	next, err := vm.BuildBlock(ctx)
	require.NoError(t, err, "no block could be built after the oracle was decided")
	require.Equal(t, uint64(3), next.Height())
}

// OPEN BUG (fails on main; passes only when the oracle is driven).
//
// Proves: a single-seat consensus engine over the real P-chain VM, given a
// genesis whose first block is a ProposalBlock, reaches height >= 2 and
// advances chain time.
//
// Engineering reason it fails today: a proposal block is not final until one
// of its Commit/Abort options is verified and decided. Nothing in the
// consensus engine or the node calls Options() on a proposal block, and the
// P-chain is not wrapped by proposervm (the only caller). After the engine
// accepts the proposal, the executor backend reports no state for it
// (backend.GetState returns false for an accepted proposal with no accepted
// child), so the next build fails with "missing parent state" and the chain
// is stuck at height 1 with chain time at genesis.
func TestOpenBug_PChainReachesHeight2AfterGenesisProposalBlock(t *testing.T) {
	ctx := context.Background()
	gen, genesisTime, now := expiredGenesis(t)
	vm := newPVM(t, gen, now)

	e := chainengine.New(chainengine.WithParams(cconfig.SingleValidatorParams()))
	require.NoError(t, e.Start(ctx, true))
	t.Cleanup(func() { _ = e.Stop(context.Background()) })
	e.SetVM(vm)

	deadline := time.Now().Add(5 * time.Second)
	for lastAcceptedHeight(t, vm) < 2 && time.Now().Before(deadline) {
		require.NoError(t, e.Notify(ctx, chainengine.Message{Type: chainengine.PendingTxs}))
		time.Sleep(50 * time.Millisecond)
	}
	require.GreaterOrEqual(t, lastAcceptedHeight(t, vm), uint64(2),
		"P-chain stalled below height 2: the height-1 proposal block was accepted but no Commit/Abort option was produced, verified and decided")
	require.False(t, vm.state.GetTimestamp().Before(genesisTime.Add(24*time.Hour)), "chain time did not advance")

	assertStakersAfterOracle(t, currentStakers(t, vm))
}

// OWNER DECISION PARAMETER. Whether a genesis staker that expires at height 1
// is committed (rewarded) or aborted is not decided. Until it is, set to
// oracleOutcomeUndecided and the test asserts only the outcome-independent
// invariant (the rewarded staker is no longer current). Set it to
// oracleCommit or oracleAbort and fill in wantCurrentAfterOracle to pin the
// staker set exactly.
type oracleOutcome int

const (
	oracleOutcomeUndecided oracleOutcome = iota
	oracleCommit
	oracleAbort
)

var decidedOracleOutcome = oracleOutcomeUndecided

// wantCurrentAfterOracle returns the expected current staker count after the
// first oracle is decided, given the genesis staker count. Only consulted
// when decidedOracleOutcome is set.
func wantCurrentAfterOracle(genesisStakers int) int {
	switch decidedOracleOutcome {
	case oracleCommit, oracleAbort:
		return genesisStakers - 1
	}
	return -1
}

func assertStakersAfterOracle(t testing.TB, after map[ids.ID]struct{}) {
	t.Helper()
	if decidedOracleOutcome == oracleOutcomeUndecided {
		// Outcome-independent: the first staker to expire has left the set.
		require.Less(t, len(after), 5, "the expired staker is still current")
		return
	}
	require.Len(t, after, wantCurrentAfterOracle(5))
}
