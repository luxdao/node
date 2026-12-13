// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package platformvm

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/constants"
	"github.com/luxfi/database"
	"github.com/luxfi/database/memdb"
	"github.com/luxfi/ids"
	"github.com/luxfi/log"
	"github.com/luxfi/node/chains"
	"github.com/luxfi/node/upgrade"
	"github.com/luxfi/node/vms/platformvm/config"
	"github.com/luxfi/node/vms/platformvm/genesis/genesistest"
	"github.com/luxfi/node/vms/platformvm/reward"
	"github.com/luxfi/runtime"
	validators "github.com/luxfi/validators"
	"github.com/luxfi/validators/uptime"
	vmcore "github.com/luxfi/vm"
	"github.com/luxfi/vm/chain"

	platformblock "github.com/luxfi/node/vms/platformvm/block"
	blockexecutor "github.com/luxfi/node/vms/platformvm/block/executor"
	pgenesis "github.com/luxfi/node/vms/platformvm/genesis"
)

// The P-chain harness: a real VM (state.New over a memdb, the real builder and
// executor manager) with a frozen clock, so a test controls exactly which
// stakers have expired when the first block is built. Everything is in
// process; no network, no node.

type stubChains struct{ chains.Manager }

func (stubChains) QueueChainCreation(chains.ChainParameters) {}

// expiredGenesis returns genesis bytes whose every staker ends one day after
// the genesis timestamp, and the wall-clock time at which all of them have
// expired. A VM whose clock is set to that time builds an expired-staker
// block as its very first block.
func expiredGenesis(t testing.TB) (gen []byte, genesisTime, now time.Time) {
	t.Helper()
	genesisTime = genesistest.DefaultValidatorStartTime
	// Fixed node IDs: the stock ones are random per process, which would make
	// the bytes differ between runs and defeat the golden comparison.
	nodeIDs := make([]ids.NodeID, len(genesistest.DefaultFundedKeys))
	for i := range nodeIDs {
		sum := sha256.Sum256([]byte{'n', byte(i)})
		copy(nodeIDs[i][:], sum[:])
	}
	gen = genesistest.NewBytes(t, genesistest.Config{
		NodeIDs:          nodeIDs,
		ValidatorEndTime: genesisTime.Add(24 * time.Hour),
	})
	return gen, genesisTime, genesisTime.Add(48 * time.Hour)
}

func newPVMOn(t testing.TB, db database.Database, gen []byte, now time.Time) *VM {
	t.Helper()
	vm := &VM{Internal: config.Internal{
		Chains:                 stubChains{},
		Validators:             validators.NewManager(),
		UptimeLockedCalculator: uptime.NewLockedCalculator(),
		UpgradeConfig:          upgrade.GetConfig(constants.UnitTestID),
		RewardConfig: reward.Config{
			MaxConsumptionRate: 120_000,
			MinConsumptionRate: 100_000,
			MintingPeriod:      365 * 24 * time.Hour,
			SupplyCap:          720 * constants.MegaLux,
		},
		MinValidatorStake: 1,
		MaxValidatorStake: 1 << 60,
		MinStakeDuration:  time.Second,
		MaxStakeDuration:  100 * 365 * 24 * time.Hour,
		UptimePercentage:  0.8,
	}}
	vm.nodeClock.Set(now)
	require.NoError(t, vm.Initialize(context.Background(), vmcore.Init{
		Runtime: &runtime.Runtime{
			NetworkID:   constants.UnitTestID,
			ChainID:     constants.PlatformChainID,
			Log:         log.Noop(),
			UTXOAssetID: genesistest.UTXOAssetID,
		},
		DB:      db,
		Genesis: gen,
	}))
	t.Cleanup(func() { _ = vm.Shutdown(context.Background()) })
	return vm
}

func newPVM(t testing.TB, gen []byte, now time.Time) *VM {
	return newPVMOn(t, memdb.New(), gen, now)
}

// stateDigest is the P-chain's state root for these tests: a hash over chain
// time, last accepted block, supply, fee state and the ordered current staker
// set. Two nodes that applied the same blocks must produce the same digest.
func stateDigest(t testing.TB, vm *VM) ids.ID {
	t.Helper()
	h := sha256.New()
	u64 := func(v uint64) {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], v)
		h.Write(b[:])
	}
	vm.stateLock.Lock()
	defer vm.stateLock.Unlock()
	u64(uint64(vm.state.GetTimestamp().Unix()))
	la := vm.state.GetLastAccepted()
	h.Write(la[:])
	supply, err := vm.state.GetCurrentSupply(constants.PrimaryNetworkID)
	require.NoError(t, err)
	u64(supply)
	fs := vm.state.GetFeeState()
	u64(uint64(fs.Capacity))
	u64(uint64(fs.Excess))
	it, err := vm.state.GetCurrentStakerIterator()
	require.NoError(t, err)
	defer it.Release()
	for it.Next() {
		s := it.Value()
		h.Write(s.TxID[:])
		h.Write(s.NodeID[:])
		u64(s.Weight)
		u64(uint64(s.EndTime.Unix()))
		u64(s.PotentialReward)
	}
	return ids.ID(h.Sum(nil))
}

func currentStakers(t testing.TB, vm *VM) map[ids.ID]struct{} {
	t.Helper()
	vm.stateLock.Lock()
	defer vm.stateLock.Unlock()
	it, err := vm.state.GetCurrentStakerIterator()
	require.NoError(t, err)
	defer it.Release()
	out := map[ids.ID]struct{}{}
	for it.Next() {
		out[it.Value().TxID] = struct{}{}
	}
	return out
}

func lastAcceptedHeight(t testing.TB, vm *VM) uint64 {
	t.Helper()
	ctx := context.Background()
	id, err := vm.LastAccepted(ctx)
	require.NoError(t, err)
	b, err := vm.GetBlock(ctx, id)
	require.NoError(t, err)
	return b.Height()
}

func isProposal(b chain.Block) bool {
	eb, ok := b.(*blockexecutor.Block)
	if !ok {
		return false
	}
	_, ok = eb.Block.(*platformblock.ProposalBlock)
	return ok
}

// oracleDriver does what an oracle-aware consensus driver must do for a
// proposal block: verify it, accept it, then verify and decide one of its two
// options. It returns the decided option. It exists to prove the VM side of
// the contract is complete; the engine does not do this today.
func oracleDriver(t testing.TB, vm *VM, proposal chain.Block) chain.Block {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, proposal.Verify(ctx))
	require.NoError(t, vm.SetPreference(ctx, proposal.ID()))
	oracle, ok := proposal.(interface {
		Options(context.Context) ([2]chain.Block, error)
	})
	require.True(t, ok, "a proposal block must expose its options")
	opts, err := oracle.Options(ctx)
	require.NoError(t, err)
	for _, o := range opts {
		require.NoError(t, o.Verify(ctx))
	}
	require.NoError(t, proposal.Accept(ctx))
	require.NoError(t, opts[0].Accept(ctx))
	require.NoError(t, opts[1].Reject(ctx))
	require.NoError(t, vm.SetPreference(ctx, opts[0].ID()))
	return opts[0]
}

func genesisFromBytes(t testing.TB, b []byte) *pgenesis.Genesis {
	t.Helper()
	g, err := pgenesis.Parse(b)
	require.NoError(t, err)
	return g
}
