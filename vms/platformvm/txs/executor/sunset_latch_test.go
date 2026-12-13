// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package executor

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/luxfi/container/iterator"
	"github.com/luxfi/node/vms/components/gas"
	"github.com/luxfi/node/vms/platformvm/state"

	"github.com/luxfi/ids"
	"github.com/luxfi/node/vms/platformvm/pqgate"
)

// TestSunsetIsOneWayAcrossBlocks: a guard that was ready at a block at or
// after T_sunset stays ready for every later block, whatever the stake does.
func TestSunsetIsOneWayAcrossBlocks(t *testing.T) {
	h := newHarness(t, nil)
	nodes, stakers := stakersFor(5)
	keys := map[ids.NodeID][]byte{}
	for _, n := range nodes {
		keys[n] = []byte("k")
	}
	d := h.diff(afterEnd, stakers, keys)
	classical := func() error { return h.run(h.baseTx(h.classicalOut(), classicalCred()), d) }

	require.NoError(t, classical(), "before the first evaluation nothing has latched")
	h.settle(d, afterEnd)
	require.ErrorIs(t, classical(), pqgate.ErrClassicalSunset)

	// the keyed validators leave the set and the keys vanish: not ready now
	for k := range keys {
		delete(keys, k)
	}
	stakers[0].Weight = 1_000_000
	h.settle(d, afterEnd.Add(time.Hour))
	require.ErrorIs(t, classical(), pqgate.ErrClassicalSunset, "the latch holds once the guard flips back")

	// a sweep still passes
	require.NoError(t, h.run(h.baseTx(h.pqOut(), classicalCred()), d))
}

// TestSunsetNeverLatchesBeforeTheSunset: readiness before T_sunset latches
// nothing, so the guard is judged afresh at the first block that reaches it.
func TestSunsetNeverLatchesBeforeTheSunset(t *testing.T) {
	h := newHarness(t, nil)
	nodes, stakers := stakersFor(5)
	keys := map[ids.NodeID][]byte{}
	for _, n := range nodes {
		keys[n] = []byte("k")
	}
	d := h.diff(midway, stakers, keys)
	h.settle(d, tSunset.Add(-time.Nanosecond))
	_, latched := d.GetPQLatch()
	require.False(t, latched)
	h.settle(d, tSunset)
	_, latched = d.GetPQLatch()
	require.True(t, latched, "ready at T_sunset latches at T_sunset")
}

// TestGateTxPathMakesNoStakerScan: a tx reads the latch; the guard's scan is
// the block's, once, and never again after it latches.
func TestGateTxPathMakesNoStakerScan(t *testing.T) {
	h := newHarness(t, nil)
	nodes, stakers := stakersFor(5)
	keys := map[ids.NodeID][]byte{}
	for _, n := range nodes {
		keys[n] = []byte("k")
	}
	d := h.diff(afterEnd, stakers, keys)
	h.settle(d, afterEnd)
	require.Equal(t, 1, h.scans)
	for i := 0; i < 20; i++ {
		require.ErrorIs(t, h.run(h.baseTx(h.classicalOut(), classicalCred()), d), pqgate.ErrClassicalSunset)
	}
	h.settle(d, afterEnd)
	require.Equal(t, 1, h.scans, "no scan per tx, none once latched")

	held := h.diff(afterEnd, stakers, nil)
	before := h.scans
	for i := 0; i < 20; i++ {
		require.NoError(t, h.run(h.baseTx(h.classicalOut(), classicalCred()), held))
	}
	require.Equal(t, before, h.scans, "an unlatched tx path does not scan either")
}

// Known limitation, owner decision pending: the readiness predicate counts
// seats, so enough minimum-stake keyless seats hold the sunset open against
// validators holding nearly all the stake. The predicate is pqgate.Ready, the
// one place to change it.
func TestKnownLimitationSeatSybilHoldsSunset(t *testing.T) {
	h := newHarness(t, nil)
	keyedNodes, keyed := stakersFor(20)
	keys := map[ids.NodeID][]byte{}
	for i, n := range keyedNodes {
		keys[n] = []byte("k")
		keyed[i].Weight = 1_000_000
	}
	_, sybils := stakersFor(9)
	d := h.settle(h.diff(afterEnd, append(keyed, sybils...), keys), afterEnd)
	require.NoError(t, h.run(h.baseTx(h.classicalOut(), classicalCred()), d),
		"9 weight-1 keyless seats hold the sunset against 20M keyed weight")

	d8 := h.settle(h.diff(afterEnd, append(keyed, sybils[:8]...), keys), afterEnd)
	require.ErrorIs(t, h.run(h.baseTx(h.classicalOut(), classicalCred()), d8), pqgate.ErrClassicalSunset)
}

// TestAdvanceTimeToEvaluatesTheGuardOnce: the block's time advance is where the
// guard runs; a mempool preview of the same advance does not run it.
func TestAdvanceTimeToEvaluatesTheGuardOnce(t *testing.T) {
	h := newHarness(t, nil)
	nodes, stakers := stakersFor(5)
	keys := map[ids.NodeID][]byte{}
	for _, n := range nodes {
		keys[n] = []byte("k")
	}
	newParent := func() *state.MockChain {
		var latch *uint64
		p := state.NewMockChain(h.ctrl)
		p.EXPECT().GetTimestamp().Return(midway).AnyTimes()
		p.EXPECT().GetFeeState().Return(gas.State{}).AnyTimes()
		p.EXPECT().GetL1ValidatorExcess().Return(gas.Gas(0)).AnyTimes()
		p.EXPECT().GetAccruedFees().Return(uint64(0)).AnyTimes()
		p.EXPECT().NumActiveL1Validators().Return(0).AnyTimes()
		p.EXPECT().GetPendingStakerIterator().DoAndReturn(func() (iterator.Iterator[*state.Staker], error) {
			return iterator.FromSlice[*state.Staker](), nil
		}).AnyTimes()
		p.EXPECT().GetCurrentStakerIterator().DoAndReturn(func() (iterator.Iterator[*state.Staker], error) {
			return iterator.FromSlice(stakers...), nil
		}).AnyTimes()
		p.EXPECT().GetExpiryIterator().DoAndReturn(func() (iterator.Iterator[state.ExpiryEntry], error) {
			return iterator.FromSlice[state.ExpiryEntry](), nil
		}).AnyTimes()
		p.EXPECT().GetActiveL1ValidatorsIterator().DoAndReturn(func() (iterator.Iterator[state.L1Validator], error) {
			return iterator.FromSlice[state.L1Validator](), nil
		}).AnyTimes()
		p.EXPECT().GetPQKey(gomock.Any()).DoAndReturn(func(id ids.NodeID) ([]byte, bool) { k, ok := keys[id]; return k, ok }).AnyTimes()
		p.EXPECT().GetPQLatch().DoAndReturn(func() (uint64, bool) {
			if latch == nil {
				return 0, false
			}
			return *latch, true
		}).AnyTimes()
		p.EXPECT().PutPQLatch(gomock.Any()).DoAndReturn(func(at uint64) { latch = &at }).AnyTimes()
		p.EXPECT().SetTimestamp(gomock.Any()).AnyTimes()
		p.EXPECT().SetFeeState(gomock.Any()).AnyTimes()
		p.EXPECT().SetL1ValidatorExcess(gomock.Any()).AnyTimes()
		p.EXPECT().SetAccruedFees(gomock.Any()).AnyTimes()
		return p
	}

	p := newParent()
	_, err := PreviewTimeTo(h.backend, p, afterEnd)
	require.NoError(t, err)
	_, latched := p.GetPQLatch()
	require.False(t, latched, "a preview does not evaluate the guard")

	_, err = AdvanceTimeTo(h.backend, p, afterEnd)
	require.NoError(t, err)
	_, latched = p.GetPQLatch()
	require.True(t, latched, "the block's advance latches a ready guard")

	early := newParent()
	_, err = AdvanceTimeTo(h.backend, early, tSunset.Add(-time.Second))
	require.NoError(t, err)
	_, latched = early.GetPQLatch()
	require.False(t, latched, "an advance short of T_sunset latches nothing")
}
