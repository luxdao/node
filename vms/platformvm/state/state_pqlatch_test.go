// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package state

import (
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/luxfi/database"
	"github.com/luxfi/database/memdb"
	"github.com/luxfi/ids"
)

func newLatchState(db database.Database) *state { return &state{singletonDB: db} }

// TestSunsetIsOneWay: once latched the sunset survives a restart, a later
// write cannot move it, and nothing can clear it.
func TestSunsetIsOneWay(t *testing.T) {
	require := require.New(t)
	db := memdb.New()
	s := newLatchState(db)

	_, ok := s.GetPQLatch()
	require.False(ok)

	s.PutPQLatch(100)
	at, ok := s.GetPQLatch()
	require.True(ok, "pending latch is visible before commit")
	require.Equal(uint64(100), at)
	s.PutPQLatch(200)
	at, _ = s.GetPQLatch()
	require.Equal(uint64(100), at, "the first latch time stands")

	require.NoError(s.writePQLatch())

	restarted := newLatchState(db)
	at, ok = restarted.GetPQLatch()
	require.True(ok, "the latch survives a restart")
	require.Equal(uint64(100), at)
	restarted.PutPQLatch(300)
	require.False(restarted.pqLatchPending, "a committed latch is not rewritten")
	at, _ = restarted.GetPQLatch()
	require.Equal(uint64(100), at)
}

// TestSunsetLatchIsPerBranch: a latch written on one fork is invisible on its
// sibling, so a reorg to the sibling discards it; a descendant sees its ancestors'.
func TestSunsetLatchIsPerBranch(t *testing.T) {
	require := require.New(t)
	parent := newLatchState(memdb.New())
	parentID := ids.GenerateTestID()
	versions := stubVersions{parentID: parent}

	a := &diff{parentID: parentID, stateVersions: versions}
	b := &diff{parentID: parentID, stateVersions: versions}
	a.PutPQLatch(50)

	_, ok := b.GetPQLatch()
	require.False(ok, "sibling fork does not see the latch")
	_, ok = parent.GetPQLatch()
	require.False(ok, "a diff writes nothing to its parent until applied")

	aID := ids.GenerateTestID()
	child := &diff{parentID: aID, stateVersions: stubVersions{aID: a}}
	at, ok := child.GetPQLatch()
	require.True(ok)
	require.Equal(uint64(50), at)
	child.PutPQLatch(60)
	at, _ = child.GetPQLatch()
	require.Equal(uint64(50), at, "a descendant cannot move an inherited latch")
}

// TestSunsetLatchAppliesToBase: accepting a diff carries its latch to the base.
func TestSunsetLatchAppliesToBase(t *testing.T) {
	ctrl := gomock.NewController(t)
	base := NewMockChain(ctrl)
	base.EXPECT().SetTimestamp(gomock.Any()).AnyTimes()
	base.EXPECT().SetFeeState(gomock.Any()).AnyTimes()
	base.EXPECT().SetL1ValidatorExcess(gomock.Any()).AnyTimes()
	base.EXPECT().SetAccruedFees(gomock.Any()).AnyTimes()
	base.EXPECT().PutPQLatch(uint64(77)).Times(1)

	at := uint64(77)
	d := &diff{pqLatch: &at, expiryDiff: newExpiryDiff(), l1ValidatorsDiff: newL1ValidatorsDiff()}
	require.NoError(t, d.Apply(base))

	none := &diff{expiryDiff: newExpiryDiff(), l1ValidatorsDiff: newL1ValidatorsDiff()}
	require.NoError(t, none.Apply(base), "a diff with no latch writes none")
}
