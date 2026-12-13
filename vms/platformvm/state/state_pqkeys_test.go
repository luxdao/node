// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package state

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/database/memdb"
	"github.com/luxfi/ids"
)

func newPQKeyState() *state {
	return &state{
		addedPQKeys:   map[ids.NodeID][]byte{},
		pqKeysDB:      memdb.New(),
		pqKeyOwnersDB: memdb.New(),
	}
}

func TestPQKeyAtIsTheKeyRegisteredByThatHeight(t *testing.T) {
	require := require.New(t)
	s := newPQKeyState()
	node, key := ids.GenerateTestNodeID(), []byte("key")

	s.PutPQKey(node, key)
	got, ok := s.GetPQKey(node)
	require.True(ok)
	require.Equal(key, got)
	_, ok = s.PQKeyAt(node, 100)
	require.False(ok, "an uncommitted registration has no height yet")

	require.NoError(s.writePQKeys(7))
	for _, tc := range []struct {
		height uint64
		want   bool
	}{{6, false}, {7, true}, {8, true}} {
		got, ok := s.PQKeyAt(node, tc.height)
		require.Equal(tc.want, ok, "height %d", tc.height)
		if ok {
			require.Equal(key, got)
		}
	}

	owner, ok := s.PQKeyNode(key)
	require.True(ok)
	require.Equal(node, owner)
	_, ok = s.PQKeyNode([]byte("other"))
	require.False(ok)
}

func TestDiffPQKeysFallThroughToTheParent(t *testing.T) {
	require := require.New(t)
	parent := newPQKeyState()
	n1, n2 := ids.GenerateTestNodeID(), ids.GenerateTestNodeID()
	parent.PutPQKey(n1, []byte("k1"))

	parentID := ids.GenerateTestID()
	d := &diff{parentID: parentID, stateVersions: stubVersions{parentID: parent}}
	d.PutPQKey(n2, []byte("k2"))

	for node, key := range map[ids.NodeID][]byte{n1: []byte("k1"), n2: []byte("k2")} {
		got, ok := d.GetPQKey(node)
		require.True(ok)
		require.Equal(key, got)
		owner, ok := d.PQKeyNode(key)
		require.True(ok)
		require.Equal(node, owner)
	}
	_, ok := parent.GetPQKey(n2)
	require.False(ok, "a diff writes nothing to its parent until applied")
}

type stubVersions map[ids.ID]Chain

func (v stubVersions) GetState(id ids.ID) (Chain, bool) { c, ok := v[id]; return c, ok }
