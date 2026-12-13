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
		addedPQKeys:   map[ids.NodeID][][]byte{},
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

// A replaced key stops speaking for the NodeID at the replacing block, keeps its
// history below it, and stays owned for good.
func TestPQKeyRotationHistory(t *testing.T) {
	require := require.New(t)
	s := newPQKeyState()
	node, other := ids.GenerateTestNodeID(), ids.GenerateTestNodeID()
	k0, k1, k2 := []byte("k0"), []byte("k1"), []byte("k2")

	s.PutPQKey(node, k0)
	require.NoError(s.writePQKeys(5))
	s.PutPQKey(node, k1)
	require.NoError(s.writePQKeys(9))

	for _, tc := range []struct {
		height uint64
		want   []byte
	}{{4, nil}, {5, k0}, {8, k0}, {9, k1}, {100, k1}} {
		got, ok := s.PQKeyAt(node, tc.height)
		require.Equal(tc.want != nil, ok, "height %d", tc.height)
		require.Equal(tc.want, got, "height %d", tc.height)
	}
	cur, ok := s.GetPQKey(node)
	require.True(ok)
	require.Equal(k1, cur)

	for _, k := range [][]byte{k0, k1} {
		owner, ok := s.PQKeyNode(k)
		require.True(ok, "%s stays owned", k)
		require.Equal(node, owner)
	}
	_, ok = s.PQKeyAt(other, 100)
	require.False(ok, "another NodeID keeps nothing of node's history")

	// two replacements in one block: the pending key is the latest, both stay owned
	s.PutPQKey(node, k2)
	s.PutPQKey(other, []byte("o"))
	cur, _ = s.GetPQKey(node)
	require.Equal(k2, cur)
	require.NoError(s.writePQKeys(12))
	got, _ := s.PQKeyAt(node, 11)
	require.Equal(k1, got)
	got, _ = s.PQKeyAt(node, 12)
	require.Equal(k2, got)
	got, _ = s.PQKeyAt(other, 12)
	require.Equal([]byte("o"), got)
}

// A diff that replaces a key twice keeps the intermediate key owned, and applies
// both to the base in order.
func TestDiffRotatesInOrder(t *testing.T) {
	require := require.New(t)
	parent := newPQKeyState()
	node := ids.GenerateTestNodeID()
	parent.PutPQKey(node, []byte("k0"))

	parentID := ids.GenerateTestID()
	d := &diff{parentID: parentID, stateVersions: stubVersions{parentID: parent}}
	d.PutPQKey(node, []byte("k1"))
	d.PutPQKey(node, []byte("k2"))

	cur, ok := d.GetPQKey(node)
	require.True(ok)
	require.Equal([]byte("k2"), cur)
	for _, k := range []string{"k0", "k1", "k2"} {
		owner, ok := d.PQKeyNode([]byte(k))
		require.True(ok, k)
		require.Equal(node, owner)
	}

	for _, key := range d.pqKeys[node] {
		parent.PutPQKey(node, key)
	}
	require.NoError(parent.writePQKeys(3))
	got, _ := parent.PQKeyAt(node, 3)
	require.Equal([]byte("k2"), got)
	_, ok = parent.PQKeyNode([]byte("k1"))
	require.True(ok, "the intermediate key is owned in the base")
}

func TestPQKeyRecordRoundTrip(t *testing.T) {
	rs := []pqKeyRecord{{1, []byte("a")}, {2, nil}, {3, make([]byte, 1952)}}
	got, err := decodePQKeys(encodePQKeys(rs))
	require.NoError(t, err)
	require.Len(t, got, 3)
	require.Equal(t, uint64(3), got[2].height)
	require.Len(t, got[2].key, 1952)
	_, err = decodePQKeys(encodePQKeys(rs)[:10])
	require.Error(t, err)
	_, err = decodePQKeys(encodePQKeys(rs)[:14])
	require.Error(t, err)
}
