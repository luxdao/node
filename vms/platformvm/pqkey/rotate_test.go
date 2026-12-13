// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package pqkey

import (
	"crypto"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/ids"
	"github.com/luxfi/math/set"
	"github.com/luxfi/node/staking"
	"github.com/luxfi/node/staking/binding"
)

func TestRotationVerifyNamesTheBrokenClause(t *testing.T) {
	node := ids.GenerateTestNodeID()
	k0, k1 := mustKey(t), mustKey(t)
	good, err := Rotate(7, node, k0, k1)
	require.NoError(t, err)
	old := k0.PublicKey.Bytes()

	mut := func(f func(r *Registration)) *Registration {
		r := *good
		r.PoP, r.OldSig = append([]byte(nil), good.PoP...), append([]byte(nil), good.OldSig...)
		f(&r)
		return &r
	}
	for name, tc := range map[string]struct {
		r    *Registration
		old  []byte
		want error
	}{
		"other network":           {mut(func(r *Registration) { r.NetworkID = 8 }), old, ErrBadPoP},
		"other nodeID":            {mut(func(r *Registration) { r.NodeID = ids.GenerateTestNodeID() }), old, ErrBadPoP},
		"another current key":     {good, mustKey(t).PublicKey.Bytes(), ErrBadPoP},
		"authorization missing":   {mut(func(r *Registration) { r.OldSig = nil }), old, ErrBadRotation},
		"authorization flipped":   {mut(func(r *Registration) { r.OldSig[len(r.OldSig)-1] ^= 1 }), old, ErrBadRotation},
		"replacement unsigned":    {mut(func(r *Registration) { r.PoP = make([]byte, PoPLen) }), old, ErrBadPoP},
		"short replacement":       {mut(func(r *Registration) { r.Key = r.Key[:10] }), old, ErrBadKey},
		"replaced by itself":      {mut(func(r *Registration) { r.Key = old }), old, ErrSameKey},
		"a certificate alongside": {mut(func(r *Registration) { r.Cert = []byte{1} }), old, ErrMixedBinding},
	} {
		t.Run(name, func(t *testing.T) { require.ErrorIs(t, tc.r.VerifyRotation(tc.old), tc.want) })
	}
	require.NoError(t, good.VerifyRotation(old))

	t.Run("an authorization is not a registration and a registration is not an authorization", func(t *testing.T) {
		require.ErrorIs(t, good.Verify(), ErrMixedBinding, "Verify refuses a rotation")
		// the registration PoP of k1 is no rotation PoP, nor the rotation PoP a registration PoP
		reg := &Registration{NetworkID: 7, NodeID: node, Key: k1.PublicKey.Bytes()}
		reg.PoP, err = Prove(k1, reg)
		require.NoError(t, err)
		swapped := *good
		swapped.PoP = reg.PoP
		require.ErrorIs(t, swapped.VerifyRotation(old), ErrBadPoP)
		swapped = *good
		swapped.PoP, swapped.OldSig = good.OldSig, good.PoP
		require.Error(t, swapped.VerifyRotation(old), "the two rotation signatures are not interchangeable")
	})
	t.Run("the authorization names the key it replaces", func(t *testing.T) {
		k2 := mustKey(t)
		next, err := Rotate(7, node, k1, k2)
		require.NoError(t, err)
		require.NoError(t, next.VerifyRotation(k1.PublicKey.Bytes()))
		require.ErrorIs(t, next.VerifyRotation(old), ErrBadPoP, "k1 -> k2 does not apply to k0")
		require.ErrorIs(t, good.VerifyRotation(k1.PublicKey.Bytes()), ErrSameKey, "k0 -> k1 is spent once k1 is current")
	})
	t.Run("a derived NodeID is its key's identity", func(t *testing.T) {
		d, err := Derive(7, k0)
		require.NoError(t, err)
		_, err = Rotate(7, d.NodeID, k0, k1)
		require.ErrorIs(t, err, ErrDerivedNoRotation)
	})
}

func TestStakeProofNamesTheBrokenClause(t *testing.T) {
	k := mustKey(t)
	id, _, err := ids.NodeIDSchemeMLDSA65.DeriveMLDSA(ids.Empty, k.PublicKey.Bytes())
	require.NoError(t, err)
	in := set.Of(ids.GenerateTestID(), ids.GenerateTestID())
	pop, err := ProveStake(k, 7, id, in)
	require.NoError(t, err)
	key := k.PublicKey.Bytes()

	require.NoError(t, VerifyStake(7, id, key, pop, in))
	require.NoError(t, VerifyStake(7, id, key, pop, set.Of(in.List()[1], in.List()[0])), "input order is not part of the proof")
	require.ErrorIs(t, VerifyStake(8, id, key, pop, in), ErrBadStakeProof)
	require.ErrorIs(t, VerifyStake(7, id, key, pop, set.Of(ids.GenerateTestID())), ErrBadStakeProof)
	require.ErrorIs(t, VerifyStake(7, id, key, make([]byte, PoPLen), in), ErrBadStakeProof)
	require.ErrorIs(t, VerifyStake(7, ids.GenerateTestNodeID(), key, pop, in), ErrNotDerived)
	require.ErrorIs(t, VerifyStake(7, id, key[:5], pop, in), ErrBadKey)

	// a registration PoP of the same key is not a stake proof
	reg, err := Derive(7, k)
	require.NoError(t, err)
	require.ErrorIs(t, VerifyStake(7, id, key, reg.PoP, in), ErrBadStakeProof)
}

// M2: the guard and the vote lane read one view. A binding that has lapsed is
// not a key in either, and a registered key is one in both.
func TestKeyedIsTheMergeView(t *testing.T) {
	bound, regd, none := ids.GenerateTestNodeID(), ids.GenerateTestNodeID(), ids.GenerateTestNodeID()
	sunset := time.Unix(1000, 0)
	current := currentKeys{regd: []byte("r")}
	for _, tc := range []struct {
		name string
		at   time.Time
		held bool
		want map[ids.NodeID]bool
	}{
		{"before the sunset", time.Unix(999, 0), false, map[ids.NodeID]bool{bound: true, regd: true, none: false}},
		{"lapsed", time.Unix(1000, 0), false, map[ids.NodeID]bool{bound: false, regd: true, none: false}},
		{"lapsed but held", time.Unix(1000, 0), true, map[ids.NodeID]bool{bound: true, regd: true, none: false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			roster := lapsingRoster{fakeRoster{bound: []byte("g")}, sunset, tc.held, nil}
			keyed := Keyed(current, roster, tc.at, 5)
			vote := Merge(registryOf(current), roster, func(uint64) (time.Time, error) { return tc.at, nil })
			for id, want := range tc.want {
				require.Equal(t, want, keyed(id))
				_, ok := vote.PQKeyOf(id, 5)
				require.Equal(t, ok, keyed(id), "guard and vote lane disagree")
			}
		})
	}
	require.False(t, Keyed(current, nil, time.Unix(1, 0), 0)(none))
	require.True(t, Keyed(current, nil, time.Unix(1, 0), 0)(regd), "no roster: the registry alone")
}

type currentKeys map[ids.NodeID][]byte

func (c currentKeys) GetPQKey(id ids.NodeID) ([]byte, bool) { k, ok := c[id]; return k, ok }

type registryOf currentKeys

func (r registryOf) PQKeyAt(id ids.NodeID, _ uint64) ([]byte, bool) { k, ok := r[id]; return k, ok }

// H4: a P-chain rule set that compiles in a roster digest accepts that roster
// and no other, and refuses to run without it.
func TestPinNamesTheClause(t *testing.T) {
	c, err := staking.NewTLSCert()
	require.NoError(t, err)
	k := mustKey(t)
	b, err := binding.Sign(7, [32]byte{}, c.PrivateKey.(crypto.Signer), c.Leaf.Raw, k.PublicKey.Bytes(), 1000)
	require.NoError(t, err)
	roster, err := binding.NewRoster(7, []binding.Binding{*b})
	require.NoError(t, err)
	other, err := binding.NewRoster(7, nil)
	require.NoError(t, err)
	want := roster.Digest()

	g, err := pin(want, true, roster)
	require.NoError(t, err)
	require.NotNil(t, g)
	_, err = pin(want, true, nil)
	require.ErrorIs(t, err, ErrRosterRequired)
	_, err = pin(want, true, other)
	require.ErrorIs(t, err, ErrRosterDigest)
	g, err = pin([32]byte{}, false, roster)
	require.NoError(t, err)
	require.Nil(t, g, "a network with no compiled digest has no roster, whatever the node holds")
	g, err = pin([32]byte{}, false, nil)
	require.NoError(t, err)
	require.Nil(t, g)

	_, err = Pinned(1, nil)
	require.ErrorIs(t, err, ErrRosterRequired, "mainnet needs its roster")
	_, err = Pinned(2, roster)
	require.ErrorIs(t, err, ErrRosterDigest, "testnet takes only its own")
	g, err = Pinned(1337, roster)
	require.NoError(t, err)
	require.Nil(t, g)
}
