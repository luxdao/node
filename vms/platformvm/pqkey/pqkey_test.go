// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package pqkey

import (
	"crypto"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/ids"
	"github.com/luxfi/node/staking"
)

func mustKey(t *testing.T) *mldsa.PrivateKey {
	sk, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	require.NoError(t, err)
	return sk
}

func TestRegistrationVerifyNamesTheBrokenClause(t *testing.T) {
	c, err := staking.NewTLSCert()
	require.NoError(t, err)
	victim, err := staking.NewTLSCert()
	require.NoError(t, err)
	signer := c.PrivateKey.(crypto.Signer)
	sk := mustKey(t)

	good, err := Sign(7, signer, c.Leaf.Raw, sk)
	require.NoError(t, err)
	require.NoError(t, good.Verify())

	mut := func(f func(r *Registration)) *Registration {
		r := *good
		r.Key, r.PoP, r.CertSig = append([]byte(nil), good.Key...), append([]byte(nil), good.PoP...), append([]byte(nil), good.CertSig...)
		f(&r)
		return &r
	}
	for name, tc := range map[string]struct {
		r    *Registration
		want error
	}{
		"short key":        {mut(func(r *Registration) { r.Key = r.Key[:10] }), ErrBadKey},
		"other network":    {mut(func(r *Registration) { r.NetworkID = 8 }), ErrBadPoP},
		"other nodeID":     {mut(func(r *Registration) { r.NodeID = ids.GenerateTestNodeID() }), ErrBadPoP},
		"key without PoP":  {mut(func(r *Registration) { r.PoP = make([]byte, PoPLen) }), ErrBadPoP},
		"someone's cert":   {mut(func(r *Registration) { r.Cert = victim.Leaf.Raw }), ErrNodeIDMismatch},
		"cert sig flipped": {mut(func(r *Registration) { r.CertSig[len(r.CertSig)-1] ^= 1 }), ErrBadCertSig},
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, tc.r.Verify(), tc.want)
		})
	}

	vc, err := staking.ParseCertificate(victim.Leaf.Raw)
	require.NoError(t, err)
	victimID := ids.NodeIDFromCert(vc)

	// A different staker cannot register a key under the victim's NodeID: it
	// can sign the PoP but not the certificate signature.
	forged := mut(func(r *Registration) { r.Cert = victim.Leaf.Raw; r.NodeID = victimID })
	forged.PoP, err = Prove(sk, forged)
	require.NoError(t, err)
	require.ErrorIs(t, forged.Verify(), ErrBadCertSig)
}

type fakeRegistry map[ids.NodeID]struct {
	key    []byte
	height uint64
}

func (f fakeRegistry) PQKeyAt(n ids.NodeID, h uint64) ([]byte, bool) {
	e, ok := f[n]
	return e.key, ok && e.height <= h
}

type fakeRoster map[ids.NodeID][]byte

func (f fakeRoster) Key(n ids.NodeID) ([]byte, bool) { k, ok := f[n]; return k, ok }

func TestMergeRegistryFirstThenRoster(t *testing.T) {
	require := require.New(t)
	reg, ros, both := ids.GenerateTestNodeID(), ids.GenerateTestNodeID(), ids.GenerateTestNodeID()
	src := Merge(
		fakeRegistry{
			reg:  {[]byte("reg"), 10},
			both: {[]byte("new"), 10},
		},
		fakeRoster{ros: []byte("ros"), both: []byte("old")},
	)

	_, ok := src.PQKeyOf(reg, 9)
	require.False(ok, "not yet registered at 9")
	k, ok := src.PQKeyOf(reg, 10)
	require.True(ok)
	require.Equal([]byte("reg"), k)

	k, ok = src.PQKeyOf(ros, 0)
	require.True(ok)
	require.Equal([]byte("ros"), k)

	k, _ = src.PQKeyOf(both, 9)
	require.Equal([]byte("old"), k, "before the registration the genesis binding speaks")
	k, _ = src.PQKeyOf(both, 10)
	require.Equal([]byte("new"), k, "after it, the registration does")

	_, ok = src.PQKeyOf(ids.GenerateTestNodeID(), 100)
	require.False(ok)

	// returned keys are copies
	k, _ = src.PQKeyOf(ros, 0)
	k[0] = 'X'
	k2, _ := src.PQKeyOf(ros, 0)
	require.Equal([]byte("ros"), k2)

	_, ok = Merge(nil, nil).PQKeyOf(reg, 1)
	require.False(ok)
}
