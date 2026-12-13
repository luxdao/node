// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package pqkey

import (
	"context"
	"crypto"
	"crypto/rand"
	"errors"
	"testing"
	"time"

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
func (f fakeRoster) Bound(k []byte) (ids.NodeID, bool) {
	for n, v := range f {
		if string(v) == string(k) {
			return n, true
		}
	}
	return ids.EmptyNodeID, false
}

func TestMergeRosterFirstThenRegistry(t *testing.T) {
	require := require.New(t)
	reg, ros, both := ids.GenerateTestNodeID(), ids.GenerateTestNodeID(), ids.GenerateTestNodeID()
	src := Merge(
		fakeRegistry{
			reg:  {[]byte("reg"), 10},
			both: {[]byte("new"), 10},
		},
		fakeRoster{ros: []byte("ros"), both: []byte("old")},
		nil,
	)

	_, ok := src.PQKeyOf(reg, 9)
	require.False(ok, "not yet registered at 9")
	k, ok := src.PQKeyOf(reg, 10)
	require.True(ok)
	require.Equal([]byte("reg"), k)

	k, ok = src.PQKeyOf(ros, 0)
	require.True(ok)
	require.Equal([]byte("ros"), k)

	for _, h := range []uint64{0, 9, 10, 1000} {
		k, _ = src.PQKeyOf(both, h)
		require.Equal([]byte("old"), k, "the roster key wins at every height; the registry cannot shadow it")
	}

	_, ok = src.PQKeyOf(ids.GenerateTestNodeID(), 100)
	require.False(ok)

	// returned keys are copies
	k, _ = src.PQKeyOf(ros, 0)
	k[0] = 'X'
	k2, _ := src.PQKeyOf(ros, 0)
	require.Equal([]byte("ros"), k2)

	_, ok = Merge(nil, nil, nil).PQKeyOf(reg, 1)
	require.False(ok)
}

type lapsingRoster struct {
	fakeRoster
	sunset time.Time
	held   bool
	err    error
}

func (l lapsingRoster) ResolveAt(_ context.Context, _ []byte, at time.Time, _ uint64) (ids.NodeID, bool, error) {
	return ids.EmptyNodeID, l.err == nil && (at.Before(l.sunset) || l.held), l.err
}

func TestMergeAppliesTheBindingSunset(t *testing.T) {
	require := require.New(t)
	n := ids.GenerateTestNodeID()
	sunset := time.Unix(1000, 0)
	reg := fakeRegistry{n: {[]byte("shadow"), 0}}
	at := func(h uint64) (time.Time, error) { return time.Unix(int64(h), 0), nil }
	mk := func(held bool, err error, ta TimeAt) Source {
		return Merge(reg, lapsingRoster{fakeRoster{n: []byte("ros")}, sunset, held, err}, ta)
	}

	k, ok := mk(false, nil, at).PQKeyOf(n, 999)
	require.True(ok, "before the sunset the binding stands")
	require.Equal([]byte("ros"), k)

	_, ok = mk(false, nil, at).PQKeyOf(n, 1000)
	require.False(ok, "past the sunset and not held: no key from either arm, the registry cannot shadow")

	k, ok = mk(true, nil, at).PQKeyOf(n, 1000)
	require.True(ok, "held keeps the binding")
	require.Equal([]byte("ros"), k)

	_, ok = mk(true, errors.New("no snapshot"), at).PQKeyOf(n, 1000)
	require.False(ok, "an unanswerable hold fails closed")
	_, ok = mk(true, nil, nil).PQKeyOf(n, 1)
	require.False(ok, "no clock fails closed")
}

func TestDerivedRegistrationClauses(t *testing.T) {
	c, err := staking.NewTLSCert()
	require.NoError(t, err)
	sk := mustKey(t)

	d, err := Derive(7, sk)
	require.NoError(t, err)
	require.True(t, d.Derived())
	require.NoError(t, d.Verify())

	cp := func() *Registration {
		r := *d
		r.Key, r.PoP = append([]byte(nil), d.Key...), append([]byte(nil), d.PoP...)
		return &r
	}

	mixed := cp()
	mixed.Cert, mixed.CertSig = c.Leaf.Raw, []byte{1}
	require.ErrorIs(t, mixed.Verify(), ErrMixedBinding, "cert fields on the derived path")

	other := cp()
	other.NodeID = ids.GenerateTestNodeID()
	other.PoP, err = Prove(sk, other)
	require.NoError(t, err)
	require.ErrorIs(t, other.Verify(), ErrNotDerived, "a NodeID the key does not derive, with no certificate")

	replay := cp()
	replay.NetworkID = 8
	require.ErrorIs(t, replay.Verify(), ErrBadPoP, "the proof is bound to its network")

	// A classical staker cannot claim a derived identity through the cert path:
	// its certificate hashes to a different NodeID than the key derives.
	signer := c.PrivateKey.(crypto.Signer)
	cls, err := Sign(7, signer, c.Leaf.Raw, sk)
	require.NoError(t, err)
	require.False(t, cls.Derived())
	steal := *cls
	steal.NodeID = d.NodeID
	steal.PoP, err = Prove(sk, &steal)
	require.NoError(t, err)
	require.ErrorIs(t, steal.Verify(), ErrMixedBinding, "a derived NodeID is never claimable through a certificate")

	// And a derived staker cannot be taken over with a cert-path registration.
	foreign := mustKey(t)
	takeover := &Registration{NetworkID: 7, NodeID: d.NodeID, Key: foreign.PublicKey.Bytes(), Cert: c.Leaf.Raw}
	takeover.PoP, err = Prove(foreign, takeover)
	require.NoError(t, err)
	takeover.CertSig = []byte{1}
	require.ErrorIs(t, takeover.Verify(), ErrNodeIDMismatch)
}
