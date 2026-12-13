// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package config

import (
	"crypto"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/go-json-experiment/json"
	"github.com/stretchr/testify/require"

	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/ids"
	"github.com/luxfi/node/config/node"
	"github.com/luxfi/node/staking"
	"github.com/luxfi/node/staking/binding"
)

// A network's profile alone decides what a staker-bindings field means. These
// tests drive the same two calls the node makes: parse at staking-config time,
// settle once the genesis profile is known.
func TestGrandfatherProfile(t *testing.T) {
	const netID = 2
	staker, err := staking.NewTLSCert()
	require.NoError(t, err)
	key, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	require.NoError(t, err)
	pub := key.PublicKey.Bytes()
	b, err := binding.Sign(netID, [32]byte{}, staker.PrivateKey.(crypto.Signer), staker.Leaf.Raw, pub, 1000)
	require.NoError(t, err)
	raw, err := json.Marshal([]binding.Binding{*b})
	require.NoError(t, err)
	roster, err := binding.NewRoster(netID, []binding.Binding{*b})
	require.NoError(t, err)
	d := roster.Digest()
	goodPin := "--" + StakingGrandfatherDigestKey + "=" + hex.EncodeToString(d[:])
	wrongPin := "--" + StakingGrandfatherDigestKey + "=" + strings.Repeat("00", 32)
	secret := fixed(&staking.KMSStakingKeys{PQBindings: string(raw)})

	run := func(t *testing.T, kms kmsKeys, strict bool, flags ...string) (*binding.Roster, error) {
		v, err := BuildViper(BuildFlagSet(), flags)
		require.NoError(t, err)
		return load(v, netID, kms, staker.Leaf, pub, strict)
	}

	t.Run("classical-compat, bindings, no pin: boots, bindings inert", func(t *testing.T) {
		r, err := run(t, secret, false)
		require.NoError(t, err)
		require.Nil(t, r, "an inert roster must bind nothing")
		_, ok := r.Bound(pub)
		require.False(t, ok)
	})
	t.Run("classical-compat, bindings, pin: boots, pin ignored", func(t *testing.T) {
		r, err := run(t, secret, false, goodPin)
		require.NoError(t, err)
		require.Nil(t, r)
	})
	t.Run("classical-compat, wrong pin: boots, pin ignored", func(t *testing.T) {
		r, err := run(t, secret, false, wrongPin)
		require.NoError(t, err)
		require.Nil(t, r)
	})
	t.Run("classical-compat, pin and no bindings: boots", func(t *testing.T) {
		r, err := run(t, nil, false, goodPin)
		require.NoError(t, err)
		require.Nil(t, r)
	})
	t.Run("classical-compat, malformed bindings: refused", func(t *testing.T) {
		_, err := run(t, fixed(&staking.KMSStakingKeys{PQBindings: "{nope"}), false)
		require.ErrorIs(t, err, errBindingsMalformed)
		// valid JSON, structurally not a binding: a key of the wrong size
		bad := *b
		bad.MLDSA = bad.MLDSA[:10]
		rawBad, err := json.Marshal([]binding.Binding{bad})
		require.NoError(t, err)
		_, err = run(t, fixed(&staking.KMSStakingKeys{PQBindings: string(rawBad)}), false)
		require.ErrorIs(t, err, binding.ErrBadKey)
	})
	t.Run("strict, bindings, no pin: refused", func(t *testing.T) {
		_, err := run(t, secret, true)
		require.ErrorIs(t, err, errBindingsUnpinned)
	})
	t.Run("strict, right pin: boots, roster enforced", func(t *testing.T) {
		r, err := run(t, secret, true, goodPin)
		require.NoError(t, err)
		require.Equal(t, 1, r.Len())
		got, ok := r.Bound(pub)
		require.True(t, ok)
		require.Equal(t, b.NodeID, got)
	})
	t.Run("strict, wrong pin: refused", func(t *testing.T) {
		_, err := run(t, secret, true, wrongPin)
		require.ErrorIs(t, err, errPinMismatch)
	})
	t.Run("strict, pin and no bindings: refused", func(t *testing.T) {
		_, err := run(t, nil, true, goodPin)
		require.ErrorIs(t, err, errPinNoBindings)
	})
}

// The profile the config layer reads is the network's own. Mainnet is strict,
// testnet pins no profile; a local network is whatever its genesis says.
func TestNetworkProfile(t *testing.T) {
	strict, err := (&node.Config{NetworkID: 1}).RequiresPQHandshake()
	require.NoError(t, err)
	require.True(t, strict, "mainnet runs strict")

	strict, err = (&node.Config{NetworkID: 2}).RequiresPQHandshake()
	require.NoError(t, err)
	require.False(t, strict, "testnet pins no profile: classical-compat")
}

// A classical-compat node keeps its certificate NodeID however many ML-DSA keys
// its secret holds; the zero value keeps the strict reading.
func TestClassicalCompatNodeID(t *testing.T) {
	staker, err := staking.NewTLSCert()
	require.NoError(t, err)
	key, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	require.NoError(t, err)
	c := node.StakingConfig{StakingTLSCert: *staker, StakingMLDSA: key, StakingMLDSAPub: key.PublicKey.Bytes()}
	cert := ids.NodeIDFromCert(&ids.Certificate{Raw: staker.Leaf.Raw, PublicKey: staker.Leaf.PublicKey})

	strictID, err := c.DeriveNodeID(ids.Empty)
	require.NoError(t, err)
	require.NotEqual(t, cert, strictID)

	c.ClassicalCompat = true
	got, err := c.DeriveNodeID(ids.Empty)
	require.NoError(t, err)
	require.Equal(t, cert, got)
}
