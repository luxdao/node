// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package proposervm

import (
	"context"
	"crypto"
	"crypto/rand"
	"github.com/luxfi/node/staking/binding/bindingtest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/ids"
	"github.com/luxfi/node/staking"
	"github.com/luxfi/node/staking/binding"
	statelessblock "github.com/luxfi/node/vms/proposervm/block"
)

// A block signed with a grandfathered staker's ML-DSA key proposes as the
// staker's certificate NodeID, at the height the windower elected from, and as
// the key's own NodeID once the binding has ended.
func TestProposerOf_Grandfathered(t *testing.T) {
	ctx := context.Background()
	cert, err := staking.NewTLSCert()
	require.NoError(t, err)
	key, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	require.NoError(t, err)
	pub := key.PublicKey.Bytes()
	b, err := binding.Sign(1, bindingtest.Genesis, cert.PrivateKey.(crypto.Signer), cert.Leaf.Raw, pub, 100)
	require.NoError(t, err)
	roster, err := binding.NewRoster(1, []binding.Binding{*b})
	require.NoError(t, err)
	require.NoError(t, roster.Pin(bindingtest.Genesis))
	held := false
	roster.Attach(bindingtest.Chain(roster, func() time.Time { return bindingtest.Unix(0) }, func() bool { return held }))
	own, _, err := ids.NodeIDSchemeMLDSA65.DeriveMLDSA(ids.Empty, pub)
	require.NoError(t, err)

	build := func(at int64) statelessblock.SignedBlock {
		blk, err := statelessblock.BuildMLDSA(ids.GenerateTestID(), time.Unix(at, 0), 7, statelessblock.Epoch{}, pub, []byte("inner"), ids.GenerateTestID(), key)
		require.NoError(t, err)
		return blk
	}
	early, late := build(99), build(100)
	require.Equal(t, own, early.Proposer(), "the block itself only knows the key's NodeID")

	vm := &VM{Config: Config{Grandfather: roster}}

	// A block is read at its own timestamp, whatever the node's clock says.
	got, err := vm.proposerOf(ctx, early, 5)
	require.NoError(t, err)
	require.Equal(t, b.NodeID, got, "bound, in force")

	got, err = vm.proposerOf(ctx, late, 5)
	require.NoError(t, err)
	require.Equal(t, own, got, "sunset, bound stake under a tenth")

	held = true
	r2, _ := binding.NewRoster(1, []binding.Binding{*b})
	require.NoError(t, r2.Pin(bindingtest.Genesis))
	r2.Attach(bindingtest.Chain(r2, func() time.Time { return bindingtest.Unix(0) }, func() bool { return held }))
	vm.Grandfather = r2
	got, err = vm.proposerOf(ctx, late, 6)
	require.NoError(t, err)
	require.Equal(t, b.NodeID, got, "past the sunset but more than a tenth of the stake is still bound")

	vm.Grandfather = nil
	got, err = vm.proposerOf(ctx, early, 5)
	require.NoError(t, err)
	require.Equal(t, own, got, "no roster, no grandfathering")
}

// An unsigned block has no proposer to resolve.
func TestProposerOf_Unsigned(t *testing.T) {
	blk, err := statelessblock.BuildUnsigned(ids.GenerateTestID(), time.Unix(1, 0), 7, statelessblock.Epoch{}, []byte("inner"))
	require.NoError(t, err)
	signed, ok := blk.(statelessblock.SignedBlock)
	require.True(t, ok)
	vm := &VM{}
	got, err := vm.proposerOf(context.Background(), signed, 5)
	require.NoError(t, err)
	require.Equal(t, ids.EmptyNodeID, got)
}
