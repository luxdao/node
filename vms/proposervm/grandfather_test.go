// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package proposervm

import (
	"context"
	"crypto"
	"crypto/rand"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/ids"
	"github.com/luxfi/node/staking"
	"github.com/luxfi/node/staking/binding"
	statelessblock "github.com/luxfi/node/vms/proposervm/block"
	validators "github.com/luxfi/validators"
)

type vdrSet struct {
	validators.State
	set map[ids.NodeID]*validators.GetValidatorOutput
}

func (s *vdrSet) GetValidatorSet(context.Context, uint64, ids.ID) (map[ids.NodeID]*validators.GetValidatorOutput, error) {
	return s.set, nil
}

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
	b, err := binding.Sign(1, cert.PrivateKey.(crypto.Signer), cert.Leaf.Raw, pub, 100)
	require.NoError(t, err)
	roster, err := binding.NewRoster(1, []binding.Binding{*b})
	require.NoError(t, err)
	own, _, err := ids.NodeIDSchemeMLDSA65.DeriveMLDSA(ids.Empty, pub)
	require.NoError(t, err)

	blk, err := statelessblock.BuildMLDSA(ids.GenerateTestID(), time.Unix(1, 0), 7, statelessblock.Epoch{}, pub, []byte("inner"), ids.GenerateTestID(), key)
	require.NoError(t, err)
	require.Equal(t, own, blk.Proposer(), "the block itself only knows the key's NodeID")

	state := &vdrSet{set: map[ids.NodeID]*validators.GetValidatorOutput{}}
	vm := &VM{Config: Config{Grandfather: roster}, validatorState: state}

	got, err := vm.proposerOf(ctx, blk, 99)
	require.NoError(t, err)
	require.Equal(t, b.NodeID, got, "bound, in force")

	got, err = vm.proposerOf(ctx, blk, 100)
	require.NoError(t, err)
	require.Equal(t, own, got, "sunset")

	state.set[own] = &validators.GetValidatorOutput{NodeID: own}
	got, err = vm.proposerOf(ctx, blk, 5)
	require.NoError(t, err)
	require.Equal(t, own, got, "the key's own NodeID is a validator: migrated")

	vm.Grandfather = nil
	got, err = vm.proposerOf(ctx, blk, 5)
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
