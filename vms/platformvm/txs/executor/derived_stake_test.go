// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package executor

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/luxfi/constants"
	"github.com/luxfi/crypto/bls/signer/localsigner"
	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/database"
	"github.com/luxfi/ids"
	"github.com/luxfi/math/set"
	"github.com/luxfi/node/vms/components/verify"
	"github.com/luxfi/node/vms/platformvm/pqkey"
	"github.com/luxfi/node/vms/platformvm/signer"
	"github.com/luxfi/node/vms/platformvm/state"
	"github.com/luxfi/node/vms/platformvm/txs"
	utils "github.com/luxfi/util"
	lux "github.com/luxfi/utxo"
	"github.com/luxfi/utxo/secp256k1fx"
)

// stake builds a primary-network stake under nodeID; key/pop are the optional
// ML-DSA proof, produced by prove over the stake's own inputs.
func (h *harness) stake(nodeID ids.NodeID, key []byte, prove func(in set.Set[ids.ID]) []byte) (*txs.Tx, *txs.AddPermissionlessValidatorTx) {
	sk, err := localsigner.New()
	require.NoError(h.t, err)
	pop, err := signer.NewProofOfPossession(sk)
	require.NoError(h.t, err)
	in := h.in()
	var proof []byte
	if prove != nil {
		proof = prove(set.Of(in.InputID()))
	}
	owner := &secp256k1fx.OutputOwners{Threshold: 1, Addrs: []ids.ShortID{ids.GenerateTestShortID()}}
	stakeOut := &lux.TransferableOutput{Asset: lux.Asset{ID: h.asset}, Out: &secp256k1fx.TransferOutput{Amt: 2000, OutputOwners: *owner}}
	u, err := txs.NewAddPermissionlessValidatorTxWithKey(
		&lux.BaseTx{NetworkID: testNetwork, BlockchainID: h.chain, Ins: []*lux.TransferableInput{in}},
		txs.Validator{NodeID: nodeID, Start: uint64(midway.Unix()), End: uint64(midway.Add(48 * time.Hour).Unix()), Wght: 2000},
		constants.PrimaryNetworkID, pop, []*lux.TransferableOutput{stakeOut}, owner, owner, 20000, key, proof)
	require.NoError(h.t, err)
	tx := &txs.Tx{Unsigned: u, Creds: []verify.Verifiable{classicalCred()}}
	require.NoError(h.t, tx.Initialize())
	return tx, u
}

func (h *harness) verifyStake(roster pqkey.Granted, tx *txs.Tx, u *txs.AddPermissionlessValidatorTx, d state.Chain) error {
	h.backend.Config.Grandfather = roster
	h.backend.Config.MinValidatorStake = 1
	h.backend.Config.MaxValidatorStake = 1 << 40
	h.backend.Config.MinStakeDuration = time.Hour
	h.backend.Config.MaxStakeDuration = 365 * 24 * time.Hour
	h.backend.Bootstrapped = &utils.Atomic[bool]{}
	h.backend.Bootstrapped.Set(true)
	return verifyAddPermissionlessValidatorTx(h.backend, zeroFee{}, d, tx, u)
}

func (h *harness) emptyChain(at time.Time, nodeID ids.NodeID) *state.MockDiff {
	d := state.NewMockDiff(h.ctrl)
	d.EXPECT().GetTimestamp().Return(at).AnyTimes()
	d.EXPECT().GetCurrentValidator(gomock.Any(), nodeID).Return(nil, database.ErrNotFound).AnyTimes()
	d.EXPECT().GetPendingValidator(gomock.Any(), nodeID).Return(nil, database.ErrNotFound).AnyTimes()
	return d
}

// M4: the NodeID of every genesis key is public, so only the key's holder may
// stake it; any other NodeID is unaffected.
func TestStakeUnderAGenesisDerivedNodeIDNeedsTheKeysProof(t *testing.T) {
	h := newHarness(t, nil)
	genesis, stranger := mlKey(t), mlKey(t)
	derived := func(sk *mldsa.PrivateKey) ids.NodeID {
		id, _, err := ids.NodeIDSchemeMLDSA65.DeriveMLDSA(ids.Empty, sk.PublicKey.Bytes())
		require.NoError(t, err)
		return id
	}
	dID := derived(genesis)
	roster := squatRoster{own: set.Of(dID)}
	proof := func(sk *mldsa.PrivateKey, id ids.NodeID) func(set.Set[ids.ID]) []byte {
		return func(in set.Set[ids.ID]) []byte {
			p, err := pqkey.ProveStake(sk, testNetwork, id, in)
			require.NoError(t, err)
			return p
		}
	}

	t.Run("a squatter with no proof", func(t *testing.T) {
		tx, u := h.stake(dID, nil, nil)
		require.ErrorIs(t, h.verifyStake(roster, tx, u, h.emptyChain(midway, dID)), ErrDerivedStakeNeedsProof)
	})
	t.Run("a squatter with someone else's key", func(t *testing.T) {
		tx, u := h.stake(dID, stranger.PublicKey.Bytes(), proof(stranger, dID))
		require.ErrorIs(t, h.verifyStake(roster, tx, u, h.emptyChain(midway, dID)), pqkey.ErrNotDerived)
	})
	t.Run("a squatter replaying the owner's proof in a stake of its own funds", func(t *testing.T) {
		stolen := proof(genesis, dID)(set.Of(ids.GenerateTestID()))
		tx, u := h.stake(dID, genesis.PublicKey.Bytes(), func(set.Set[ids.ID]) []byte { return stolen })
		require.ErrorIs(t, h.verifyStake(roster, tx, u, h.emptyChain(midway, dID)), pqkey.ErrBadStakeProof)
	})
	t.Run("a proof for another network", func(t *testing.T) {
		tx, u := h.stake(dID, genesis.PublicKey.Bytes(), func(in set.Set[ids.ID]) []byte {
			p, err := pqkey.ProveStake(genesis, testNetwork+1, dID, in)
			require.NoError(t, err)
			return p
		})
		require.ErrorIs(t, h.verifyStake(roster, tx, u, h.emptyChain(midway, dID)), pqkey.ErrBadStakeProof)
	})
	t.Run("the key's holder", func(t *testing.T) {
		tx, u := h.stake(dID, genesis.PublicKey.Bytes(), proof(genesis, dID))
		require.NoError(t, h.verifyStake(roster, tx, u, h.emptyChain(midway, dID)))
	})
	t.Run("a proof before post-quantum activation", func(t *testing.T) {
		tx, u := h.stake(dID, genesis.PublicKey.Bytes(), proof(genesis, dID))
		require.ErrorIs(t, h.verifyStake(roster, tx, u, h.emptyChain(beforePQ, dID)), ErrPQKeyNotActive)
	})
	t.Run("a classical NodeID needs none", func(t *testing.T) {
		id := ids.GenerateTestNodeID()
		tx, u := h.stake(id, nil, nil)
		require.NoError(t, h.verifyStake(roster, tx, u, h.emptyChain(midway, id)))
	})
	t.Run("a derived NodeID of an unpublished key needs none", func(t *testing.T) {
		id := derived(stranger)
		tx, u := h.stake(id, nil, nil)
		require.NoError(t, h.verifyStake(roster, tx, u, h.emptyChain(midway, id)))
	})
	t.Run("no roster, no rule", func(t *testing.T) {
		tx, u := h.stake(dID, nil, nil)
		require.NoError(t, h.verifyStake(nil, tx, u, h.emptyChain(midway, dID)))
	})
	t.Run("a key with no proof is not a stake", func(t *testing.T) {
		tx, u := h.stake(dID, genesis.PublicKey.Bytes(), nil)
		require.ErrorContains(t, h.verifyStake(roster, tx, u, h.emptyChain(midway, dID)), "both set or both empty")
	})
}
