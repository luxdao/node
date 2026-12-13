// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package txs

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/constants"
	"github.com/luxfi/crypto/bls/signer/localsigner"
	"github.com/luxfi/ids"
	"github.com/luxfi/node/vms/mldsafx"
	"github.com/luxfi/node/vms/platformvm/signer"
	lux "github.com/luxfi/utxo"
	"github.com/luxfi/utxo/secp256k1fx"
)

func TestRegisterAndRotatePQKeyWire(t *testing.T) {
	node := ids.GenerateTestNodeID()
	key, pop, old := make([]byte, mldsafx.MLDSA65PubKeyLen), make([]byte, mldsafx.MLDSA65SigLen), make([]byte, mldsafx.MLDSA65SigLen)
	key[0], pop[0], old[0] = 1, 2, 3

	rot, err := NewRotatePQKeyTx(spendBase(), node, key, pop, old)
	require.NoError(t, err)
	got := roundTrip(t, rot).(*RegisterPQKeyTx)
	require.Equal(t, node, got.NodeID())
	require.Equal(t, key, got.Key())
	require.Equal(t, pop, got.PoP())
	require.Equal(t, old, got.OldSig())
	require.Empty(t, got.Cert())
	require.Empty(t, got.CertSig())

	reg, err := NewRegisterPQKeyTx(spendBase(), node, key, pop, []byte{9}, []byte{8})
	require.NoError(t, err)
	got = roundTrip(t, reg).(*RegisterPQKeyTx)
	require.Empty(t, got.OldSig(), "a registration carries no authorization")
	require.Equal(t, []byte{9}, got.Cert())
	require.Equal(t, []byte{8}, got.CertSig())

	short, err := NewRotatePQKeyTx(spendBase(), node, key, pop, old[:10])
	require.NoError(t, err)
	require.ErrorIs(t, short.SyntacticVerify(nil), ErrBadPQPoPLength)
}

func TestAddPermissionlessValidatorStakeKeyWire(t *testing.T) {
	sk, err := localsigner.New()
	require.NoError(t, err)
	bls, err := signer.NewProofOfPossession(sk)
	require.NoError(t, err)
	owner := &secp256k1fx.OutputOwners{Threshold: 1, Addrs: []ids.ShortID{ids.GenerateTestShortID()}}
	outs := []*lux.TransferableOutput{{Asset: lux.Asset{ID: ids.GenerateTestID()}, Out: &secp256k1fx.TransferOutput{Amt: 5, OutputOwners: *owner}}}
	vdr := Validator{NodeID: ids.GenerateTestNodeID(), Start: 1, End: 100, Wght: 5}
	key, pop := make([]byte, mldsafx.MLDSA65PubKeyLen), make([]byte, mldsafx.MLDSA65SigLen)
	key[0], pop[0] = 1, 2

	with, err := NewAddPermissionlessValidatorTxWithKey(spendBase(), vdr, constants.PrimaryNetworkID, bls, outs, owner, owner, 100, key, pop)
	require.NoError(t, err)
	got := roundTrip(t, with).(*AddPermissionlessValidatorTx)
	require.Equal(t, key, got.StakeKey())
	require.Equal(t, pop, got.StakeKeyPoP())
	require.EqualValues(t, 100, got.DelegationShares(), "the proof does not move the fields before it")

	without, err := NewAddPermissionlessValidatorTx(spendBase(), vdr, constants.PrimaryNetworkID, bls, outs, owner, owner, 100)
	require.NoError(t, err)
	got = roundTrip(t, without).(*AddPermissionlessValidatorTx)
	require.Empty(t, got.StakeKey())
	require.Empty(t, got.StakeKeyPoP())
}
