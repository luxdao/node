// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package txs

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/ids"
	"github.com/luxfi/node/vms/mldsafx"
	"github.com/luxfi/node/vms/platformvm/owner"
	"github.com/luxfi/node/vms/platformvm/signer"
	"github.com/luxfi/node/vms/platformvm/warp/message"
	lux "github.com/luxfi/utxo"
	utxomldsafx "github.com/luxfi/utxo/mldsafx"
	"github.com/luxfi/utxo/secp256k1fx"
)

func pqOwners(t *testing.T, threshold uint32, n int) *mldsafx.Owners {
	t.Helper()
	keys := make([][]byte, n)
	for i := range keys {
		keys[i] = pqKey(t)
	}
	sortKeys(keys)
	return &mldsafx.Owners{OutputOwners: mldsafx.OutputOwners{Level: mldsafx.SecLevelMLDSA65, Locktime: 9, Threshold: threshold, Addrs: keys}}
}

func sortKeys(k [][]byte) {
	for i := 1; i < len(k); i++ {
		for j := i; j > 0 && string(k[j-1]) > string(k[j]); j-- {
			k[j-1], k[j] = k[j], k[j-1]
		}
	}
}

func classicalOwners() *secp256k1fx.OutputOwners {
	return &secp256k1fx.OutputOwners{Threshold: 1, Locktime: 2, Addrs: []ids.ShortID{ids.GenerateTestShortID()}}
}

func plainBase() *lux.BaseTx {
	return &lux.BaseTx{NetworkID: 1337, BlockchainID: ids.GenerateTestID()}
}

// The owner field of a chain-owner transfer carries a PQ owner and reads back equal.
func TestPQOwnerRoundTripsInChainOwnerFields(t *testing.T) {
	require := require.New(t)
	want := pqOwners(t, 2, 3)
	tx, err := NewTransferChainOwnershipTx(plainBase(), ids.GenerateTestID(), &secp256k1fx.Input{SigIndices: []uint32{0}}, want)
	require.NoError(err)
	got := roundTrip(t, tx).(*TransferChainOwnershipTx).Owner()
	gotPQ, ok := got.(*mldsafx.Owners)
	require.True(ok)
	require.True(want.OutputOwners.Equals(&gotPQ.OutputOwners))
	require.NoError(got.Verify())
}

func TestPQOwnerRoundTripsInRewardOwnerFields(t *testing.T) {
	require := require.New(t)
	val, del := pqOwners(t, 1, 1), classicalOwners()
	tx, err := NewAddPermissionlessValidatorTx(plainBase(), Validator{}, ids.GenerateTestID(), &signer.Empty{}, nil, val, del, 0)
	require.NoError(err)
	got := roundTrip(t, tx).(*AddPermissionlessValidatorTx)
	require.IsType(&mldsafx.Owners{}, got.ValidatorRewardsOwner())
	require.IsType(&secp256k1fx.OutputOwners{}, got.DelegatorRewardsOwner())
}

// A classical owner is byte-identical to the wire before PQ owners existed.
func TestClassicalOwnerWireUnchanged(t *testing.T) {
	require := require.New(t)
	o := classicalOwners()
	blob, err := MarshalOwner(o)
	require.NoError(err)
	back, err := UnmarshalOwner(blob)
	require.NoError(err)
	require.Equal(o, back)

	th, lt, cells, err := owner.Wire(o)
	require.NoError(err)
	require.Equal(o.Threshold, th)
	require.Equal(o.Locktime, lt)
	require.Equal(o.Addrs, cells)
}

func TestPQOwnerBlobRoundTrips(t *testing.T) {
	require := require.New(t)
	o := pqOwners(t, 1, 2)
	blob, err := MarshalOwner(o)
	require.NoError(err)
	back, err := UnmarshalOwner(blob)
	require.NoError(err)
	require.True(o.OutputOwners.Equals(&back.(*mldsafx.Owners).OutputOwners))

	// A PQ owner and a classical owner never share an identity.
	cblob, err := MarshalOwner(classicalOwners())
	require.NoError(err)
	require.NotEqual(blob, cblob)
}

// A PQ owner whose cell count is not a whole number of keys parses to an owner
// that fails Verify.
func TestMalformedPQOwnerFailsVerify(t *testing.T) {
	require := require.New(t)
	cells, err := owner.PackKeys([][]byte{pqKey(t)})
	require.NoError(err)
	got := owner.Parse(1|owner.PQFlag, 0, cells[:len(cells)-1])
	require.ErrorIs(got.Verify(), utxomldsafx.ErrInvalidPubKeyLength)
}

func TestOwnerWireRefusals(t *testing.T) {
	_, _, _, err := owner.Wire(&secp256k1fx.OutputOwners{Threshold: owner.PQFlag | 1})
	require.ErrorIs(t, err, owner.ErrThreshold)
	_, _, _, err = owner.Wire(&mldsafx.Owners{OutputOwners: mldsafx.OutputOwners{Level: mldsafx.SecLevelMLDSA44}})
	require.ErrorIs(t, err, owner.ErrLevel)
	_, _, _, err = owner.Wire("not an owner")
	require.ErrorIs(t, err, owner.ErrUnsupported)
}

// The deactivation owner of a registration message rides the same flag.
func TestPChainOwnerCarriesPQOwner(t *testing.T) {
	require := require.New(t)
	o := pqOwners(t, 1, 1)
	th, _, cells, err := owner.Wire(o)
	require.NoError(err)
	po := message.PChainOwner{Threshold: th, Addresses: cells}
	got := owner.Parse(po.Threshold, 0, po.Addresses).(*mldsafx.Owners)
	require.Equal(o.Addrs, got.Addrs)
	require.NoError(got.Verify())
}

func TestPQAuthRoundTrips(t *testing.T) {
	require := require.New(t)
	for name, auth := range map[string]interface{ Verify() error }{
		"pq":        &mldsafx.Input{SigIndices: []uint32{0, 2}},
		"classical": &secp256k1fx.Input{SigIndices: []uint32{0, 2}},
	} {
		tx, err := NewTransferChainOwnershipTx(plainBase(), ids.GenerateTestID(), auth, classicalOwners())
		require.NoError(err, name)
		got := roundTrip(t, tx).(*TransferChainOwnershipTx).ChainAuth()
		require.IsType(auth, got, name)
	}
}

// An auth that already uses the flag bit cannot be built, and a list with the
// flag on only some indices is not a post-quantum auth.
func TestAuthFlagBitIsReserved(t *testing.T) {
	_, err := NewTransferChainOwnershipTx(plainBase(), ids.GenerateTestID(), &secp256k1fx.Input{SigIndices: []uint32{authPQFlag | 1}}, classicalOwners())
	require.Error(t, err)
	require.False(t, allPQAuth([]uint32{authPQFlag | 1, 2}))
	require.True(t, allPQAuth([]uint32{authPQFlag | 1, authPQFlag | 2}))
}
