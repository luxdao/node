// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package executor

import (
	"context"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/database"
	"github.com/luxfi/ids"
	"github.com/luxfi/log"
	"github.com/luxfi/node/vms/components/verify"
	"github.com/luxfi/node/vms/mldsafx"
	"github.com/luxfi/node/vms/platformvm/fx"
	"github.com/luxfi/node/vms/platformvm/txs"
	"github.com/luxfi/node/vms/platformvm/utxo"
	"github.com/luxfi/timer/mockable"
	lux "github.com/luxfi/utxo"
	utxomldsafx "github.com/luxfi/utxo/mldsafx"
	"github.com/luxfi/utxo/secp256k1fx"
)

type utxoSet map[ids.ID]*lux.UTXO

func (s utxoSet) GetUTXO(id ids.ID) (*lux.UTXO, error) {
	if u, ok := s[id]; ok {
		return u, nil
	}
	return nil, database.ErrNotFound
}

type fxVM struct{ clk mockable.Clock }

func (v *fxVM) Clock() *mockable.Clock { return &v.clk }
func (v *fxVM) Logger() log.Logger     { return log.NewNoOpLogger() }

// utxoSignCtx is the context the ML-DSA feature extension verifies under.
var utxoSignCtx = []byte("lux-x-chain-utxo-v1")

func TestPQSpendThroughTheRealHandler(t *testing.T) {
	asset := ids.GenerateTestID()
	mux := &fx.Mux{}
	require.NoError(t, mux.Initialize(&fxVM{}))
	require.NoError(t, mux.Bootstrapped())
	handler := utxo.NewHandler(context.Background(), &mockable.Clock{}, mux)

	owner, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	require.NoError(t, err)
	thief, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	require.NoError(t, err)

	pqUTXO := &lux.UTXO{UTXOID: lux.UTXOID{TxID: ids.GenerateTestID()}, Asset: lux.Asset{ID: asset},
		Out: &utxomldsafx.TransferOutput{Amt: 10, OutputOwners: utxomldsafx.OutputOwners{
			Level: mldsafx.SecLevelMLDSA65, Threshold: 1, Addrs: [][]byte{owner.PublicKey.Bytes()}}}}
	classicalUTXO := &lux.UTXO{UTXOID: lux.UTXOID{TxID: ids.GenerateTestID()}, Asset: lux.Asset{ID: asset},
		Out: &secp256k1fx.TransferOutput{Amt: 10, OutputOwners: secp256k1fx.OutputOwners{
			Threshold: 1, Addrs: []ids.ShortID{ids.GenerateTestShortID()}}}}
	set := utxoSet{pqUTXO.InputID(): pqUTXO, classicalUTXO.InputID(): classicalUTXO}

	pqIn := func(u *lux.UTXO) *lux.TransferableInput {
		return &lux.TransferableInput{UTXOID: u.UTXOID, Asset: u.Asset,
			In: &utxomldsafx.TransferInput{Amt: 10, Input: utxomldsafx.Input{SigIndices: []uint32{0}}}}
	}
	classicalIn := func(u *lux.UTXO) *lux.TransferableInput {
		return &lux.TransferableInput{UTXOID: u.UTXOID, Asset: u.Asset,
			In: &secp256k1fx.TransferInput{Amt: 10, Input: secp256k1fx.Input{SigIndices: []uint32{0}}}}
	}
	out := &lux.TransferableOutput{Asset: lux.Asset{ID: asset}, Out: &secp256k1fx.TransferOutput{
		Amt: 10, OutputOwners: secp256k1fx.OutputOwners{Threshold: 1, Addrs: []ids.ShortID{ids.GenerateTestShortID()}}}}

	spend := func(in *lux.TransferableInput, cred func(msg []byte) verify.Verifiable) error {
		u, err := txs.NewBaseTx(&lux.BaseTx{NetworkID: 1, Ins: []*lux.TransferableInput{in}, Outs: []*lux.TransferableOutput{out}})
		require.NoError(t, err)
		return handler.VerifySpend(u, set, u.Inputs(), u.Outputs(), []verify.Verifiable{cred(u.Bytes())}, map[ids.ID]uint64{})
	}
	signWith := func(sk *mldsa.PrivateKey) func([]byte) verify.Verifiable {
		return func(msg []byte) verify.Verifiable {
			sig, err := sk.SignCtx(rand.Reader, msg, utxoSignCtx)
			require.NoError(t, err)
			c, err := mldsafx.NewCredential65([][]byte{sig})
			require.NoError(t, err)
			return c
		}
	}
	classical := func([]byte) verify.Verifiable { return &secp256k1fx.Credential{Sigs: [][65]byte{{1}}} }

	require.NoError(t, spend(pqIn(pqUTXO), signWith(owner)), "the owner's signature spends")
	require.ErrorIs(t, spend(pqIn(pqUTXO), signWith(thief)), utxomldsafx.ErrWrongSig)
	require.ErrorIs(t, spend(classicalIn(pqUTXO), classical), utxomldsafx.ErrWrongInputType, "a classical input cannot spend a PQ output")
	require.Error(t, spend(pqIn(classicalUTXO), signWith(owner)), "a PQ input cannot spend a classical output")
}
