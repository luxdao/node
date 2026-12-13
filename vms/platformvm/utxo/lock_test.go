// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package utxo

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/ids"
	"github.com/luxfi/log"
	"github.com/luxfi/node/vms/components/verify"
	"github.com/luxfi/node/vms/mldsafx"
	platformfx "github.com/luxfi/node/vms/platformvm/fx"
	"github.com/luxfi/node/vms/platformvm/stakeable"
	"github.com/luxfi/timer/mockable"
	lux "github.com/luxfi/utxo"
	"github.com/luxfi/utxo/secp256k1fx"
)

type lockVM struct{ clk mockable.Clock }

func (v *lockVM) Clock() *mockable.Clock { return &v.clk }
func (v *lockVM) Logger() log.Logger     { return log.NewNoOpLogger() }

func pqLocked(amt, locktime uint64, key byte) *stakeable.LockOut {
	k := make([]byte, mldsafx.MLDSA65PubKeyLen)
	k[0] = key
	return &stakeable.LockOut{Locktime: locktime, TransferableOut: &mldsafx.Out{TransferOutput: &mldsafx.TransferOutput{
		Amt: amt, OutputOwners: mldsafx.OutputOwners{Level: mldsafx.SecLevelMLDSA65, Threshold: 1, Addrs: [][]byte{k}}}}}
}

func classicalLocked(amt, locktime uint64, addr byte) *stakeable.LockOut {
	return &stakeable.LockOut{Locktime: locktime, TransferableOut: &secp256k1fx.TransferOutput{
		Amt: amt, OutputOwners: secp256k1fx.OutputOwners{Threshold: 1, Addrs: []ids.ShortID{{addr}}}}}
}

// A post-quantum owner may re-lock classical locked funds at the same locktime,
// so stake-locked classical value can move to a PQ owner; nothing else moves
// locked value between owners.
func TestLockedValueMigratesFromClassicalToPostQuantumOnly(t *testing.T) {
	m := &platformfx.Mux{}
	require.NoError(t, m.Initialize(&lockVM{}))
	h := &handler{ctx: context.Background(), clk: &mockable.Clock{}, fx: m}
	now := time.Unix(1607133207, 0)
	h.clk.Set(now)
	lock := uint64(now.Unix()) + 1000

	asset := ids.GenerateTestID()
	ut := &dummyUnsignedTx{}
	ut.SetBytes([]byte{0})

	classicalIn := func(amt, locktime uint64) (*lux.UTXO, *lux.TransferableInput, verify.Verifiable) {
		return &lux.UTXO{Asset: lux.Asset{ID: asset}, Out: classicalLocked(amt, locktime, 1)},
			&lux.TransferableInput{Asset: lux.Asset{ID: asset}, In: &stakeable.LockIn{Locktime: locktime,
				TransferableIn: &secp256k1fx.TransferInput{Amt: amt, Input: secp256k1fx.Input{SigIndices: []uint32{0}}}}},
			&secp256k1fx.Credential{Sigs: [][65]byte{{}}}
	}
	pqIn := func(amt, locktime uint64) (*lux.UTXO, *lux.TransferableInput, verify.Verifiable) {
		cred, err := mldsafx.NewCredential65([][]byte{make([]byte, mldsafx.MLDSA65SigLen)})
		require.NoError(t, err)
		return &lux.UTXO{Asset: lux.Asset{ID: asset}, Out: pqLocked(amt, locktime, 1)},
			&lux.TransferableInput{Asset: lux.Asset{ID: asset}, In: &stakeable.LockIn{Locktime: locktime,
				TransferableIn: &mldsafx.TransferInput{Amt: amt, Input: mldsafx.Input{SigIndices: []uint32{0}}}}},
			cred
	}
	out := func(o lux.TransferableOut) *lux.TransferableOutput {
		return &lux.TransferableOutput{Asset: lux.Asset{ID: asset}, Out: o}
	}
	run := func(in func(uint64, uint64) (*lux.UTXO, *lux.TransferableInput, verify.Verifiable), amt uint64, outs ...*lux.TransferableOutput) error {
		u, i, c := in(amt, lock)
		return h.VerifySpendUTXOs(ut, []*lux.UTXO{u}, []*lux.TransferableInput{i}, outs, []verify.Verifiable{c}, map[ids.ID]uint64{})
	}

	require.NoError(t, run(classicalIn, 10, out(pqLocked(10, lock, 7))), "classical locked to PQ locked, same locktime")
	require.NoError(t, run(classicalIn, 10, out(pqLocked(4, lock, 7)), out(pqLocked(6, lock, 8))), "split across PQ owners")
	require.NoError(t, run(classicalIn, 10, out(classicalLocked(10, lock, 1))), "same classical owner re-locks")
	require.NoError(t, run(pqIn, 10, out(pqLocked(10, lock, 1))), "a PQ lock moves between PQ outputs of one owner")

	require.ErrorIs(t, run(classicalIn, 10, out(pqLocked(11, lock, 7))), ErrInsufficientLockedFunds, "more than was consumed")
	require.ErrorIs(t, run(classicalIn, 10, out(pqLocked(6, lock, 7)), out(pqLocked(6, lock, 8))), ErrInsufficientLockedFunds, "the pool is shared, not doubled")
	require.ErrorIs(t, run(classicalIn, 10, out(pqLocked(10, lock+1, 7))), ErrInsufficientLockedFunds, "a different locktime")
	require.ErrorIs(t, run(classicalIn, 10, out(classicalLocked(10, lock, 2))), ErrInsufficientLockedFunds, "classical to another classical owner")
	require.ErrorIs(t, run(pqIn, 10, out(classicalLocked(10, lock, 1))), ErrInsufficientLockedFunds, "PQ locked value never moves to a classical owner")
	require.ErrorIs(t, run(pqIn, 10, out(pqLocked(10, lock, 9))), ErrInsufficientLockedFunds, "PQ to another PQ owner while locked")
	require.ErrorIs(t, run(classicalIn, 10, out(pqLocked(6, lock, 7)), out(classicalLocked(6, lock, 1))), ErrInsufficientLockedFunds,
		"classical value re-locked classically is not also available to migrate")
}
