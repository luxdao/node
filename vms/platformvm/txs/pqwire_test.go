// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package txs

import (
	"crypto/rand"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/ids"
	"github.com/luxfi/node/vms/components/verify"
	"github.com/luxfi/node/vms/mldsafx"
	"github.com/luxfi/node/vms/platformvm/stakeable"
	lux "github.com/luxfi/utxo"
	"github.com/luxfi/utxo/secp256k1fx"
)

func pqKey(t *testing.T) []byte {
	t.Helper()
	sk, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	require.NoError(t, err)
	return sk.PublicKey.Bytes()
}

func pqBase(t *testing.T) *lux.BaseTx {
	asset := ids.GenerateTestID()
	return &lux.BaseTx{
		NetworkID:    1337,
		BlockchainID: ids.GenerateTestID(),
		Outs: []*lux.TransferableOutput{
			{Asset: lux.Asset{ID: asset}, Out: &mldsafx.Out{TransferOutput: &mldsafx.TransferOutput{
				Amt: 9, OutputOwners: mldsafx.OutputOwners{Level: mldsafx.SecLevelMLDSA65, Locktime: 3, Threshold: 1, Addrs: [][]byte{pqKey(t)}}}}},
			{Asset: lux.Asset{ID: asset}, Out: &secp256k1fx.TransferOutput{
				Amt: 5, OutputOwners: secp256k1fx.OutputOwners{Threshold: 1, Addrs: []ids.ShortID{ids.GenerateTestShortID()}}}},
		},
		Ins: []*lux.TransferableInput{
			{UTXOID: lux.UTXOID{TxID: ids.GenerateTestID()}, Asset: lux.Asset{ID: asset},
				In: &mldsafx.TransferInput{Amt: 7, Input: mldsafx.Input{SigIndices: []uint32{0}}}},
			{UTXOID: lux.UTXOID{TxID: ids.GenerateTestID(), OutputIndex: 1}, Asset: lux.Asset{ID: asset},
				In: &secp256k1fx.TransferInput{Amt: 7, Input: secp256k1fx.Input{SigIndices: []uint32{0}}}},
		},
	}
}

func pqSig(b byte) []byte {
	s := make([]byte, mldsafx.MLDSA65SigLen)
	s[0] = b
	return s
}

func TestPQOutputsAndInputsRoundTrip(t *testing.T) {
	require := require.New(t)
	base := pqBase(t)
	u, err := NewBaseTx(base)
	require.NoError(err)
	got := roundTrip(t, u).(*BaseTx)

	outs := got.Outputs()
	require.Len(outs, 2)
	pq, ok := mldsafx.Unwrap(outs[0].Out)
	require.True(ok)
	want, _ := mldsafx.Unwrap(base.Outs[0].Out)
	require.Equal(want.Addrs, pq.Addrs)
	require.Equal(uint64(9), pq.Amt)
	require.Equal(uint64(3), pq.Locktime)
	require.Equal(uint32(1), pq.Threshold)
	require.IsType(&secp256k1fx.TransferOutput{}, outs[1].Out)

	ins := got.Inputs()
	require.IsType(&mldsafx.TransferInput{}, ins[0].In)
	require.IsType(&secp256k1fx.TransferInput{}, ins[1].In)
}

func TestMixedCredentialsRoundTripInEitherOrder(t *testing.T) {
	classical := &secp256k1fx.Credential{Sigs: [][65]byte{{1}}}
	for name, order := range map[string]func(pq1, pq2 verify.Verifiable) []verify.Verifiable{
		"pq first":        func(a, b verify.Verifiable) []verify.Verifiable { return []verify.Verifiable{a, classical, b} },
		"classical first": func(a, b verify.Verifiable) []verify.Verifiable { return []verify.Verifiable{classical, a, b} },
		"classical last":  func(a, b verify.Verifiable) []verify.Verifiable { return []verify.Verifiable{a, b, classical} },
	} {
		t.Run(name, func(t *testing.T) {
			require := require.New(t)
			a, err := mldsafx.NewCredential65([][]byte{pqSig(1)})
			require.NoError(err)
			b, err := mldsafx.NewCredential65([][]byte{pqSig(2), pqSig(3)})
			require.NoError(err)
			u, err := NewBaseTx(pqBase(t))
			require.NoError(err)
			tx := &Tx{Unsigned: u, Creds: order(a, b)}
			require.NoError(tx.Initialize())
			got, err := Parse(tx.Bytes())
			require.NoError(err)
			require.Equal(tx.Creds, got.Creds)
		})
	}
}

func TestPQOnlyCredentialsHaveNoClassicalEntries(t *testing.T) {
	require := require.New(t)
	a, err := mldsafx.NewCredential65([][]byte{pqSig(1)})
	require.NoError(err)
	u, err := NewBaseTx(pqBase(t))
	require.NoError(err)
	tx := &Tx{Unsigned: u, Creds: []verify.Verifiable{a}}
	require.NoError(tx.Initialize())
	got, err := Parse(tx.Bytes())
	require.NoError(err)
	require.Equal(tx.Creds, got.Creds)
}

func TestClassicalWireIsByteIdentical(t *testing.T) {
	require := require.New(t)
	creds := []verify.Verifiable{&secp256k1fx.Credential{Sigs: [][65]byte{{7}, {8}}}}
	got, err := writeCredsBuf(creds)
	require.NoError(err)
	want, err := writeClassicalCreds(creds)
	require.NoError(err)
	require.Equal(want, got)
}

func TestPQCredentialSlotsMustBeOrderedAndInRange(t *testing.T) {
	a, err := mldsafx.NewCredential65([][]byte{pqSig(1)})
	require.NoError(t, err)
	good, err := writePQCreds([]verify.Verifiable{a})
	require.NoError(t, err)

	// One PQ credential in a one-credential tx fills slot 0; claiming
	// there is a classical credential to its left needs a second slot.
	_, err = mergePQCreds(nil, good)
	require.NoError(t, err)

	two, err := writePQCreds([]verify.Verifiable{a, a})
	require.NoError(t, err)
	_, err = mergePQCreds(nil, two)
	require.NoError(t, err)

	// Slot 1 of a 1-credential tx is out of range.
	oob, err := writePQCreds([]verify.Verifiable{&secp256k1fx.Credential{}, a})
	require.NoError(t, err)
	_, err = mergePQCreds(nil, oob)
	require.ErrorIs(t, err, errPQCredSlot)
}

func TestPQCredentialTrailingBytesRefused(t *testing.T) {
	a, err := mldsafx.NewCredential65([][]byte{pqSig(1)})
	require.NoError(t, err)
	buf, err := writePQCreds([]verify.Verifiable{a})
	require.NoError(t, err)
	_, err = mergePQCreds(nil, append(buf, 0))
	require.ErrorIs(t, err, errPQCredTrailing)
}

func TestWrongLevelCredentialRefused(t *testing.T) {
	_, err := writePQCreds([]verify.Verifiable{&mldsafx.Credential{Level: mldsafx.SecLevelMLDSA44}})
	require.ErrorIs(t, err, errPQCredLevel)
}

func TestStakeLockedPQOutputAndInputRoundTrip(t *testing.T) {
	require := require.New(t)
	asset := ids.GenerateTestID()
	pq := &mldsafx.Out{TransferOutput: &mldsafx.TransferOutput{
		Amt: 4, OutputOwners: mldsafx.OutputOwners{Level: mldsafx.SecLevelMLDSA65, Threshold: 1, Addrs: [][]byte{pqKey(t)}}}}
	base := &lux.BaseTx{
		NetworkID:    1337,
		BlockchainID: ids.GenerateTestID(),
		Outs:         []*lux.TransferableOutput{{Asset: lux.Asset{ID: asset}, Out: &stakeable.LockOut{Locktime: 5, TransferableOut: pq}}},
		Ins: []*lux.TransferableInput{{UTXOID: lux.UTXOID{TxID: ids.GenerateTestID()}, Asset: lux.Asset{ID: asset},
			In: &stakeable.LockIn{Locktime: 5, TransferableIn: &mldsafx.TransferInput{Amt: 4, Input: mldsafx.Input{SigIndices: []uint32{0}}}}}},
	}
	u, err := NewBaseTx(base)
	require.NoError(err)
	got := roundTrip(t, u).(*BaseTx)

	lo, ok := got.Outputs()[0].Out.(*stakeable.LockOut)
	require.True(ok)
	require.Equal(uint64(5), lo.Locktime)
	inner, ok := mldsafx.Unwrap(lo.TransferableOut)
	require.True(ok)
	require.Equal(pq.Addrs, inner.Addrs)

	li, ok := got.Inputs()[0].In.(*stakeable.LockIn)
	require.True(ok)
	require.Equal(uint64(5), li.Locktime)
	require.IsType(&mldsafx.TransferInput{}, li.TransferableIn)
}

// A scheme byte that names no scheme is refused when the tx is parsed, so the
// accessors never see one. Which byte is the scheme is found by trying them all.
func TestUnknownSchemeRefusedAtParse(t *testing.T) {
	u, err := NewBaseTx(pqBase(t))
	require.NoError(t, err)
	refused := 0
	for i := range u.Bytes() {
		b := append([]byte(nil), u.Bytes()...)
		b[i] = 2
		if _, err := parseUnsigned(b); errors.Is(err, errPQScheme) {
			refused++
		}
	}
	// two outputs and two inputs each have a scheme byte
	require.Equal(t, 4, refused)
}
