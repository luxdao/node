// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package fx

import (
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/ids"
	"github.com/luxfi/log"
	"github.com/luxfi/node/vms/mldsafx"
	"github.com/luxfi/timer/mockable"
	utxomldsafx "github.com/luxfi/utxo/mldsafx"
	"github.com/luxfi/utxo/secp256k1fx"
)

type vm struct{ clk mockable.Clock }

func (v *vm) Clock() *mockable.Clock { return &v.clk }
func (v *vm) Logger() log.Logger     { return log.NewNoOpLogger() }

type txBytes []byte

func (t txBytes) Bytes() []byte { return t }

func newMux(t *testing.T) *Mux {
	m := &Mux{}
	require.NoError(t, m.Initialize(&vm{}))
	require.NoError(t, m.Bootstrapped())
	return m
}

func TestMuxVerifiesPQTransferAgainstTheOwner(t *testing.T) {
	m := newMux(t)
	sk, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	require.NoError(t, err)
	other, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	require.NoError(t, err)
	tx := txBytes("unsigned tx")

	out := &mldsafx.Out{TransferOutput: &mldsafx.TransferOutput{
		Amt: 5, OutputOwners: mldsafx.OutputOwners{Level: mldsafx.SecLevelMLDSA65, Threshold: 1, Addrs: [][]byte{sk.PublicKey.Bytes()}}}}
	in := &mldsafx.TransferInput{Amt: 5, Input: mldsafx.Input{SigIndices: []uint32{0}}}
	ctx := []byte("lux-x-chain-utxo-v1")

	good, err := sk.SignCtx(rand.Reader, tx, ctx)
	require.NoError(t, err)
	cred, err := mldsafx.NewCredential65([][]byte{good})
	require.NoError(t, err)
	require.NoError(t, m.VerifyTransfer(tx, in, cred, out))

	bad, err := other.SignCtx(rand.Reader, tx, ctx)
	require.NoError(t, err)
	badCred, err := mldsafx.NewCredential65([][]byte{bad})
	require.NoError(t, err)
	require.ErrorIs(t, m.VerifyTransfer(tx, in, badCred, out), utxomldsafx.ErrWrongSig)
}

func TestMuxRefusesAClassicalCredentialOnAPQOutputAndTheReverse(t *testing.T) {
	m := newMux(t)
	tx := txBytes("unsigned tx")
	pqOut := &mldsafx.TransferOutput{Amt: 5, OutputOwners: mldsafx.OutputOwners{
		Level: mldsafx.SecLevelMLDSA65, Threshold: 1, Addrs: [][]byte{make([]byte, mldsafx.MLDSA65PubKeyLen)}}}
	classicalOut := &secp256k1fx.TransferOutput{Amt: 5, OutputOwners: secp256k1fx.OutputOwners{
		Threshold: 1, Addrs: []ids.ShortID{ids.GenerateTestShortID()}}}

	classicalIn := &secp256k1fx.TransferInput{Amt: 5, Input: secp256k1fx.Input{SigIndices: []uint32{0}}}
	classicalCred := &secp256k1fx.Credential{Sigs: [][65]byte{{1}}}
	pqIn := &mldsafx.TransferInput{Amt: 5, Input: mldsafx.Input{SigIndices: []uint32{0}}}
	pqCred, err := mldsafx.NewCredential65([][]byte{make([]byte, mldsafx.MLDSA65SigLen)})
	require.NoError(t, err)

	require.ErrorIs(t, m.VerifyTransfer(tx, classicalIn, classicalCred, pqOut), utxomldsafx.ErrWrongInputType)
	require.Error(t, m.VerifyTransfer(tx, pqIn, pqCred, classicalOut))
}

// A chain owned by ML-DSA keys is authorized by an ML-DSA credential at the
// owner's threshold, whichever input type carries the signature indices.
func TestMuxAuthorizesAPQOwner(t *testing.T) {
	m := newMux(t)
	a, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	require.NoError(t, err)
	b, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	require.NoError(t, err)
	stranger, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	require.NoError(t, err)
	keys := [][]byte{a.PublicKey.Bytes(), b.PublicKey.Bytes()}
	signers := []*mldsa.PrivateKey{a, b}
	if string(keys[0]) > string(keys[1]) {
		keys[0], keys[1] = keys[1], keys[0]
		signers[0], signers[1] = signers[1], signers[0]
	}
	o := &mldsafx.Owners{OutputOwners: mldsafx.OutputOwners{Level: mldsafx.SecLevelMLDSA65, Threshold: 2, Addrs: keys}}
	tx := txBytes("unsigned tx")
	ctx := []byte("lux-x-chain-utxo-v1")
	sign := func(k *mldsa.PrivateKey) []byte {
		s, err := k.SignCtx(rand.Reader, tx, ctx)
		require.NoError(t, err)
		return s
	}

	cred, err := mldsafx.NewCredential65([][]byte{sign(signers[0]), sign(signers[1])})
	require.NoError(t, err)
	for name, in := range map[string]interface{}{
		"pq input":        &mldsafx.Input{SigIndices: []uint32{0, 1}},
		"classical input": &secp256k1fx.Input{SigIndices: []uint32{0, 1}},
	} {
		require.NoError(t, m.VerifyPermission(tx, in, cred, o), name)
	}

	// below the threshold
	one, err := mldsafx.NewCredential65([][]byte{sign(signers[0])})
	require.NoError(t, err)
	require.ErrorIs(t, m.VerifyPermission(tx, &mldsafx.Input{SigIndices: []uint32{0}}, one, o), utxomldsafx.ErrTooFewSigners)

	// a key that is not an owner
	wrong, err := mldsafx.NewCredential65([][]byte{sign(signers[0]), sign(stranger)})
	require.NoError(t, err)
	require.ErrorIs(t, m.VerifyPermission(tx, &mldsafx.Input{SigIndices: []uint32{0, 1}}, wrong, o), utxomldsafx.ErrWrongSig)

	// a classical credential never satisfies a PQ owner
	require.Error(t, m.VerifyPermission(tx, &secp256k1fx.Input{SigIndices: []uint32{0}}, &secp256k1fx.Credential{Sigs: [][65]byte{{1}}}, o))
	// and a PQ credential never satisfies a classical owner
	classical := &secp256k1fx.OutputOwners{Threshold: 1, Addrs: []ids.ShortID{ids.GenerateTestShortID()}}
	require.Error(t, m.VerifyPermission(tx, &mldsafx.Input{SigIndices: []uint32{0}}, one, classical))
}

func TestMuxCreatesAnOutputInTheOwnersExtension(t *testing.T) {
	m := newMux(t)
	sk, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	require.NoError(t, err)
	pq := &mldsafx.Owners{OutputOwners: mldsafx.OutputOwners{Level: mldsafx.SecLevelMLDSA65, Threshold: 1, Addrs: [][]byte{sk.PublicKey.Bytes()}}}
	out, err := m.CreateOutput(7, pq)
	require.NoError(t, err)
	got, ok := mldsafx.Unwrap(out)
	require.True(t, ok)
	require.Equal(t, uint64(7), got.Amt)

	out, err = m.CreateOutput(7, &secp256k1fx.OutputOwners{Threshold: 1, Addrs: []ids.ShortID{ids.GenerateTestShortID()}})
	require.NoError(t, err)
	require.IsType(t, &secp256k1fx.TransferOutput{}, out)
}
