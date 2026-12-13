// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package txs

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/node/vms/components/verify"
	"github.com/luxfi/node/vms/mldsafx"
	"github.com/luxfi/zap"
)

// pqCredsBuf hand-builds a PQ credential buffer: one entry per [slot,start,count]
// triple over the given signatures, plus slack bytes in an unreferenced list.
func pqCredsBuf(entries [][3]uint32, sigs [][]byte, slack bool) []byte {
	b := zap.NewBuilder(zap.HeaderSize + 256 + len(sigs)*pqSigLen)
	if slack {
		lb := b.StartList(1)
		lb.AddBytes([]byte{7, 7, 7, 7})
		lb.Finish()
	}
	elb := b.StartList(pqEntry)
	for _, en := range entries {
		var e [pqEntry]byte
		putU32(e[0:], en[0])
		putU32(e[4:], en[1])
		putU32(e[8:], en[2])
		elb.AddBytes(e[:])
	}
	entriesOff, _ := elb.Finish()
	slb := b.StartList(pqSigLen)
	for _, s := range sigs {
		slb.AddBytes(s)
	}
	sigOff, _ := slb.Finish()
	ob := b.StartObject(pqObjSize)
	ob.SetList(offPQEntries, entriesOff, len(entries))
	ob.SetList(offPQSigs, sigOff, len(sigs))
	ob.FinishAsRoot()
	return b.Finish()
}

// A signature no credential references is refused: it would give the same
// credentials a second TxID.
func TestPQCredBufferUnreferencedSignatureRefused(t *testing.T) {
	buf := pqCredsBuf([][3]uint32{{0, 0, 1}}, [][]byte{pqSig(1), pqSig(99)}, false)
	_, err := mergePQCreds(nil, buf)
	require.ErrorIs(t, err, errPQCredUnused)
}

// Ranges must tile the array in order: a gap (or reordering) is refused.
func TestPQCredBufferRangesMustBeContiguous(t *testing.T) {
	buf := pqCredsBuf([][3]uint32{{0, 0, 1}, {1, 2, 1}}, [][]byte{pqSig(1), pqSig(2), pqSig(3)}, false)
	_, err := mergePQCreds(nil, buf)
	require.ErrorIs(t, err, errPQCredGap)

	overlap := pqCredsBuf([][3]uint32{{0, 0, 2}, {1, 1, 1}}, [][]byte{pqSig(1), pqSig(2)}, false)
	_, err = mergePQCreds(nil, overlap)
	require.ErrorIs(t, err, errPQCredGap)
}

// Bytes outside the entries and signatures are refused: every byte of the
// buffer is priced.
func TestPQCredBufferSlackRefused(t *testing.T) {
	good := pqCredsBuf([][3]uint32{{0, 0, 1}}, [][]byte{pqSig(1)}, false)
	_, err := mergePQCreds(nil, good)
	require.NoError(t, err)

	padded := pqCredsBuf([][3]uint32{{0, 0, 1}}, [][]byte{pqSig(1)}, true)
	_, err = mergePQCreds(nil, padded)
	require.ErrorIs(t, err, errPQCredCanon)
}

// The honest encoder's output is the only accepted encoding of its credentials.
func TestPQCredBufferWriterOutputIsCanonical(t *testing.T) {
	a, err := mldsafx.NewCredential65([][]byte{pqSig(1), pqSig(2)})
	require.NoError(t, err)
	b, err := mldsafx.NewCredential65([][]byte{pqSig(3)})
	require.NoError(t, err)
	buf, err := writePQCreds([]verify.Verifiable{a, b})
	require.NoError(t, err)
	got, err := mergePQCreds(nil, buf)
	require.NoError(t, err)
	require.Equal(t, []verify.Verifiable{a, b}, got)
}

// The unsigned malleability PoC end to end: Parse refuses the padded signed tx.
func TestPQCredBufferMalleableTxRefusedAtParse(t *testing.T) {
	u, err := NewBaseTx(pqBase(t))
	require.NoError(t, err)
	classical, err := writeClassicalCreds(nil)
	require.NoError(t, err)
	mal := concat(concat(u.Bytes(), classical), pqCredsBuf([][3]uint32{{0, 0, 1}}, [][]byte{pqSig(1), pqSig(99)}, false))
	_, err = Parse(mal)
	require.ErrorIs(t, err, errPQCredUnused)
}

// Every scheme byte value that names no scheme is refused, at every output and
// input entry: the envelope fixes what was padding.
func TestEnvelopeRefusesEveryUnnamedSchemeValue(t *testing.T) {
	u, err := NewBaseTx(pqBase(t))
	require.NoError(t, err)
	orig := u.Bytes()
	var sites []int
	for i := range orig {
		b := append([]byte(nil), orig...)
		b[i] = 2
		if _, err := parseUnsigned(b); err != nil && errors.Is(err, errPQScheme) {
			sites = append(sites, i)
		}
	}
	require.Len(t, sites, 4)
	for _, i := range sites {
		for v := 2; v < 256; v++ {
			b := append([]byte(nil), orig...)
			b[i] = byte(v)
			_, err := parseUnsigned(b)
			require.ErrorIs(t, err, errPQScheme, "offset %d value %d", i, v)
		}
	}
}
