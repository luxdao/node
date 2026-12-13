// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package txs

// Post-quantum wire. The classical wire is unchanged byte for byte; a PQ
// element rides in the same fixed-stride entries, named by a scheme byte that
// was padding:
//
//	output entry @68, input entry @92: scheme (0 secp256k1, 1 ML-DSA-65)
//
// A PQ output's owner keys are packed in the shared owner array, pqKeyChunks
// 20-byte cells per 1952-byte key. A PQ credential is carried in a second
// credential buffer after the classical one, each entry naming the credential
// slot it fills.

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/luxfi/ids"
	"github.com/luxfi/node/vms/components/verify"
	"github.com/luxfi/node/vms/mldsafx"
	"github.com/luxfi/utxo/secp256k1fx"
	"github.com/luxfi/zap"
)

const (
	schemeSecp256k1 uint8 = 0
	schemeMLDSA65   uint8 = 1

	outScheme = 68
	inScheme  = 92

	// pqKeyChunks is the number of 20-byte owner cells one ML-DSA-65 key
	// occupies: ceil(1952/20), the last cell zero-padded.
	pqKeyChunks = 98

	pqSigLen = mldsafx.MLDSA65SigLen

	pqEntry      = 12 // slot, sigStart, sigCount
	offPQEntries = 0
	offPQSigs    = 8
	pqObjSize    = 16
)

var (
	errPQScheme       = errors.New("txs: unknown owner or input scheme")
	errPQStakeLock    = errors.New("txs: a post-quantum output or input cannot be stake-locked")
	errPQOwnerShape   = errors.New("txs: post-quantum owner array is not a whole number of keys")
	errPQCredSlot     = errors.New("txs: post-quantum credential slot is out of order or out of range")
	errPQCredSigRange = errors.New("txs: post-quantum credential signature range is outside the signature array")
	errPQCredTrailing = errors.New("txs: bytes after the post-quantum credential buffer")
	errPQCredLevel    = errors.New("txs: only ML-DSA-65 credentials are carried")
	errPQCredGap      = errors.New("txs: post-quantum credential signature ranges are not contiguous")
	errPQCredUnused   = errors.New("txs: post-quantum signature array holds signatures no credential uses")
	errPQCredCanon    = errors.New("txs: post-quantum credential buffer is not canonically encoded")
)

// checkEnvelope refuses a spending envelope whose scheme bytes or PQ owner
// shapes the accessors cannot represent, so they may assume a valid wire.
func checkEnvelope(msg *zap.Message) error {
	obj := msg.Root()
	outs := obj.ListStride(offOuts, outStride)
	addrs := obj.ListStride(offOwnerAddrs, addrStride)
	for i := 0; i < outs.Len(); i++ {
		e := outs.Object(i, outStride)
		switch e.Uint8(outScheme) {
		case schemeSecp256k1:
		case schemeMLDSA65:
			if e.Uint64(outStakeLock) != 0 {
				return fmt.Errorf("%w: output %d", errPQStakeLock, i)
			}
			if c := e.Uint32(outAddrCount); c%pqKeyChunks != 0 {
				return fmt.Errorf("%w: output %d has %d cells", errPQOwnerShape, i, c)
			}
			start, count := e.Uint32(outAddrStart), e.Uint32(outAddrCount)
			if total := uint32(addrs.Len()); start > total || count > total-start {
				return fmt.Errorf("%w: output %d owner range", errPQOwnerShape, i)
			}
		default:
			return fmt.Errorf("%w: output %d scheme %d", errPQScheme, i, e.Uint8(outScheme))
		}
	}
	ins := obj.ListStride(offIns, inStride)
	for i := 0; i < ins.Len(); i++ {
		e := ins.Object(i, inStride)
		switch e.Uint8(inScheme) {
		case schemeSecp256k1:
		case schemeMLDSA65:
			if e.Uint64(inStakeLock) != 0 {
				return fmt.Errorf("%w: input %d", errPQStakeLock, i)
			}
		default:
			return fmt.Errorf("%w: input %d scheme %d", errPQScheme, i, e.Uint8(inScheme))
		}
	}
	return nil
}

// packPQKeys lays keys out as owner cells.
func packPQKeys(keys [][]byte) ([]ids.ShortID, error) {
	cells := make([]ids.ShortID, 0, len(keys)*pqKeyChunks)
	for i, k := range keys {
		if len(k) != mldsafx.MLDSA65PubKeyLen {
			return nil, fmt.Errorf("owner key %d: %d bytes, want %d", i, len(k), mldsafx.MLDSA65PubKeyLen)
		}
		padded := make([]byte, pqKeyChunks*addrStride)
		copy(padded, k)
		for c := 0; c < pqKeyChunks; c++ {
			var cell ids.ShortID
			copy(cell[:], padded[c*addrStride:])
			cells = append(cells, cell)
		}
	}
	return cells, nil
}

// unpackPQKeys is the inverse of packPQKeys.
func unpackPQKeys(cells []ids.ShortID) [][]byte {
	keys := make([][]byte, 0, len(cells)/pqKeyChunks)
	for i := 0; i+pqKeyChunks <= len(cells); i += pqKeyChunks {
		buf := make([]byte, 0, pqKeyChunks*addrStride)
		for _, c := range cells[i : i+pqKeyChunks] {
			buf = append(buf, c[:]...)
		}
		keys = append(keys, buf[:mldsafx.MLDSA65PubKeyLen])
	}
	return keys
}

// pqCredCount is the number of PQ credentials in creds.
func pqCredCount(creds []verify.Verifiable) int {
	n := 0
	for _, c := range creds {
		if _, ok := c.(*mldsafx.Credential); ok {
			n++
		}
	}
	return n
}

// writeCredsBuf encodes a signed tx's credentials: the classical buffer, then,
// only if any credential is post-quantum, the PQ buffer. A tx with no PQ
// credential is byte-identical to the classical wire.
func writeCredsBuf(creds []verify.Verifiable) ([]byte, error) {
	var classical []verify.Verifiable
	for i, c := range creds {
		switch c.(type) {
		case *secp256k1fx.Credential:
			classical = append(classical, c)
		case *mldsafx.Credential:
		default:
			return nil, fmt.Errorf("credential %d: unsupported type %T", i, c)
		}
	}
	out, err := writeClassicalCreds(classical)
	if err != nil {
		return nil, err
	}
	if len(classical) == len(creds) {
		return out, nil
	}
	pq, err := writePQCreds(creds)
	if err != nil {
		return nil, err
	}
	return concat(out, pq), nil
}

func writePQCreds(creds []verify.Verifiable) ([]byte, error) {
	b := zap.NewBuilder(zap.HeaderSize + 256 + pqCredCount(creds)*(pqEntry+pqSigLen))
	var sigs [][]byte
	elb := b.StartList(pqEntry)
	n := 0
	for slot, c := range creds {
		cred, ok := c.(*mldsafx.Credential)
		if !ok {
			continue
		}
		if cred.Level != mldsafx.SecLevelMLDSA65 {
			return nil, errPQCredLevel
		}
		if err := cred.Verify(); err != nil {
			return nil, fmt.Errorf("credential %d: %w", slot, err)
		}
		var e [pqEntry]byte
		putU32(e[0:], uint32(slot))
		putU32(e[4:], uint32(len(sigs)))
		putU32(e[8:], uint32(len(cred.Sigs)))
		elb.AddBytes(e[:])
		sigs = append(sigs, cred.Sigs...)
		n++
	}
	entriesOff, _ := elb.Finish()
	var sigOff, sigCount int
	if len(sigs) > 0 {
		slb := b.StartList(pqSigLen)
		for _, s := range sigs {
			slb.AddBytes(s)
		}
		sigOff, _ = slb.Finish()
		sigCount = len(sigs)
	}
	ob := b.StartObject(pqObjSize)
	ob.SetList(offPQEntries, entriesOff, n)
	ob.SetList(offPQSigs, sigOff, sigCount)
	ob.FinishAsRoot()
	return b.Finish(), nil
}

// parseCredsBuf decodes the credential suffix of a signed tx.
func parseCredsBuf(b []byte) ([]verify.Verifiable, error) {
	n, err := zapLen(b)
	if err != nil {
		return nil, err
	}
	classical, err := parseClassicalCreds(b[:n])
	if err != nil {
		return nil, err
	}
	if n == len(b) {
		return classical, nil
	}
	return mergePQCreds(classical, b[n:])
}

func mergePQCreds(classical []verify.Verifiable, b []byte) ([]verify.Verifiable, error) {
	n, err := zapLen(b)
	if err != nil {
		return nil, err
	}
	if n != len(b) {
		return nil, errPQCredTrailing
	}
	msg, err := zap.Parse(b)
	if err != nil {
		return nil, err
	}
	obj := msg.Root()
	entries := obj.ListStride(offPQEntries, pqEntry)
	sigArr := obj.ListStride(offPQSigs, pqSigLen)
	total := entries.Len() + len(classical)
	out := make([]verify.Verifiable, total)
	prev := -1
	var used uint32
	for i := 0; i < entries.Len(); i++ {
		e := entries.Object(i, pqEntry)
		slot, start, count := int(e.Uint32(0)), e.Uint32(4), e.Uint32(8)
		if slot <= prev || slot >= total {
			return nil, fmt.Errorf("%w: entry %d slot %d of %d", errPQCredSlot, i, slot, total)
		}
		prev = slot
		sigTotal := uint32(sigArr.Len())
		if start > sigTotal || count > sigTotal-start {
			return nil, fmt.Errorf("%w: entry %d", errPQCredSigRange, i)
		}
		if start != used {
			return nil, fmt.Errorf("%w: entry %d starts at %d, want %d", errPQCredGap, i, start, used)
		}
		used += count
		sigs := make([][]byte, count)
		for j := uint32(0); j < count; j++ {
			sigs[j] = bytes.Clone(sigArr.Object(int(start+j), pqSigLen).BytesFixedSlice(0, pqSigLen))
		}
		out[slot] = &mldsafx.Credential{Level: mldsafx.SecLevelMLDSA65, Sigs: sigs}
	}
	if used != uint32(sigArr.Len()) {
		return nil, fmt.Errorf("%w: %d of %d used", errPQCredUnused, used, sigArr.Len())
	}
	next := 0
	for i := range out {
		if out[i] != nil {
			continue
		}
		out[i] = classical[next]
		next++
	}
	// One byte string per credential set: padding and slack are refused, so
	// every byte of the buffer is a priced signature or entry.
	canon, err := writePQCreds(out)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canon, b) {
		return nil, errPQCredCanon
	}
	return out, nil
}
