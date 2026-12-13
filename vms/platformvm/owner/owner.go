// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// Package owner is the one wire form of an owner, classical or ML-DSA-65. An
// owner is (threshold, locktime, 20-byte cells). A post-quantum owner sets
// PQFlag in the threshold and packs each 1952-byte key into KeyCells cells, so
// a classical owner is byte-identical to the classical wire.
package owner

import (
	"errors"
	"fmt"

	"github.com/luxfi/ids"
	"github.com/luxfi/node/vms/mldsafx"
	"github.com/luxfi/node/vms/platformvm/fx"
	"github.com/luxfi/utxo/secp256k1fx"
)

const (
	// PQFlag marks a post-quantum owner in the wire threshold.
	PQFlag uint32 = 1 << 31

	// KeyCells is the number of 20-byte cells one ML-DSA-65 key occupies.
	KeyCells = 98

	cellLen = ids.ShortIDLen
)

var (
	ErrUnsupported = errors.New("owner: unsupported owner type")
	ErrThreshold   = errors.New("owner: threshold uses the post-quantum flag bit")
	ErrLevel       = errors.New("owner: only ML-DSA-65 owners are carried")
	ErrKeyLen      = errors.New("owner: key is not an ML-DSA-65 public key")
)

// IsPQ reports whether o is an ML-DSA owner.
func IsPQ(o any) bool {
	switch o.(type) {
	case *mldsafx.Owners, *mldsafx.OutputOwners:
		return true
	}
	return false
}

// Wire flattens o to its wire fields.
func Wire(o any) (threshold uint32, locktime uint64, cells []ids.ShortID, err error) {
	switch v := o.(type) {
	case *secp256k1fx.OutputOwners:
		if v == nil {
			return 0, 0, nil, ErrUnsupported
		}
		if v.Threshold&PQFlag != 0 {
			return 0, 0, nil, ErrThreshold
		}
		return v.Threshold, v.Locktime, v.Addrs, nil
	case *fx.OutputOwnersWrapper:
		return Wire(v.OutputOwners)
	case *mldsafx.Owners:
		if v == nil {
			return 0, 0, nil, ErrUnsupported
		}
		return wirePQ(&v.OutputOwners)
	case *mldsafx.OutputOwners:
		if v == nil {
			return 0, 0, nil, ErrUnsupported
		}
		return wirePQ(v)
	}
	return 0, 0, nil, fmt.Errorf("%w: %T", ErrUnsupported, o)
}

func wirePQ(o *mldsafx.OutputOwners) (uint32, uint64, []ids.ShortID, error) {
	if o.Level != mldsafx.SecLevelMLDSA65 {
		return 0, 0, nil, ErrLevel
	}
	if o.Threshold&PQFlag != 0 {
		return 0, 0, nil, ErrThreshold
	}
	cells, err := PackKeys(o.Addrs)
	if err != nil {
		return 0, 0, nil, err
	}
	return o.Threshold | PQFlag, o.Locktime, cells, nil
}

// Parse is the inverse of Wire. A malformed post-quantum owner parses to one
// whose Verify fails, so a reader never needs an error path.
func Parse(threshold uint32, locktime uint64, cells []ids.ShortID) fx.Owner {
	if threshold&PQFlag == 0 {
		return &secp256k1fx.OutputOwners{Locktime: locktime, Threshold: threshold, Addrs: cells}
	}
	return &mldsafx.Owners{OutputOwners: mldsafx.OutputOwners{
		Level:     mldsafx.SecLevelMLDSA65,
		Locktime:  locktime,
		Threshold: threshold &^ PQFlag,
		Addrs:     UnpackKeys(cells),
	}}
}

// PackKeys lays ML-DSA-65 keys out as cells, the last cell of each key zero-padded.
func PackKeys(keys [][]byte) ([]ids.ShortID, error) {
	cells := make([]ids.ShortID, 0, len(keys)*KeyCells)
	for i, k := range keys {
		if len(k) != mldsafx.MLDSA65PubKeyLen {
			return nil, fmt.Errorf("%w: key %d has %d bytes", ErrKeyLen, i, len(k))
		}
		padded := make([]byte, KeyCells*cellLen)
		copy(padded, k)
		for c := 0; c < KeyCells; c++ {
			var cell ids.ShortID
			copy(cell[:], padded[c*cellLen:])
			cells = append(cells, cell)
		}
	}
	return cells, nil
}

// UnpackKeys is the inverse of PackKeys. Trailing cells short of a whole key
// come back as one wrong-length key, which no Verify accepts.
func UnpackKeys(cells []ids.ShortID) [][]byte {
	keys := make([][]byte, 0, len(cells)/KeyCells+1)
	for i := 0; i < len(cells); i += KeyCells {
		end := min(i+KeyCells, len(cells))
		buf := make([]byte, 0, (end-i)*cellLen)
		for _, c := range cells[i:end] {
			buf = append(buf, c[:]...)
		}
		if end-i == KeyCells {
			buf = buf[:mldsafx.MLDSA65PubKeyLen]
		}
		keys = append(keys, buf)
	}
	return keys
}

// View is o seen as 20-byte addresses, for display: a post-quantum key shows as
// its hash address. It is never an authorization input.
func View(o any) (*secp256k1fx.OutputOwners, bool) {
	switch v := o.(type) {
	case *secp256k1fx.OutputOwners:
		return v, v != nil
	case *fx.OutputOwnersWrapper:
		return v.OutputOwners, v != nil && v.OutputOwners != nil
	case *mldsafx.Owners:
		if v == nil {
			return nil, false
		}
		return &secp256k1fx.OutputOwners{Locktime: v.Locktime, Threshold: v.Threshold, Addrs: v.Addresses()}, true
	}
	return nil, false
}
