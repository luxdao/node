// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// Package pqgate is the one rule that decides which credentials a P-chain tx
// may carry at a given P-chain time. It is a pure function: the caller passes
// the schedule, the block's time, what the tx carries, and a readiness probe.
//
//   - Before T_pq no post-quantum credential, owner or key registration is
//     valid.
//   - From T_sunset a classical credential is refused, unless the readiness
//     guard holds the sunset, or every output the tx creates is post-quantum
//     owned (a sweep: funds may always move to PQ owners). A sweep is a
//     value-moving tx (base, import, export) with at least one output, all of
//     them post-quantum; any other kind, and any tx with no outputs, is not.
package pqgate

import (
	"errors"
	"math/bits"
	"time"

	"github.com/luxfi/ids"
	"github.com/luxfi/node/upgrade"
	"github.com/luxfi/node/vms/components/verify"
	"github.com/luxfi/node/vms/mldsafx"
	"github.com/luxfi/node/vms/platformvm/stakeable"
	lux "github.com/luxfi/utxo"
	"github.com/luxfi/utxo/secp256k1fx"
)

var (
	ErrPQNotActive     = errors.New("pqgate: post-quantum credentials, owners and keys are not valid before the activation time")
	ErrClassicalSunset = errors.New("pqgate: classical credential refused after the sunset; it may only sweep to post-quantum owners")
)

// Tx is what the gate reads of a transaction.
type Tx struct {
	Creds []verify.Verifiable
	// Outs is every output the tx creates: change, stake and exported outputs.
	Outs []*lux.TransferableOutput
	// RegistersPQKey is set for a tx that registers a post-quantum key.
	RegistersPQKey bool
	// Moves is set for a tx kind that only moves value (base, import, export),
	// the only kind a classical credential may carry after the sunset.
	Moves bool
}

// Held is the readiness probe: whether the sunset must not take effect on the
// state the tx is executed against.
type Held func() (bool, error)

// Admit returns nil iff tx may carry its credentials at time at.
func Admit(s upgrade.PQSchedule, at time.Time, tx Tx, held Held) error {
	var classical, pq bool
	for _, c := range tx.Creds {
		switch c.(type) {
		case *secp256k1fx.Credential:
			classical = true
		case *mldsafx.Credential:
			pq = true
		}
	}
	allPQ := true
	for _, o := range tx.Outs {
		if !IsPQOutput(o) {
			allPQ = false
			continue
		}
		pq = true
	}
	if (pq || tx.RegistersPQKey) && !s.ActiveAt(at) {
		return ErrPQNotActive
	}
	sweep := tx.Moves && len(tx.Outs) > 0 && allPQ
	if !classical || !s.SunsetAt(at) || sweep {
		return nil
	}
	h, err := held()
	if err != nil {
		return err
	}
	if h {
		return nil
	}
	return ErrClassicalSunset
}

// IsPQOutput reports whether out is owned by ML-DSA keys.
func IsPQOutput(out *lux.TransferableOutput) bool {
	o := out.Out
	if l, ok := o.(*stakeable.LockOut); ok {
		o = l.TransferableOut
	}
	_, ok := mldsafx.Unwrap(o)
	return ok
}

// Readiness thresholds. The sunset takes every seat without a post-quantum key
// out of consensus at once, so it may fire only while what remains can still
// finalize: by stake, at least 2/3 plus a margin (43/60, about 71.7%); by
// seats, finality needs alpha = floor(2n/3)+1 distinct voters of n, so the
// seats left must exceed alpha by one.
const (
	StakeNum = 43
	StakeDen = 60
)

// Ready reports whether the validators that hold a post-quantum key are enough
// to keep finalizing alone. stake is every primary-network validator's weight;
// hasKey says whether a NodeID has a registered or genesis-bound key. It is a
// function of its arguments, so every node answers a block alike.
func Ready(stake map[ids.NodeID]uint64, hasKey func(ids.NodeID) bool) bool {
	var total, keyed, seats, keyedSeats uint64
	for id, w := range stake {
		if w == 0 {
			continue
		}
		total += w
		seats++
		if hasKey(id) {
			keyed += w
			keyedSeats++
		}
	}
	if seats == 0 {
		return false
	}
	hiL, loL := bits.Mul64(keyed, StakeDen)
	hiR, loR := bits.Mul64(total, StakeNum)
	stakeOK := hiL > hiR || (hiL == hiR && loL >= loR)
	return stakeOK && keyedSeats >= seats*2/3+2
}
