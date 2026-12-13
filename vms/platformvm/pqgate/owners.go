// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package pqgate

import (
	"errors"
	"time"

	"github.com/luxfi/node/upgrade"
	"github.com/luxfi/node/vms/platformvm/owner"
	lux "github.com/luxfi/utxo"
)

var (
	ErrClassicalOwner   = errors.New("pqgate: from the activation time a new owner must be post-quantum")
	ErrClassicalCreated = errors.New("pqgate: after the sunset no classical owner or output may be created")
)

// AdmitOwners is the rule for the owners a tx names in its own fields (reward,
// chain, deactivation and remaining-balance owners): a post-quantum owner is
// valid from the activation time, a classical one only before it. Nil owners
// are skipped.
func AdmitOwners(s upgrade.PQSchedule, at time.Time, owners []any) error {
	active := s.ActiveAt(at)
	for _, o := range owners {
		if o == nil {
			continue
		}
		switch pq := owner.IsPQ(o); {
		case pq && !active:
			return ErrPQNotActive
		case !pq && active:
			return ErrClassicalOwner
		}
	}
	return nil
}

// Created is what a tx brings into being that someone will own: the owners it
// names or pays out to, and the outputs it creates on this chain.
type Created struct {
	Owners []any
	Outs   []*lux.TransferableOutput
}

// AdmitCreated is the sunset rule for value and ownership: while the sunset is
// in effect (reached and not held), no tx, whatever it is signed with, creates
// a classical owner or output.
func AdmitCreated(s upgrade.PQSchedule, at time.Time, c Created, held Held) error {
	if !s.SunsetAt(at) {
		return nil
	}
	classical := false
	for _, o := range c.Owners {
		if o != nil && !owner.IsPQ(o) {
			classical = true
		}
	}
	for _, o := range c.Outs {
		if !IsPQOutput(o) {
			classical = true
		}
	}
	if !classical {
		return nil
	}
	h, err := held()
	if err != nil {
		return err
	}
	if h {
		return nil
	}
	return ErrClassicalCreated
}
