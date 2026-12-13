// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package fx

import (
	"errors"

	"github.com/luxfi/node/vms/mldsafx"
	"github.com/luxfi/utxo/secp256k1fx"
)

var _ Fx = (*Mux)(nil)

// Mux is the P-chain's feature extensions side by side. A transfer is verified
// by the extension that owns the UTXO; everything else (chain authorization,
// operations, output creation) stays classical.
type Mux struct {
	Classical secp256k1fx.Fx
	PQ        mldsafx.Fx
}

func (m *Mux) Initialize(vm interface{}) error {
	return errors.Join(m.Classical.Initialize(vm), m.PQ.Initialize(vm))
}

func (m *Mux) Bootstrapping() error {
	return errors.Join(m.Classical.Bootstrapping(), m.PQ.Bootstrapping())
}

func (m *Mux) Bootstrapped() error {
	return errors.Join(m.Classical.Bootstrapped(), m.PQ.Bootstrapped())
}

func (m *Mux) VerifyTransfer(tx, in, cred, utxo interface{}) error {
	if out, ok := mldsafx.Unwrap(utxo); ok {
		return m.PQ.VerifyTransfer(tx, in, cred, out)
	}
	return m.Classical.VerifyTransfer(tx, in, cred, utxo)
}

func (m *Mux) VerifyPermission(tx, in, cred, controlGroup interface{}) error {
	return m.Classical.VerifyPermission(tx, in, cred, controlGroup)
}

func (m *Mux) VerifyOperation(tx, op, cred interface{}, utxos []interface{}) error {
	return m.Classical.VerifyOperation(tx, op, cred, utxos)
}

func (m *Mux) CreateOutput(amount uint64, controlGroup interface{}) (interface{}, error) {
	return m.Classical.CreateOutput(amount, controlGroup)
}
