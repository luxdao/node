// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package fx

import (
	"errors"

	"github.com/luxfi/node/vms/mldsafx"
	"github.com/luxfi/utxo/secp256k1fx"
)

var (
	_ Fx = (*Mux)(nil)

	errWrongAuth = errors.New("fx: auth is not a signature-index input")
)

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

// VerifyPermission is checked by the extension that owns controlGroup: an
// ML-DSA owner by the PQ extension, any other by the classical one. The auth
// input carries only signature indices, so it is read as the owner's scheme.
func (m *Mux) VerifyPermission(tx, in, cred, controlGroup interface{}) error {
	if o, ok := pqOwner(controlGroup); ok {
		idx, ok := sigIndices(in)
		if !ok {
			return errWrongAuth
		}
		return m.PQ.VerifyPermission(tx, &mldsafx.Input{SigIndices: idx}, cred, o)
	}
	if idx, ok := sigIndices(in); ok {
		in = &secp256k1fx.Input{SigIndices: idx}
	}
	return m.Classical.VerifyPermission(tx, in, cred, controlGroup)
}

func (m *Mux) VerifyOperation(tx, op, cred interface{}, utxos []interface{}) error {
	return m.Classical.VerifyOperation(tx, op, cred, utxos)
}

// CreateOutput builds the output for controlGroup in the extension that owns it.
func (m *Mux) CreateOutput(amount uint64, controlGroup interface{}) (interface{}, error) {
	if o, ok := pqOwner(controlGroup); ok {
		return m.PQ.CreateOutput(amount, o)
	}
	return m.Classical.CreateOutput(amount, controlGroup)
}

func pqOwner(o interface{}) (*mldsafx.OutputOwners, bool) {
	switch v := o.(type) {
	case *mldsafx.Owners:
		return &v.OutputOwners, v != nil
	case *mldsafx.OutputOwners:
		return v, v != nil
	}
	return nil, false
}

func sigIndices(in interface{}) ([]uint32, bool) {
	switch v := in.(type) {
	case *secp256k1fx.Input:
		return v.SigIndices, v != nil
	case *mldsafx.Input:
		return v.SigIndices, v != nil
	}
	return nil, false
}
