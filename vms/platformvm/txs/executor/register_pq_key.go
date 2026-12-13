// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package executor

import (
	"errors"
	"fmt"

	"github.com/luxfi/constants"
	"github.com/luxfi/ids"
	"github.com/luxfi/node/vms/platformvm/pqkey"
	"github.com/luxfi/node/vms/platformvm/txs"
	lux "github.com/luxfi/utxo"
)

var (
	ErrPQKeyNotActive      = errors.New("post-quantum keys are not active yet")
	ErrPQKeyNotAStaker     = errors.New("pq key registration: NodeID is not a current primary-network validator")
	ErrPQKeyAlreadyHeld    = errors.New("pq key registration: NodeID already has a registered key")
	ErrPQKeyAlreadyBoundTo = errors.New("pq key registration: key is, or was, registered to a NodeID")
	ErrPQCertPathClosed    = errors.New("pq key registration: after the classical sunset a key reaches a NodeID only through its own derivation or its current key")
	ErrPQKeyNotHeld        = errors.New("pq key rotation: NodeID has no registered key to replace")
	ErrPQKeyGenesisBound   = errors.New("pq key rotation: NodeID is bound by the genesis roster")
)

// RegisterPQKeyTx records the staker's ML-DSA-65 key. A key is bound to one
// NodeID for good, even once replaced. A NodeID with no key gets one by its
// certificate key (until the classical sunset) or by deriving from the key; a
// NodeID with a key replaces it only by that key's signature.
func (e *standardTxExecutor) RegisterPQKeyTx(tx *txs.RegisterPQKeyTx) error {
	if err := e.tx.SyntacticVerify(e.backend.Runtime); err != nil {
		return err
	}
	if err := lux.VerifyMemoFieldLength(tx.Memo(), true); err != nil {
		return err
	}

	fee, err := e.feeCalculator.CalculateFee(tx)
	if err != nil {
		return err
	}
	if err := e.backend.FlowChecker.VerifySpend(
		tx,
		e.state,
		tx.Inputs(),
		tx.Outputs(),
		e.tx.Creds,
		map[ids.ID]uint64{e.backend.Runtime.UTXOAssetID: fee},
	); err != nil {
		return err
	}

	reg := pqkey.Registration{
		NetworkID: e.backend.Runtime.NetworkID,
		NodeID:    tx.NodeID(),
		Key:       tx.Key(),
		PoP:       tx.PoP(),
		Cert:      tx.Cert(),
		CertSig:   tx.CertSig(),
	}
	roster := e.backend.Config.Grandfather
	oldSig := tx.OldSig()
	rotating := len(oldSig) != 0
	if !rotating {
		if err := reg.Verify(); err != nil {
			return err
		}
		if !reg.Derived() && e.backend.Config.PQSchedule.SunsetAt(e.state.GetTimestamp()) {
			return ErrPQCertPathClosed
		}
	}
	if _, err := e.state.GetCurrentValidator(constants.PrimaryNetworkID, reg.NodeID); err != nil {
		return fmt.Errorf("%w: %s", ErrPQKeyNotAStaker, reg.NodeID)
	}
	current, held := e.state.GetPQKey(reg.NodeID)
	if roster != nil {
		if _, bound := roster.Key(reg.NodeID); bound {
			if rotating {
				return fmt.Errorf("%w: %s", ErrPQKeyGenesisBound, reg.NodeID)
			}
			return fmt.Errorf("%w: %s is bound by the genesis roster", ErrPQKeyAlreadyHeld, reg.NodeID)
		}
	}
	switch {
	case rotating && !held:
		return fmt.Errorf("%w: %s", ErrPQKeyNotHeld, reg.NodeID)
	case rotating:
		reg.OldSig = oldSig
		if err := reg.VerifyRotation(current); err != nil {
			return err
		}
	case held:
		return fmt.Errorf("%w: %s", ErrPQKeyAlreadyHeld, reg.NodeID)
	}
	if roster != nil {
		if owner, bound := roster.Bound(reg.Key); bound {
			return fmt.Errorf("%w: %s (genesis roster)", ErrPQKeyAlreadyBoundTo, owner)
		}
	}
	if owner, bound := e.state.PQKeyNode(reg.Key); bound {
		return fmt.Errorf("%w: %s", ErrPQKeyAlreadyBoundTo, owner)
	}

	e.state.PutPQKey(reg.NodeID, reg.Key)
	lux.Consume(e.state, tx.Inputs())
	lux.Produce(e.state, e.tx.ID(), tx.Outputs())
	return nil
}
