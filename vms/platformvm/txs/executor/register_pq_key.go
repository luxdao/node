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
	ErrPQKeyAlreadyBoundTo = errors.New("pq key registration: key is already registered to a NodeID")
)

// RegisterPQKeyTx records the staker's ML-DSA-65 key. A NodeID gets one key and
// a key one NodeID, forever; a registration needs both the key and the
// NodeID's certificate key to have signed it.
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
	if err := reg.Verify(); err != nil {
		return err
	}
	if _, err := e.state.GetCurrentValidator(constants.PrimaryNetworkID, reg.NodeID); err != nil {
		return fmt.Errorf("%w: %s", ErrPQKeyNotAStaker, reg.NodeID)
	}
	if e.backend.Config.Grandfather != nil {
		if _, bound := e.backend.Config.Grandfather.Key(reg.NodeID); bound {
			return fmt.Errorf("%w: %s is bound by the genesis roster", ErrPQKeyAlreadyHeld, reg.NodeID)
		}
		if owner, bound := e.backend.Config.Grandfather.Bound(reg.Key); bound {
			return fmt.Errorf("%w: %s (genesis roster)", ErrPQKeyAlreadyBoundTo, owner)
		}
	}
	if _, held := e.state.GetPQKey(reg.NodeID); held {
		return fmt.Errorf("%w: %s", ErrPQKeyAlreadyHeld, reg.NodeID)
	}
	if owner, bound := e.state.PQKeyNode(reg.Key); bound {
		return fmt.Errorf("%w: %s", ErrPQKeyAlreadyBoundTo, owner)
	}

	e.state.PutPQKey(reg.NodeID, reg.Key)
	lux.Consume(e.state, tx.Inputs())
	lux.Produce(e.state, e.tx.ID(), tx.Outputs())
	return nil
}
