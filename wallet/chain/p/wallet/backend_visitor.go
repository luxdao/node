// Copyright (C) 2019-2025, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package wallet

import (
	"context"
	"errors"

	"github.com/luxfi/constants"
	"github.com/luxfi/ids"
	"github.com/luxfi/node/vms/platformvm/txs"
	"github.com/luxfi/node/vms/platformvm/warp"
	"github.com/luxfi/node/vms/platformvm/warp/message"
	"github.com/luxfi/node/vms/platformvm/warp/payload"
	lux "github.com/luxfi/utxo"
	"github.com/luxfi/utxo/secp256k1fx"
)

var (
	_ txs.Visitor = (*backendVisitor)(nil)

	ErrUnsupportedTxType = errors.New("unsupported tx type")
)

// backendVisitor handles accepting of transactions for the backend
type backendVisitor struct {
	b    *backend
	ctx  context.Context
	txID ids.ID
}

func (*backendVisitor) RewardValidatorTx(*txs.RewardValidatorTx) error {
	return ErrUnsupportedTxType
}

func (b *backendVisitor) AddValidatorTx(tx *txs.AddValidatorTx) error {
	return b.baseTx(tx)
}

func (b *backendVisitor) AddChainValidatorTx(tx *txs.AddChainValidatorTx) error {
	return b.baseTx(tx)
}

func (b *backendVisitor) AddDelegatorTx(tx *txs.AddDelegatorTx) error {
	return b.baseTx(tx)
}

func (b *backendVisitor) CreateChainTx(tx *txs.CreateChainTx) error {
	return b.baseTx(tx)
}

func (b *backendVisitor) CreateNetworkTx(tx *txs.CreateNetworkTx) error {
	b.b.setOwner(
		b.txID,
		tx.Owner(),
	)
	return b.baseTx(tx)
}

// ConvertNetworkTx promotes an existing network — its owner is already tracked
// from the original CreateNetworkTx, so only the base UTXO scan is needed.
func (b *backendVisitor) ConvertNetworkTx(tx *txs.ConvertNetworkTx) error {
	return b.baseTx(tx)
}

func (b *backendVisitor) ImportTx(tx *txs.ImportTx) error {
	err := b.b.removeUTXOs(
		b.ctx,
		tx.SourceChain(),
		tx.InputUTXOs(),
	)
	if err != nil {
		return err
	}
	return b.baseTx(tx)
}

func (b *backendVisitor) ExportTx(tx *txs.ExportTx) error {
	for i, out := range tx.ExportedOutputs() {
		err := b.b.AddUTXO(
			b.ctx,
			tx.DestinationChain(),
			&lux.UTXO{
				UTXOID: lux.UTXOID{
					TxID:        b.txID,
					OutputIndex: uint32(len(tx.Outputs()) + i),
				},
				Asset: lux.Asset{ID: out.AssetID()},
				Out:   out.Out,
			},
		)
		if err != nil {
			return err
		}
	}
	return b.baseTx(tx)
}

func (b *backendVisitor) RemoveChainValidatorTx(tx *txs.RemoveChainValidatorTx) error {
	return b.baseTx(tx)
}

func (b *backendVisitor) TransformChainTx(tx *txs.TransformChainTx) error {
	return b.baseTx(tx)
}

func (b *backendVisitor) AddPermissionlessValidatorTx(tx *txs.AddPermissionlessValidatorTx) error {
	return b.baseTx(tx)
}

func (b *backendVisitor) AddPermissionlessDelegatorTx(tx *txs.AddPermissionlessDelegatorTx) error {
	return b.baseTx(tx)
}

func (b *backendVisitor) TransferChainOwnershipTx(tx *txs.TransferChainOwnershipTx) error {
	b.b.setOwner(
		tx.Chain(),
		tx.Owner(),
	)
	return b.baseTx(tx)
}

func (b *backendVisitor) BaseTx(tx *txs.BaseTx) error {
	return b.baseTx(tx)
}

func (b *backendVisitor) RegisterL1ValidatorTx(tx *txs.RegisterL1ValidatorTx) error {
	warpMessage, err := warp.ParseMessage(tx.Message())
	if err != nil {
		return err
	}
	addressedCallPayload, err := payload.ParseAddressedCall(warpMessage.Payload)
	if err != nil {
		return err
	}
	registerL1ValidatorMessage, err := message.ParseRegisterL1Validator(addressedCallPayload.Payload)
	if err != nil {
		return err
	}

	b.b.setOwner(
		registerL1ValidatorMessage.ValidationID(),
		&secp256k1fx.OutputOwners{
			Threshold: registerL1ValidatorMessage.DisableOwner.Threshold,
			Addrs:     registerL1ValidatorMessage.DisableOwner.Addresses,
		},
	)
	return b.baseTx(tx)
}

func (b *backendVisitor) SetL1ValidatorWeightTx(tx *txs.SetL1ValidatorWeightTx) error {
	return b.baseTx(tx)
}

func (b *backendVisitor) IncreaseL1ValidatorBalanceTx(tx *txs.IncreaseL1ValidatorBalanceTx) error {
	return b.baseTx(tx)
}

func (b *backendVisitor) DisableL1ValidatorTx(tx *txs.DisableL1ValidatorTx) error {
	return b.baseTx(tx)
}

func (b *backendVisitor) baseTx(tx txs.UnsignedTx) error {
	return b.b.removeUTXOs(
		b.ctx,
		constants.PlatformChainID,
		tx.InputIDs(),
	)
}

func (b *backendVisitor) RegisterPQKeyTx(tx *txs.RegisterPQKeyTx) error {
	return b.baseTx(tx)
}
