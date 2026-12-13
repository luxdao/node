// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package executor

import (
	"fmt"

	"github.com/luxfi/ids"
	"github.com/luxfi/node/vms/components/verify"
	"github.com/luxfi/node/vms/platformvm/fx"
	"github.com/luxfi/node/vms/platformvm/owner"
	"github.com/luxfi/node/vms/platformvm/pqgate"
	"github.com/luxfi/node/vms/platformvm/txs"
	"github.com/luxfi/node/vms/platformvm/warp"
	"github.com/luxfi/node/vms/platformvm/warp/message"
	"github.com/luxfi/node/vms/platformvm/warp/payload"
	lux "github.com/luxfi/utxo"
)

// refund creates the UTXO that returns amount of the staking asset to o, in
// the extension that owns o.
func (e *standardTxExecutor) refund(txID ids.ID, index uint32, amount uint64, o fx.Owner) error {
	outIntf, err := e.backend.Fx.CreateOutput(amount, o)
	if err != nil {
		return fmt.Errorf("failed to create refund output: %w", err)
	}
	out, ok := outIntf.(verify.State)
	if !ok {
		return ErrInvalidState
	}
	e.state.AddUTXO(&lux.UTXO{
		UTXOID: lux.UTXOID{TxID: txID, OutputIndex: index},
		Asset:  lux.Asset{ID: e.backend.Runtime.UTXOAssetID},
		Out:    out,
	})
	return nil
}

// admitOwners applies the owner rules to a standard tx: the owners it names
// must be post-quantum from the activation time, and after the sunset it may
// create no classical owner or output. Exported outputs belong to the
// destination chain and are not counted.
func (e *standardTxExecutor) admitOwners(utx txs.UnsignedTx) error {
	named, err := namedOwners(utx)
	if err != nil {
		return err
	}
	if err := pqgate.AdmitOwners(e.backend.Config.PQSchedule, e.state.GetTimestamp(), named); err != nil {
		return err
	}
	return pqgate.AdmitCreated(
		e.backend.Config.PQSchedule,
		e.state.GetTimestamp(),
		pqgate.Created{Owners: named, Outs: localOutputs(utx)},
		func() (bool, error) { return sunsetHeld(e.backend.Config, e.state) },
	)
}

// localOutputs is every output utx creates on this chain: change and stake.
func localOutputs(utx txs.UnsignedTx) []*lux.TransferableOutput {
	outs := utx.Outputs()
	if s, ok := utx.(interface {
		StakeOuts() []*lux.TransferableOutput
	}); ok {
		outs = append(outs[:len(outs):len(outs)], s.StakeOuts()...)
	}
	return outs
}

// namedOwners is every owner a tx names in a field of its own.
func namedOwners(utx txs.UnsignedTx) ([]any, error) {
	switch tx := utx.(type) {
	case *txs.AddValidatorTx:
		return []any{tx.RewardsOwner()}, nil
	case *txs.AddDelegatorTx:
		return []any{tx.RewardsOwner()}, nil
	case *txs.AddPermissionlessValidatorTx:
		return []any{tx.ValidatorRewardsOwner(), tx.DelegatorRewardsOwner()}, nil
	case *txs.AddPermissionlessDelegatorTx:
		return []any{tx.DelegationRewardsOwner()}, nil
	case *txs.CreateNetworkTx:
		return append([]any{tx.Owner()}, validatorOwners(tx.Validators())...), nil
	case *txs.ConvertNetworkTx:
		return validatorOwners(tx.Validators()), nil
	case *txs.TransferChainOwnershipTx:
		return []any{tx.Owner()}, nil
	case *txs.RegisterL1ValidatorTx:
		return registeredOwners(tx)
	}
	return nil, nil
}

func validatorOwners(vdrs []*txs.NetworkValidator) []any {
	out := make([]any, 0, 2*len(vdrs))
	for _, v := range vdrs {
		out = append(out,
			owner.Parse(v.RemainingBalanceOwner.Threshold, 0, v.RemainingBalanceOwner.Addresses),
			owner.Parse(v.DeactivationOwner.Threshold, 0, v.DeactivationOwner.Addresses),
		)
	}
	return out
}

// registeredOwners are the owners carried by the registration's warp message.
// A message that does not parse names none: the executor refuses it.
func registeredOwners(tx *txs.RegisterL1ValidatorTx) ([]any, error) {
	wm, err := warp.ParseMessage(tx.Message())
	if err != nil {
		return nil, nil
	}
	call, err := payload.ParseAddressedCall(wm.Payload)
	if err != nil {
		return nil, nil
	}
	msg, err := message.ParseRegisterL1Validator(call.Payload)
	if err != nil {
		return nil, nil
	}
	return []any{
		owner.Parse(msg.RemainingBalanceOwner.Threshold, 0, msg.RemainingBalanceOwner.Addresses),
		owner.Parse(msg.DisableOwner.Threshold, 0, msg.DisableOwner.Addresses),
	}, nil
}
