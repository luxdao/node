// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package executor

import (
	"time"

	"github.com/luxfi/constants"
	"github.com/luxfi/ids"
	"github.com/luxfi/node/vms/platformvm/config"
	"github.com/luxfi/node/vms/platformvm/pqgate"
	"github.com/luxfi/node/vms/platformvm/state"
	"github.com/luxfi/node/vms/platformvm/txs"
	lux "github.com/luxfi/utxo"
)

// execute is the one door every standard tx goes through, in a block and in
// the mempool: the credential gate first, then the tx.
func (e *standardTxExecutor) execute(utx txs.UnsignedTx) error {
	_, registers := utx.(*txs.RegisterPQKeyTx)
	// Export is not a sweep: the C-chain cannot import post-quantum UTXOs, so a
	// classical export of PQ-owned outputs would strand the funds.
	moves := false
	switch utx.(type) {
	case *txs.BaseTx, *txs.ImportTx:
		moves = true
	}
	if err := pqgate.Admit(
		e.backend.Config.PQSchedule,
		e.state.GetTimestamp(),
		pqgate.Tx{Creds: e.tx.Creds, Outs: createdOutputs(utx), RegistersPQKey: registers, Moves: moves},
		func() (bool, error) { return sunsetHeld(e.state) },
	); err != nil {
		return err
	}
	return utx.Visit(e)
}

// createdOutputs is every output utx creates: change, stake and exported.
func createdOutputs(utx txs.UnsignedTx) []*lux.TransferableOutput {
	outs := utx.Outputs()
	if s, ok := utx.(interface {
		StakeOuts() []*lux.TransferableOutput
	}); ok {
		outs = append(outs[:len(outs):len(outs)], s.StakeOuts()...)
	}
	if x, ok := utx.(interface {
		ExportedOutputs() []*lux.TransferableOutput
	}); ok {
		outs = append(outs[:len(outs):len(outs)], x.ExportedOutputs()...)
	}
	return outs
}

// sunsetHeld reports whether the sunset has not yet latched on st. The latch
// is the readiness guard's only effect on a tx: see latchSunset.
func sunsetHeld(st state.Chain) (bool, error) {
	_, latched := st.GetPQLatch()
	return !latched, nil
}

// latchSunset is the readiness guard, run once at the start of every block at
// or after T_sunset: if the validators holding a post-quantum key could
// finalize alone, the sunset latches and stays in effect for every later block.
func latchSunset(cfg *config.Internal, st state.Chain, at time.Time) error {
	if !cfg.PQSchedule.SunsetAt(at) {
		return nil
	}
	if _, latched := st.GetPQLatch(); latched {
		return nil
	}
	stake, err := primaryStake(st)
	if err != nil {
		return err
	}
	hasKey := func(id ids.NodeID) bool {
		if _, ok := st.GetPQKey(id); ok {
			return true
		}
		if cfg.Grandfather != nil {
			_, ok := cfg.Grandfather.Key(id)
			return ok
		}
		return false
	}
	if pqgate.Ready(stake, hasKey) {
		st.PutPQLatch(uint64(at.Unix()))
	}
	return nil
}

// primaryStake is each primary-network validator's weight, delegations included.
func primaryStake(st state.Chain) (map[ids.NodeID]uint64, error) {
	it, err := st.GetCurrentStakerIterator()
	if err != nil {
		return nil, err
	}
	defer it.Release()
	stake := make(map[ids.NodeID]uint64)
	for it.Next() {
		s := it.Value()
		if s.ChainID == constants.PrimaryNetworkID {
			stake[s.NodeID] += s.Weight
		}
	}
	return stake, nil
}
