// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package executor

import (
	"errors"
	"fmt"
	"time"

	"github.com/luxfi/constants"
	"github.com/luxfi/node/vms/platformvm/config"
	"github.com/luxfi/node/vms/platformvm/pqkey"
	"github.com/luxfi/node/vms/platformvm/txs"
)

// ErrDerivedStakeNeedsProof is returned for a stake under the derived NodeID of
// a genesis key that does not carry that key's proof.
var ErrDerivedStakeNeedsProof = errors.New("staker NodeID is derived from a published genesis key; the stake must carry that key's proof")

// verifyDerivedStake keeps a derived NodeID for its key's holder. The NodeID
// of every genesis key is public, so staking one proves nothing unless the key
// signs the stake: otherwise a minimum-stake squatter holds it for a whole
// staking period. A stake that carries a key and proof is checked whatever the
// NodeID.
func verifyDerivedStake(cfg *config.Internal, networkID uint32, now time.Time, tx *txs.AddPermissionlessValidatorTx) error {
	nodeID := tx.Validator().NodeID
	if key := tx.StakeKey(); len(key) != 0 {
		if !cfg.PQSchedule.ActiveAt(now) {
			return ErrPQKeyNotActive
		}
		return pqkey.VerifyStake(networkID, nodeID, key, tx.StakeKeyPoP(), tx.InputIDs())
	}
	if tx.Chain() == constants.PrimaryNetworkID && cfg.Grandfather != nil && pqkey.Squatted(cfg.Grandfather, nodeID) {
		return fmt.Errorf("%w: %s", ErrDerivedStakeNeedsProof, nodeID)
	}
	return nil
}
