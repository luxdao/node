// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package utxo

import (
	"fmt"

	"github.com/luxfi/ids"
	"github.com/luxfi/node/vms/platformvm/owner"
)

func isPQOwner(o any) bool { return owner.IsPQ(o) }

// settleLocked checks that, for each asset and locktime, the locked value
// produced for an owner is covered by the locked value consumed for the same
// owner, the rest being paid from unlocked value. A post-quantum owner may in
// addition re-lock classical locked value that no classical owner re-locks, so
// stake-locked classical funds can move to a post-quantum owner without
// waiting out the lock; the other direction is never covered.
func settleLocked(
	lockedProduced, lockedConsumed map[ids.ID]map[uint64]map[ids.ID]uint64,
	unlockedConsumed map[ids.ID]uint64,
	pq map[ids.ID]bool,
) error {
	for assetID, producedAssetAmounts := range lockedProduced {
		lockedConsumedAsset := lockedConsumed[assetID]
		for locktime, producedAmounts := range producedAssetAmounts {
			consumedAmounts := lockedConsumedAsset[locktime]

			var migratable uint64
			for ownerID, consumed := range consumedAmounts {
				if !pq[ownerID] {
					migratable += consumed - min(consumed, producedAmounts[ownerID])
				}
			}

			for ownerID, produced := range producedAmounts {
				consumed := consumedAmounts[ownerID]
				if produced <= consumed {
					continue
				}
				increase := produced - consumed
				if pq[ownerID] {
					take := min(increase, migratable)
					increase -= take
					migratable -= take
				}
				if increase == 0 {
					continue
				}
				unlocked := unlockedConsumed[assetID]
				if increase > unlocked {
					return fmt.Errorf(
						"%w: %s needs %d more %s for locktime %d",
						ErrInsufficientLockedFunds,
						ownerID,
						increase-unlocked,
						assetID,
						locktime,
					)
				}
				unlockedConsumed[assetID] = unlocked - increase
			}
		}
	}
	return nil
}
