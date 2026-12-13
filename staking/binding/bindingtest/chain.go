// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// Package bindingtest is a P-chain stand-in for tests of the roster's users.
package bindingtest

import (
	"context"
	"time"

	"github.com/luxfi/ids"
	"github.com/luxfi/node/staking/binding"
)

// Genesis is the genesis hash every test binding commits to.
var Genesis = [32]byte{0x6e, 0x65, 0x73, 0x69, 0x73}

// Chain is a P-chain whose clock is now and whose primary-network stake is the
// roster's own stakers at weight one each, plus, unless held returns true, enough
// other heavy validators that the sunset may fire: the bound share is small and
// the seats left clear the voter count.
func Chain(r *binding.Roster, now func() time.Time, held func() bool) binding.Chain {
	return binding.Chain{
		Time:   func(context.Context) (time.Time, error) { return now(), nil },
		Height: func(context.Context) (uint64, error) { return uint64(now().Unix()), nil },
		Stake: func(context.Context, uint64) (map[ids.NodeID]uint64, error) {
			out := map[ids.NodeID]uint64{}
			for id := range r.Sunsets() {
				out[id] = 1
			}
			if !held() {
				for i := range 3*len(out) + 3 {
					out[ids.BuildTestNodeID([]byte{0xff, byte(i)})] = 1000
				}
			}
			return out, nil
		},
	}
}

// Unix is the time at the given second.
func Unix(s int64) time.Time { return time.Unix(s, 0) }
