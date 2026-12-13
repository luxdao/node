// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package upgrade

import (
	"encoding/hex"

	"github.com/luxfi/constants"
)

// The genesis-staker roster a public network's P-chain trusts is named by its
// digest, compiled in: which keys speak for which genesis stakers is part of
// the rules a block is judged by, so no config file, flag or KMS secret may
// supply a different one. Networks not listed have no roster.
var (
	mainnetRoster = mustDigest("84f0f4a3d814093680eecfc9415059d0e22455a523262ec79e167d67b909617f")
	testnetRoster = mustDigest("e983e82f1ff338624e8e94ebade64ced9cf9e1acd32330e9e7970762ed0193b1")
)

// RosterDigestFor is the digest of the genesis roster compiled into a
// network's P-chain rules; ok is false for a network that has none.
func RosterDigestFor(networkID uint32) (digest [32]byte, ok bool) {
	switch networkID {
	case constants.MainnetID:
		return mainnetRoster, true
	case constants.TestnetID:
		return testnetRoster, true
	default:
		return [32]byte{}, false
	}
}

func mustDigest(h string) [32]byte {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 32 {
		panic("upgrade: bad roster digest " + h)
	}
	return [32]byte(b)
}
