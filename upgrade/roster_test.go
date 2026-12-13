// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package upgrade

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/constants"
)

func TestRosterDigestFor(t *testing.T) {
	d, ok := RosterDigestFor(constants.MainnetID)
	require.True(t, ok)
	require.Equal(t, "84f0f4a3d814093680eecfc9415059d0e22455a523262ec79e167d67b909617f", hex.EncodeToString(d[:]))
	d, ok = RosterDigestFor(constants.TestnetID)
	require.True(t, ok)
	require.Equal(t, "e983e82f1ff338624e8e94ebade64ced9cf9e1acd32330e9e7970762ed0193b1", hex.EncodeToString(d[:]))
	for _, id := range []uint32{constants.DevnetID, constants.LocalID, 0, 4, 96369} {
		_, ok := RosterDigestFor(id)
		require.False(t, ok, "network %d has no compiled roster", id)
	}
}
