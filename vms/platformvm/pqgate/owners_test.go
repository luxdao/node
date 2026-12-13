// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package pqgate

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/ids"
	"github.com/luxfi/node/vms/mldsafx"
	lux "github.com/luxfi/utxo"
	"github.com/luxfi/utxo/secp256k1fx"
)

var (
	classicalOwner = &secp256k1fx.OutputOwners{Threshold: 1, Addrs: []ids.ShortID{{1}}}
	pqOwner        = &mldsafx.Owners{OutputOwners: mldsafx.OutputOwners{Level: mldsafx.SecLevelMLDSA65, Threshold: 1}}
)

func TestAdmitOwnersNamesTheClause(t *testing.T) {
	require.NoError(t, AdmitOwners(schedule, before, []any{classicalOwner}))
	require.ErrorIs(t, AdmitOwners(schedule, before, []any{pqOwner}), ErrPQNotActive)
	require.ErrorIs(t, AdmitOwners(schedule, t0, []any{classicalOwner}), ErrClassicalOwner)
	require.ErrorIs(t, AdmitOwners(schedule, after, []any{pqOwner, classicalOwner}), ErrClassicalOwner)
	require.NoError(t, AdmitOwners(schedule, between, []any{pqOwner, nil}))
	require.NoError(t, AdmitOwners(schedule, between, nil))
}

func TestAdmitCreatedFollowsTheSunsetAndTheGuard(t *testing.T) {
	for _, c := range []Created{
		{Owners: []any{classicalOwner}},
		{Outs: append(pqOuts(), classicalOut)},
	} {
		require.NoError(t, AdmitCreated(schedule, between, c, mustNotAsk()), "before the sunset")
		require.ErrorIs(t, AdmitCreated(schedule, after, c, held(false)), ErrClassicalCreated)
		require.NoError(t, AdmitCreated(schedule, after, c, held(true)), "a held sunset")
	}
	pq := Created{Owners: []any{pqOwner}, Outs: pqOuts()}
	require.NoError(t, AdmitCreated(schedule, after, pq, mustNotAsk()), "nothing classical: the guard is not asked")
	require.NoError(t, AdmitCreated(schedule, after, Created{}, mustNotAsk()))
}

func pqOuts() []*lux.TransferableOutput { return []*lux.TransferableOutput{pqOut} }
