// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package pqgate

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	consensusconfig "github.com/luxfi/consensus/config"
	"github.com/luxfi/constants"
	"github.com/luxfi/ids"
	"github.com/luxfi/node/upgrade"
	"github.com/luxfi/node/vms/components/verify"
	"github.com/luxfi/node/vms/mldsafx"
	"github.com/luxfi/node/vms/platformvm/stakeable"
	lux "github.com/luxfi/utxo"
	"github.com/luxfi/utxo/secp256k1fx"
)

var (
	t0       = time.Unix(1_800_000_000, 0)
	schedule = upgrade.PQSchedule{Activation: t0, Sunset: t0.Add(time.Hour)}

	before  = t0.Add(-time.Second)
	between = t0.Add(time.Minute)
	after   = t0.Add(2 * time.Hour)

	classical = []verify.Verifiable{&secp256k1fx.Credential{}}
	pqCred    = []verify.Verifiable{&mldsafx.Credential{Level: mldsafx.SecLevelMLDSA65}}

	classicalOut = &lux.TransferableOutput{Out: &secp256k1fx.TransferOutput{Amt: 1}}
	pqOut        = &lux.TransferableOutput{Out: &mldsafx.Out{TransferOutput: &mldsafx.TransferOutput{Amt: 1}}}
)

func held(h bool) Held { return func() (bool, error) { return h, nil } }

func mustNotAsk() Held {
	return func() (bool, error) { panic("readiness probe asked when it cannot matter") }
}

func TestAdmitBeforeActivation(t *testing.T) {
	for name, tc := range map[string]struct {
		tx   Tx
		want error
	}{
		"classical works":            {Tx{Creds: classical, Outs: []*lux.TransferableOutput{classicalOut}}, nil},
		"pq credential refused":      {Tx{Creds: pqCred, Outs: []*lux.TransferableOutput{classicalOut}}, ErrPQNotActive},
		"pq output refused":          {Tx{Creds: classical, Outs: []*lux.TransferableOutput{pqOut}}, ErrPQNotActive},
		"key registration refused":   {Tx{Creds: classical, RegistersPQKey: true}, ErrPQNotActive},
		"pq stake-locked is also pq": {Tx{Creds: classical, Moves: true, Outs: []*lux.TransferableOutput{{Out: &stakeable.LockOut{TransferableOut: &mldsafx.Out{TransferOutput: &mldsafx.TransferOutput{Amt: 1}}}}}}, ErrPQNotActive},
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, Admit(schedule, before, tc.tx, mustNotAsk()), tc.want)
		})
	}
}

func TestAdmitBetweenActivationAndSunsetBothWork(t *testing.T) {
	for name, tx := range map[string]Tx{
		"classical":  {Creds: classical, Outs: []*lux.TransferableOutput{classicalOut}},
		"pq":         {Creds: pqCred, Outs: []*lux.TransferableOutput{pqOut}},
		"mixed":      {Creds: append(append([]verify.Verifiable{}, classical...), pqCred...), Outs: []*lux.TransferableOutput{classicalOut, pqOut}},
		"mixed rev":  {Creds: append(append([]verify.Verifiable{}, pqCred...), classical...), Outs: []*lux.TransferableOutput{pqOut, classicalOut}},
		"register":   {Creds: classical, RegistersPQKey: true},
		"no outputs": {Creds: classical},
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, Admit(schedule, between, tx, mustNotAsk()))
		})
	}
}

func TestAdmitAfterSunset(t *testing.T) {
	for name, tc := range map[string]struct {
		tx   Tx
		held bool
		want error
	}{
		"classical to classical":                              {Tx{Creds: classical, Outs: []*lux.TransferableOutput{classicalOut}}, false, ErrClassicalSunset},
		"classical with classical change":                     {Tx{Creds: classical, Outs: []*lux.TransferableOutput{pqOut, classicalOut}}, false, ErrClassicalSunset},
		"change first":                                        {Tx{Creds: classical, Outs: []*lux.TransferableOutput{classicalOut, pqOut}}, false, ErrClassicalSunset},
		"sweep to pq":                                         {Tx{Creds: classical, Moves: true, Outs: []*lux.TransferableOutput{pqOut, pqOut}}, false, nil},
		"zero outputs is not a sweep":                         {Tx{Creds: classical, Moves: true}, false, ErrClassicalSunset},
		"all-PQ outputs of a non-moving kind are not a sweep": {Tx{Creds: classical, Outs: []*lux.TransferableOutput{pqOut}}, false, ErrClassicalSunset},
		"pq spends anywhere":                                  {Tx{Creds: pqCred, Outs: []*lux.TransferableOutput{classicalOut}}, false, nil},
		"mixed creds, classical out":                          {Tx{Creds: append(append([]verify.Verifiable{}, pqCred...), classical...), Outs: []*lux.TransferableOutput{classicalOut}}, false, ErrClassicalSunset},
		"mixed creds, classical first":                        {Tx{Creds: append(append([]verify.Verifiable{}, classical...), pqCred...), Outs: []*lux.TransferableOutput{classicalOut}}, false, ErrClassicalSunset},
		"held: classical still works":                         {Tx{Creds: classical, Outs: []*lux.TransferableOutput{classicalOut}}, true, nil},
		"stake-locked pq counts as pq":                        {Tx{Creds: classical, Moves: true, Outs: []*lux.TransferableOutput{{Out: &stakeable.LockOut{TransferableOut: &mldsafx.Out{TransferOutput: &mldsafx.TransferOutput{Amt: 1}}}}}}, false, nil},
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, Admit(schedule, after, tc.tx, held(tc.held)), tc.want)
		})
	}
}

func TestAdmitSunsetBoundaryIsInclusive(t *testing.T) {
	tx := Tx{Creds: classical, Outs: []*lux.TransferableOutput{classicalOut}}
	require.NoError(t, Admit(schedule, schedule.Sunset.Add(-time.Nanosecond), tx, mustNotAsk()))
	require.ErrorIs(t, Admit(schedule, schedule.Sunset, tx, held(false)), ErrClassicalSunset)
}

func TestAdmitNeverScheduled(t *testing.T) {
	never := upgrade.PQSchedule{}
	require.NoError(t, Admit(never, after, Tx{Creds: classical, Outs: []*lux.TransferableOutput{classicalOut}}, mustNotAsk()))
	require.ErrorIs(t, Admit(never, after, Tx{Creds: pqCred}, mustNotAsk()), ErrPQNotActive)
}

func TestAdmitReportsProbeError(t *testing.T) {
	boom := errors.New("state unreadable")
	err := Admit(schedule, after, Tx{Creds: classical, Outs: []*lux.TransferableOutput{classicalOut}},
		func() (bool, error) { return false, boom })
	require.ErrorIs(t, err, boom)
}

func nodes(n int) []ids.NodeID {
	out := make([]ids.NodeID, n)
	for i := range out {
		out[i] = ids.GenerateTestNodeID()
	}
	return out
}

func TestReady(t *testing.T) {
	n := nodes(5)
	stake := func(ws ...uint64) map[ids.NodeID]uint64 {
		m := map[ids.NodeID]uint64{}
		for i, w := range ws {
			m[n[i]] = w
		}
		return m
	}
	keyed := func(k ...int) func(ids.NodeID) bool {
		set := map[ids.NodeID]bool{}
		for _, i := range k {
			set[n[i]] = true
		}
		return func(id ids.NodeID) bool { return set[id] }
	}
	for name, tc := range map[string]struct {
		stake map[ids.NodeID]uint64
		keyed func(ids.NodeID) bool
		want  bool
	}{
		"nobody":                      {stake(1, 1, 1, 1, 1), keyed(), false},
		"no validators":               {stake(), keyed(), false},
		"all five":                    {stake(1, 1, 1, 1, 1), keyed(0, 1, 2, 3, 4), true},
		"four of five: seat floor":    {stake(1, 1, 1, 1, 1), keyed(0, 1, 2, 3), false},
		"stake short though seats ok": {stake(1, 1, 1, 1, 10), keyed(0, 1, 2, 3), false},
		"heavy keyed, seats ok":       {stake(10, 10, 10, 10, 1), keyed(0, 1, 2, 3, 4), true},
		"zero weight is not a seat":   {stake(1, 1, 1, 1, 0), keyed(0, 1, 2, 3), true},
		"three of five keyed":         {stake(2, 2, 2, 1, 1), keyed(0, 1, 2), false},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.want, Ready(tc.stake, tc.keyed))
		})
	}
}

func TestReadyStakeThresholdIsExact(t *testing.T) {
	n := nodes(10)
	// Ten seats, eight keyed (seat floor 10*2/3+2 = 8 passes), total stake 60:
	// the line is 43.
	build := func(keyedStake uint64) (map[ids.NodeID]uint64, func(ids.NodeID) bool) {
		stake := map[ids.NodeID]uint64{}
		keyed := map[ids.NodeID]bool{}
		for i := 0; i < 8; i++ {
			stake[n[i]] = 1
			keyed[n[i]] = true
		}
		stake[n[0]] += keyedStake - 8
		stake[n[8]], stake[n[9]] = (60-keyedStake)/2, (60-keyedStake)-(60-keyedStake)/2
		return stake, func(id ids.NodeID) bool { return keyed[id] }
	}
	stake, has := build(43)
	require.True(t, Ready(stake, has))
	stake, has = build(42)
	require.False(t, Ready(stake, has))
}

func TestStrictIsTheGenesisPinnedProfile(t *testing.T) {
	require.False(t, Strict(nil))
	require.False(t, Strict(&consensusconfig.ChainSecurityProfile{}))
	require.True(t, Strict(&consensusconfig.ChainSecurityProfile{RequireTypedTxAuth: true}))
}

func TestScheduleForIsNoneUnlessStrict(t *testing.T) {
	strict := &consensusconfig.ChainSecurityProfile{RequireTypedTxAuth: true}
	for _, id := range []uint32{constants.MainnetID, constants.TestnetID, constants.LocalID} {
		require.Equal(t, upgrade.PQSchedule{}, ScheduleFor(nil, id))
		require.Equal(t, upgrade.PQSchedule{}, ScheduleFor(&consensusconfig.ChainSecurityProfile{}, id))
		require.Equal(t, upgrade.PQScheduleFor(id), ScheduleFor(strict, id))
	}
}

func TestAdmitExitNamesTheClause(t *testing.T) {
	s := upgrade.PQSchedule{Activation: time.Unix(10, 0), Sunset: time.Unix(20, 0)}
	classical := []verify.Verifiable{&secp256k1fx.Credential{}}
	require.NoError(t, AdmitExit(s, time.Unix(19, 0), classical, false))
	require.ErrorIs(t, AdmitExit(s, time.Unix(20, 0), classical, false), ErrClassicalSunset)
	require.NoError(t, AdmitExit(s, time.Unix(20, 0), classical, true), "an exit may carry classical credentials")
	require.NoError(t, AdmitExit(s, time.Unix(20, 0), nil, false), "no classical credential, nothing to refuse")
	require.NoError(t, AdmitExit(upgrade.PQSchedule{}, time.Unix(99, 0), classical, false), "no schedule, no sunset")
}
