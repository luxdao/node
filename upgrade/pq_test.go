// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package upgrade

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestPQScheduleValidate(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	for name, tc := range map[string]struct {
		s    PQSchedule
		want error
	}{
		"never":                 {PQSchedule{}, nil},
		"activation only":       {PQSchedule{Activation: t0}, nil},
		"ordered":               {PQSchedule{Activation: t0, Sunset: t0.Add(time.Second)}, nil},
		"sunset equals":         {PQSchedule{Activation: t0, Sunset: t0}, ErrSunsetNotAfterActivation},
		"sunset before":         {PQSchedule{Activation: t0, Sunset: t0.Add(-time.Second)}, ErrSunsetNotAfterActivation},
		"sunset without active": {PQSchedule{Sunset: t0}, ErrSunsetNotAfterActivation},
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, tc.s.Validate(), tc.want)
		})
	}
}

func TestPQScheduleInstants(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	s := PQSchedule{Activation: t0, Sunset: t0.Add(time.Hour)}
	require.False(t, s.ActiveAt(t0.Add(-time.Nanosecond)))
	require.True(t, s.ActiveAt(t0))
	require.False(t, s.SunsetAt(t0.Add(time.Hour-time.Nanosecond)))
	require.True(t, s.SunsetAt(t0.Add(time.Hour)))

	never := PQSchedule{}
	require.False(t, never.ActiveAt(t0))
	require.False(t, never.SunsetAt(t0))
}

func TestCompiledSchedulesAreValid(t *testing.T) {
	for _, id := range []uint32{1, 2, 3, 1337, 369, 12345} {
		require.NoError(t, PQScheduleFor(id).ValidateFor(id), "network %d", id)
	}
}

func TestSunsetGapFloorAppliesOffLocalNetworksOnly(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	short := PQSchedule{Activation: t0, Sunset: t0.Add(time.Hour)}
	long := PQSchedule{Activation: t0, Sunset: t0.Add(MinSunsetGap)}
	for _, id := range []uint32{1, 2, 369, 12345} {
		require.ErrorIs(t, short.ValidateFor(id), ErrSunsetGapTooShort, "network %d", id)
		require.NoError(t, long.ValidateFor(id), "network %d", id)
	}
	for _, id := range []uint32{3, 1337} {
		require.NoError(t, short.ValidateFor(id), "network %d", id)
	}
	require.ErrorIs(t, PQSchedule{Activation: t0, Sunset: t0}.ValidateFor(3), ErrSunsetNotAfterActivation)
}
