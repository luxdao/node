// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package upgrade

import (
	"errors"
	"time"

	"github.com/luxfi/constants"
)

// ErrSunsetNotAfterActivation is returned for a schedule whose classical
// sunset does not come strictly after post-quantum activation.
var ErrSunsetNotAfterActivation = errors.New("upgrade: classical sunset must be after post-quantum activation")

// PQSchedule is the classical-to-post-quantum cutover, as two instants on the
// P-chain's clock. A zero instant means never.
//
//   - Activation (T_pq): from here post-quantum credentials, owners and key
//     registrations are valid.
//   - Sunset (T_sunset): from here classical credentials are refused, unless
//     the readiness guard holds the sunset or the tx only moves funds to
//     post-quantum owners.
//
// Both are compiled in: every node must agree on the instants, so no config
// file or flag may set them on a public network.
type PQSchedule struct {
	Activation time.Time
	Sunset     time.Time
}

// The one place the instants live. Mainnet and testnet are unset (never) until
// the owner names them.
var (
	mainnetPQ = PQSchedule{}
	testnetPQ = PQSchedule{}

	// localPQ applies to networks 3 and 1337 only.
	localPQ = PQSchedule{}
)

// PQScheduleFor resolves the compiled-in schedule of a network. Networks other
// than main, test, 3 and 1337 never activate.
func PQScheduleFor(networkID uint32) PQSchedule {
	switch networkID {
	case constants.MainnetID:
		return mainnetPQ
	case constants.TestnetID:
		return testnetPQ
	case constants.DevnetID, constants.LocalID:
		return localPQ
	default:
		return PQSchedule{}
	}
}

// MinSunsetGap is the least time between T_pq and T_sunset on any network but
// the local ones (3 and 1337): a floor against a misconfigured schedule that
// would leave no window to move funds. The owner picks the instants.
const MinSunsetGap = 30 * 24 * time.Hour

// ErrSunsetGapTooShort is returned for a non-local schedule whose sunset is
// less than MinSunsetGap after activation.
var ErrSunsetGapTooShort = errors.New("upgrade: classical sunset must be at least MinSunsetGap after post-quantum activation")

// ValidateFor is Validate plus the MinSunsetGap floor on every network but the
// local ones, which keep short instants so the schedule can be exercised.
func (s PQSchedule) ValidateFor(networkID uint32) error {
	if err := s.Validate(); err != nil {
		return err
	}
	local := networkID == constants.DevnetID || networkID == constants.LocalID
	if !local && !s.Sunset.IsZero() && s.Sunset.Sub(s.Activation) < MinSunsetGap {
		return ErrSunsetGapTooShort
	}
	return nil
}

// Validate refuses a sunset that is set without an activation before it.
func (s PQSchedule) Validate() error {
	if s.Sunset.IsZero() {
		return nil
	}
	if s.Activation.IsZero() || !s.Sunset.After(s.Activation) {
		return ErrSunsetNotAfterActivation
	}
	return nil
}

// ActiveAt reports whether post-quantum credentials are valid at t.
func (s PQSchedule) ActiveAt(t time.Time) bool {
	return !s.Activation.IsZero() && !t.Before(s.Activation)
}

// SunsetAt reports whether the classical sunset has been reached at t.
func (s PQSchedule) SunsetAt(t time.Time) bool {
	return !s.Sunset.IsZero() && !t.Before(s.Sunset)
}
