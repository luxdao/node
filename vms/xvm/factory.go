// Copyright (C) 2019-2025, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package xvm

import (
	"github.com/luxfi/log"
	"github.com/luxfi/node/upgrade"
	"github.com/luxfi/node/vms"
	"github.com/luxfi/node/vms/xvm/config"
)

var _ vms.Factory = (*Factory)(nil)

type Factory struct {
	config.Config

	// PQSchedule is the chain's post-quantum schedule (pqgate.ScheduleFor).
	PQSchedule upgrade.PQSchedule
}

func (f *Factory) New(log.Logger) (interface{}, error) {
	return &VM{
		Config:     f.Config,
		pqSchedule: f.PQSchedule,
	}, nil
}
