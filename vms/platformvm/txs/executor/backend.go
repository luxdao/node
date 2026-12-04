// Copyright (C) 2019-2025, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package executor

import (
	"lux.network/log"
	"lux.network/node/vms/platformvm/config"
	"lux.network/node/vms/platformvm/fx"
	"lux.network/node/vms/platformvm/reward"
	"lux.network/node/vms/platformvm/utxo"
	"lux.network/runtime"
	"lux.network/timer/mockable"
	"lux.network/util"
	"lux.network/validators/uptime"
)

type Backend struct {
	Config       *config.Internal
	Runtime      *runtime.Runtime
	Clk          *mockable.Clock
	Fx           fx.Fx
	FlowChecker  utxo.Verifier
	Uptimes      uptime.Calculator
	Rewards      reward.Calculator
	Bootstrapped *utils.Atomic[bool]
	Log          log.Logger
}
