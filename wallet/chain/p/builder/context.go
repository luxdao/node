// Copyright (C) 2019-2025, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package builder

import (
	"lux.network/constants"
	"lux.network/ids"
	"lux.network/node/vms/components/gas"
	"lux.network/node/vms/platformvm/txs/fee"
	"lux.network/runtime"
)

const Alias = "P"

type Context struct {
	NetworkID         uint32
	ChainID           ids.ID // Optional: if set, overrides default PlatformChainID
	UTXOAssetID       ids.ID
	ComplexityWeights gas.Dimensions
	GasPrice          gas.Price
	StaticFeeConfig   fee.StaticConfig
}

func NewConsensusRuntime(networkID uint32, utxoAssetID ids.ID) (*runtime.Runtime, error) {
	return NewConsensusRuntimeWithChainID(networkID, constants.PlatformChainID, utxoAssetID)
}

func NewConsensusRuntimeWithChainID(networkID uint32, chainID ids.ID, utxoAssetID ids.ID) (*runtime.Runtime, error) {
	lookup := ids.NewAliaser()
	rt := &runtime.Runtime{
		NetworkID:   networkID,
		ChainID:     chainID,
		UTXOAssetID: utxoAssetID,
	}
	return rt, lookup.Alias(chainID, Alias)
}
