// Copyright (C) 2019-2025, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package platformvm

import (
	"lux.network/log"
	"zap-proto.io/zip"

	server "lux.network/node/server/http"
	"lux.network/node/version"
)

//go:generate go run github.com/zap-proto/zip/cmd/zipdoc

// ops is what the P-Chain answers, stated once. Each registration carries its
// own In and Out, and from that one entry come the route, the OpenAPI document,
// the MCP tool, the CLI command, the generated client and the op-call plane —
// so the chain's surface is written in one place and read in eight.
//
// A READ is a GET, because a read changes nothing and therefore has nothing to
// authorize; that is what lets anyone make one (see [server.Authorize]). The one
// WRITE is at [server.Relay], and it is open for a different reason: the bytes
// arrive already signed, so they carry their own authority and the node has none
// to lend — it holds no key that could have signed them.
//
// A path names the thing, not the verb: /tx is a transaction, so reading one and
// issuing one are the same address under two methods. The operation NAMES are
// derived from that and never declared, so the address and the name cannot
// drift, and the mount is the namespace, so two chains cannot collide.
//
// A GET carries no body, so a read's whole input is its URL, and every argument
// below rides one: an id and a node id read themselves from text, a list is
// written with commas, a cursor's leaves are named through it, and a height
// spells its reserved value "proposed".
func (s *Service) ops(logger log.Logger) *zip.App {
	app := zip.New(zip.Config{
		AppName:               "platform",
		Logger:                logger,
		DisableStartupMessage: true,
		OpenAPI: zip.OpenAPIConfig{
			Title:       "Lux P-Chain",
			Description: "The Lux primary network's platform chain: validators, stake, and the chains it creates.",
			Version:     version.Current.String(),
		},
	})

	// The chain itself.
	app.Get("/height", s.getHeight)
	app.Get("/height/proposed", s.getProposedHeight)
	app.Get("/timestamp", s.getTimestamp)
	app.Get("/supply", s.getCurrentSupply)

	// What an address holds.
	app.Get("/balance", s.getBalance)
	app.Get("/utxos", s.getUTXOs)

	// Stake.
	app.Get("/stake", s.getStake)
	app.Get("/stake/min", s.getMinStake)
	app.Get("/stake/total", s.getTotalStake)
	app.Get("/stake/asset", s.getStakingAssetID)

	// The nets, and the chains they validate.
	app.Get("/net", s.getNet)
	app.Get("/nets", s.getNets)
	app.Get("/net/blockchains", s.validates)
	app.Get("/chains", s.getChains)
	app.Get("/blockchains", s.getBlockchains)
	app.Get("/blockchain/status", s.getBlockchainStatus)
	app.Get("/blockchain/net", s.validatedBy)

	// Validators.
	app.Get("/validators", s.getCurrentValidators)
	app.Get("/validators/at", s.getValidatorsAt)
	app.Get("/validators/all", s.getAllValidatorsAt)
	app.Get("/validator", s.getL1Validator)

	// Transactions.
	app.Get("/tx", s.getTx)
	app.Get("/tx/status", s.getTxStatus)
	app.Get("/tx/rewards", s.getRewardUTXOs)
	app.Post(server.Relay, s.issueTx)

	// Blocks.
	app.Get("/block", s.getBlock)
	app.Get("/block/:height", s.getBlockByHeight)

	// Fees.
	app.Get("/fee", s.getFeeState)
	app.Get("/fee/config", s.getFeeConfig)
	app.Get("/fee/validator", s.getValidatorFeeState)
	app.Get("/fee/validator/config", s.getValidatorFeeConfig)

	return app
}
