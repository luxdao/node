// Copyright (C) 2019-2025, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package main

import (
	"context"
	"log"
	"time"

	"lux.network/ids"
	"lux.network/node/indexer"
	"lux.network/node/vms/proposervm/block"
	"lux.network/node/wallet/chain/x/builder"
	"lux.network/node/wallet/network/primary"
)

// This example program continuously polls for the next X-Chain block
// and prints the ID of the block and its transactions.
func main() {
	var (
		uri       = primary.LocalAPIURI + "/v1/index/X/block"
		xChainID  = ids.FromStringOrPanic("2eNy1mUFdmaxXNj1eQHUe7Np4gju9sJsEtWQ4MX3ToiNKuADed")
		client    = indexer.NewClient(uri)
		ctx       = context.Background()
		nextIndex uint64
	)
	for {
		container, err := client.GetContainerByIndex(ctx, nextIndex)
		if err != nil {
			time.Sleep(time.Second)
			log.Println("polling for next accepted block")
			continue
		}

		proposerVMBlock, err := block.Parse(container.Bytes, xChainID)
		if err != nil {
			log.Fatalf("failed to parse proposervm block: %s\n", err)
		}

		xvmBlockBytes := proposerVMBlock.Block()
		xvmBlock, err := builder.Parser.ParseBlock(xvmBlockBytes)
		if err != nil {
			log.Fatalf("failed to parse xvm block: %s\n", err)
		}

		acceptedTxs := xvmBlock.Txs()
		log.Printf("accepted block %s with %d transactions\n", xvmBlock.ID(), len(acceptedTxs))

		for _, tx := range acceptedTxs {
			log.Printf("accepted transaction %s\n", tx.ID())
		}

		nextIndex++
	}
}
