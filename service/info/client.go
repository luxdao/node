// Copyright (C) 2019-2025, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package info

import (
	"context"

	apiinfo "github.com/luxfi/api/info"
	"github.com/luxfi/ids"
	server "github.com/luxfi/node/server/http"
	"github.com/luxfi/rpc"
)

// Client asks a node what [Info.Ops] serves, at /v1/info/ops. The address of an
// operation is its name; there is no JSON-RPC method on this endpoint.
type Client struct {
	base string
}

func NewClient(uri string) *Client {
	return &Client{base: uri + "/v1/info"}
}

// GetNodeID is GET /node/id.
func (c *Client) GetNodeID(ctx context.Context, options ...rpc.Option) (ids.NodeID, *apiinfo.ProofOfPossession, error) {
	res := &apiinfo.GetNodeIDReply{}
	err := server.Ask(ctx, c.base, "/node/id", struct{}{}, res, options...)
	return res.NodeID, res.NodePOP, err
}

// GetNetworkID is GET /network/id.
func (c *Client) GetNetworkID(ctx context.Context, options ...rpc.Option) (uint32, error) {
	res := &apiinfo.GetNetworkIDReply{}
	err := server.Ask(ctx, c.base, "/network/id", struct{}{}, res, options...)
	return uint32(res.NetworkID), err
}

// GetBlockchainID is GET /chain/id?alias=.
func (c *Client) GetBlockchainID(ctx context.Context, alias string, options ...rpc.Option) (ids.ID, error) {
	res := &apiinfo.GetBlockchainIDReply{}
	err := server.Ask(ctx, c.base, "/chain/id", &apiinfo.GetBlockchainIDArgs{Alias: alias}, res, options...)
	return res.BlockchainID, err
}
