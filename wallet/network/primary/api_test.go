// Copyright (C) 2019-2025, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package primary

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/address"
	apitypes "github.com/luxfi/api/types"
	"github.com/luxfi/constants"
	"github.com/luxfi/formatting"
	"github.com/luxfi/ids"
	"github.com/luxfi/math/set"
	server "github.com/luxfi/node/server/http"
)

const testNetworkID = 12345

// op is where a chain serves one typed operation.
func op(alias, path string) string {
	return server.Chain("", alias) + server.Ops + path
}

// opsNode serves ONLY typed operations under /v1/.../ops, as luxd v1.37.19 does.
// Every other path, the removed POST /v1/info included, is a 404. hits records
// each request line so a test can say what was and was not asked.
type opsNode struct {
	*httptest.Server
	mu       sync.Mutex
	hits     []string
	xUTXOs   int // status for X /utxos; 0 serves it
	xChainID ids.ID
}

func newOpsNode(t *testing.T, xStatus int) *opsNode {
	n := &opsNode{xUTXOs: xStatus, xChainID: ids.ID{7}}
	empty := func() any {
		hrp := constants.GetHRP(testNetworkID)
		addr, err := address.Format("P", hrp, ids.ShortEmpty[:])
		require.NoError(t, err)
		return &apitypes.GetUTXOsReply{
			UTXOs:    []string{},
			EndIndex: apitypes.Index{Address: addr, UTXO: ids.Empty.String()},
			Encoding: formatting.Hex,
		}
	}
	routes := map[string]func(*http.Request) any{
		"/v1/info/ops/network/id": func(*http.Request) any {
			return map[string]string{"networkID": "12345"}
		},
		"/v1/info/ops/chain/id": func(r *http.Request) any {
			require.Equal(t, "X", r.URL.Query().Get("alias"))
			return map[string]string{"blockchainID": n.xChainID.String()}
		},
		op("P", "/stake/asset"): func(*http.Request) any {
			return map[string]string{"assetID": ids.ID{9}.String()}
		},
		op("P", "/fee/config"): func(*http.Request) any { return map[string]any{} },
		op("P", "/fee"):        func(*http.Request) any { return map[string]any{} },
		op("P", "/utxos"):      func(*http.Request) any { return empty() },
		op("X", "/utxos"):      func(*http.Request) any { return empty() },
	}
	n.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		n.hits = append(n.hits, r.Method+" "+r.URL.Path)
		n.mu.Unlock()
		route, ok := routes[r.URL.Path]
		if !ok || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == op("X", "/utxos") && n.xUTXOs != 0 {
			http.Error(w, "not served", n.xUTXOs)
			return
		}
		require.NoError(t, json.NewEncoder(w).Encode(route(r)))
	}))
	t.Cleanup(n.Close)
	return n
}

func (n *opsNode) asked(line string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, h := range n.hits {
		if h == line {
			return true
		}
	}
	return false
}

func TestFetchStateUsesInfoOps(t *testing.T) {
	require := require.New(t)
	node := newOpsNode(t, 0)

	state, err := FetchState(context.Background(), node.URL, set.Of(ids.ShortID{1}))
	require.NoError(err)
	require.Equal(uint32(testNetworkID), state.PCTX.NetworkID)
	require.Equal(node.xChainID, state.XCTX.BlockchainID)

	require.True(node.asked("GET /v1/info/ops/network/id"))
	require.True(node.asked("GET /v1/info/ops/chain/id"))
	require.True(node.asked("GET "+op("X", "/utxos")), "X UTXOs must be fetched, not skipped")
	require.False(node.asked("POST /v1/info"), "the removed JSON-RPC endpoint must not be called")
}

func TestFetchStateSurfacesXUTXOStatus(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusInternalServerError} {
		node := newOpsNode(t, status)
		_, err := FetchState(context.Background(), node.URL, set.Of(ids.ShortID{1}))
		require.ErrorContains(t, err, http.StatusText(status))
	}
}

func TestXClientNon2xxIsAnError(t *testing.T) {
	node := newOpsNode(t, http.StatusNotFound)
	c := NewXClient(node.URL, "X")
	c.SetNetworkID(testNetworkID)

	utxos, _, _, err := c.GetAtomicUTXOs(context.Background(), []ids.ShortID{{1}}, "", 10, ids.ShortEmpty, ids.Empty)
	require.Error(t, err)
	require.Nil(t, utxos)
}
