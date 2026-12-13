// Copyright (C) 2019-2025, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package mesh

import (
	"bytes"
	"context"
	"errors"
	"go/parser"
	"go/token"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/ids"
	"github.com/luxfi/log"
	"github.com/luxfi/metric"
	"github.com/luxfi/net/endpoints"
	"github.com/luxfi/node/mesh/peer"
	"github.com/luxfi/node/staking"
	"github.com/luxfi/node/upgrade"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type pipeDialer struct{}

func (pipeDialer) DialEndpoint(context.Context, endpoints.Endpoint) (net.Conn, error) {
	c, _ := net.Pipe()
	return c, nil
}

func (pipeDialer) Dial(context.Context, netip.AddrPort) (net.Conn, error) {
	c, _ := net.Pipe()
	return c, nil
}

type failingUpgrader struct {
	err    error
	cancel context.CancelFunc
}

func (u failingUpgrader) Upgrade(net.Conn) (ids.NodeID, net.Conn, *staking.Certificate, error) {
	u.cancel()
	return ids.EmptyNodeID, nil, nil, u.err
}

var _ peer.Upgrader = failingUpgrader{}

// A failed outbound upgrade logs the remote endpoint, the failed stage and
// the error. Before the fix these fields were zap.Fields handed to a logger
// that drops them, so the line carried none.
func TestDialEndpointOnlyUpgradeFailureLogsEndpointStageAndError(t *testing.T) {
	require := require.New(t)

	var out syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	metrics, err := newMetrics(metric.NewNoOpRegistry(), nil)
	require.NoError(err)

	n := &mesh{
		config:     &Config{InitialReconnectDelay: time.Hour, MaxReconnectDelay: time.Hour},
		peerConfig: &peer.Config{Log: log.NewWriter(&out)},
		metrics:    metrics,
		dialer:     pipeDialer{},
		clientUpgrader: failingUpgrader{
			err:    errors.New("tls: bad certificate"),
			cancel: cancel,
		},
		onCloseCtx: ctx,
	}
	endpoint := endpoints.NewIPEndpoint(netip.MustParseAddrPort("203.0.113.7:9651"))

	n.dialEndpointOnly(newTrackedIP(endpoint))

	var line string
	for _, l := range strings.Split(out.String(), "\n") {
		if strings.Contains(l, "upgrade failed") {
			line = l
		}
	}
	require.NotEmpty(line, "no failure line in: %s", out.String())
	require.Contains(line, `"endpoint":"203.0.113.7:9651"`, line)
	require.Contains(line, `"stage":"`+stageTLS+`"`, line)
	require.Contains(line, "tls: bad certificate", line)
}

func TestUpgradeFailureFieldsNodeIDOnlyWhenKnown(t *testing.T) {
	require := require.New(t)
	id := ids.GenerateTestNodeID()

	var known, unknown syncBuffer
	log.NewWriter(&known).Warn("x", upgradeFailureFields("198.51.100.1:9651",
		&upgradeError{Stage: stagePQHandshake, NodeID: id, Err: errors.New("roster mismatch")})...)
	log.NewWriter(&unknown).Warn("x", upgradeFailureFields("198.51.100.1:9651",
		&upgradeError{Stage: stageTLS, Err: errors.New("boom")})...)

	require.Contains(known.String(), id.String())
	require.Contains(known.String(), `"stage":"`+stagePQHandshake+`"`)
	require.Contains(known.String(), `"endpoint":"198.51.100.1:9651"`)
	require.Contains(known.String(), "roster mismatch")
	require.NotContains(unknown.String(), "nodeID")
	require.Contains(unknown.String(), `"stage":"`+stageTLS+`"`)
}

func TestUpgradeErrorUnwrapsToCause(t *testing.T) {
	cause := errors.New("cause")
	require.ErrorIs(t, &upgradeError{Stage: stageTLS, Err: cause}, cause)
}

// luxfi/log drops go.uber.org/zap fields silently, so mesh must never import
// zap: every such field was a lost log attribute.
func TestMeshDoesNotUseZapFieldsWithLuxLogger(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "mesh.go", nil, parser.ImportsOnly)
	require.NoError(t, err)
	for _, imp := range f.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		require.NoError(t, err)
		require.False(t, strings.HasPrefix(path, "go.uber.org/zap"), "mesh.go imports %s", path)
	}
}

func bootStrict(t *testing.T, withRoster, strict bool) string {
	t.Helper()
	_, ls, nodes, roster, genesis := pqNodes(t, 2, 1_000)
	if !withRoster {
		roster = nil
	}
	nodes[0].strict(nodes[0].id, roster, genesis)
	if !strict {
		nodes[0].cfg.SecurityProfile = nil
	}
	var out syncBuffer
	_, err := NewNetwork(nodes[0].cfg, upgrade.InitiallyActiveTime, newMessageCreator(t), metric.NewNoOpRegistry(),
		log.NewWriter(&out), ls[0], newTestDialer(), &testHandler{})
	require.NoError(t, err)
	return out.String()
}

// A strict-profile node with genesis stakers and no roster warns once, naming
// the flags and the KMS field that supply it.
func TestNoRoster_StrictNodeWarnsNamingSources(t *testing.T) {
	got := bootStrict(t, false, true)
	require.Contains(t, got, "no genesis staker roster loaded")
	require.Contains(t, got, "--staking-grandfather-bindings-file")
	require.Contains(t, got, "--staking-grandfather-roster-digest")
	require.Contains(t, got, "pq_bindings")
	require.Equal(t, 1, strings.Count(got, "no genesis staker roster loaded"))
}

func TestNoRoster_NoWarningWhenRosterLoaded(t *testing.T) {
	require.NotContains(t, bootStrict(t, true, true), "no genesis staker roster loaded")
}

func TestNoRoster_NoWarningOnClassicalProfile(t *testing.T) {
	require.NotContains(t, bootStrict(t, false, false), "no genesis staker roster loaded")
}
